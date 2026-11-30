#![cfg(windows)]

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{self, NonNull};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use win_safe::{to_wide_null, WinError};
use windows::core::PCWSTR;
use windows::Win32::Networking::WinHttp::{
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
    WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};

use crate::{
    build_query_packet, parse_answer_records, rewrite_query_id, DnsError, DnsResult, ResolveResult,
};

const DNS_HEADER_LEN: usize = 12;
const DOH_MAX_RESPONSE_BYTES: usize = 65_536;
const DOH_HEADERS_UTF8: &str =
    "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";

/// Parsed RFC 8484 DNS-over-HTTPS endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub use_tls: bool,
}

/// Parses an HTTPS (or HTTP) DoH endpoint URL into `(host, port, path, use_tls)`.
pub fn parse_doh_url(url: &str) -> DnsResult<DohEndpoint> {
    let trimmed = url.trim();
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(DnsError::Doh(format!(
            "unsupported DoH URL scheme (expected https://): '{trimmed}'"
        )));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/dns-query".to_owned()),
    };

    if authority.is_empty() {
        return Err(DnsError::Doh("missing host in DoH URL".to_owned()));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| DnsError::Doh("unclosed IPv6 bracket in DoH URL".to_owned()))?;
        let host_part = &after_open[..close];
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| DnsError::Doh(format!("invalid port in DoH URL: '{port_str}'")))?
        } else {
            return Err(DnsError::Doh(format!(
                "unexpected characters after IPv6 literal: '{remainder}'"
            )));
        };
        (host_part.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| DnsError::Doh(format!("invalid port in DoH URL: '{p}'")))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };

    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(DnsError::Doh(format!("invalid host in DoH URL: '{host}'")));
    }

    Ok(DohEndpoint {
        host,
        port,
        path,
        use_tls,
    })
}

/// Prepares an RFC 8484 wire query copy with transaction ID normalized to `0` for HTTP caching,
/// returning `(original_query_id, normalized_wire_bytes)`.
pub fn prepare_doh_wire_query(query: &[u8]) -> DnsResult<(u16, Vec<u8>)> {
    if query.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket(
            "DoH query shorter than 12-byte DNS header",
        ));
    }
    let original_id = u16::from_be_bytes([query[0], query[1]]);
    let mut wire = query.to_vec();
    rewrite_query_id(&mut wire, 0)?;
    Ok((original_id, wire))
}

/// RAII wrapper around a WinHTTP `HINTERNET` handle (`*mut c_void`).
struct OwnedHinternet {
    raw: NonNull<c_void>,
}

// SAFETY: WinHTTP session and connection handles are documented by Microsoft as thread-safe
// for concurrent `WinHttpOpenRequest` calls across threads.
unsafe impl Send for OwnedHinternet {}
// SAFETY: Shared read-only handle pointers are passed to thread-safe WinHTTP APIs.
unsafe impl Sync for OwnedHinternet {}

impl OwnedHinternet {
    /// Wraps a raw WinHTTP handle returned by `WinHttpOpen`, `WinHttpConnect`, or `WinHttpOpenRequest`.
    fn from_raw(ptr: *mut c_void, context: &'static str) -> DnsResult<Self> {
        NonNull::new(ptr).map(|raw| Self { raw }).ok_or_else(|| {
            WinError::from_windows(context, windows::core::Error::from_win32()).into()
        })
    }

    #[inline]
    fn as_ptr(&self) -> *mut c_void {
        self.raw.as_ptr()
    }
}

impl Drop for OwnedHinternet {
    fn drop(&mut self) {
        // SAFETY: `self.raw` is a valid WinHTTP handle owned uniquely by this wrapper and closed once.
        let _ = unsafe { WinHttpCloseHandle(self.raw.as_ptr()) };
    }
}

/// Pooled TLS DNS-over-HTTPS (RFC 8484) client backed by native Windows WinHTTP.
pub struct DohClient {
    // Declared BEFORE `session` so pooled connection handles drop before the parent session handle.
    connections: Mutex<FxHashMap<(String, u16), Arc<OwnedHinternet>>>,
    session: OwnedHinternet,
}

impl DohClient {
    /// Opens a persistent WinHTTP session with automatic proxy detection (falling back to direct).
    pub fn new(timeout_ms: u32) -> DnsResult<Self> {
        let agent = to_wide_null("win-dns/0.1 (RFC8484)");
        // SAFETY: `agent` is NUL-terminated UTF-16 and proxy pointers are null as required for automatic proxy mode.
        let mut raw = unsafe {
            WinHttpOpen(
                PCWSTR(agent.as_ptr()),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        };
        if raw.is_null() {
            // SAFETY: Fallback to direct `WINHTTP_ACCESS_TYPE_NO_PROXY` if WinHTTP auto-proxy service is unavailable.
            raw = unsafe {
                WinHttpOpen(
                    PCWSTR(agent.as_ptr()),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    0,
                )
            };
        }

        let session = OwnedHinternet::from_raw(raw, "WinHttpOpen")?;
        let timeout_i32 = i32::try_from(timeout_ms.clamp(100, 60_000)).unwrap_or(3_000);
        // SAFETY: `session` is a valid open WinHTTP session handle.
        unsafe {
            WinHttpSetTimeouts(
                session.as_ptr(),
                timeout_i32,
                timeout_i32,
                timeout_i32,
                timeout_i32,
            )
        }
        .map_err(|e| WinError::from_windows("WinHttpSetTimeouts(session)", e))?;

        Ok(Self {
            connections: Mutex::new(FxHashMap::default()),
            session,
        })
    }

    fn get_or_connect(&self, endpoint: &DohEndpoint) -> DnsResult<Arc<OwnedHinternet>> {
        let key = (endpoint.host.to_ascii_lowercase(), endpoint.port);
        {
            let guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(conn) = guard.get(&key) {
                return Ok(Arc::clone(conn));
            }
        }

        let host_wide = to_wide_null(&endpoint.host);
        // SAFETY: `self.session` is valid and `host_wide` is NUL-terminated UTF-16.
        let raw_conn = unsafe {
            WinHttpConnect(
                self.session.as_ptr(),
                PCWSTR(host_wide.as_ptr()),
                endpoint.port,
                0,
            )
        };
        let conn = Arc::new(OwnedHinternet::from_raw(raw_conn, "WinHttpConnect")?);

        let mut guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Arc::clone(guard.entry(key).or_insert(conn)))
    }

    /// Sends a single RFC 8484 POST query (`application/dns-message`) and returns the DNS wire response
    /// with the caller's original transaction ID restored.
    pub fn query_endpoint(
        &self,
        endpoint: &DohEndpoint,
        dns_wire_query: &[u8],
        timeout_ms: u32,
    ) -> DnsResult<Vec<u8>> {
        let (orig_id, body) = prepare_doh_wire_query(dns_wire_query)?;
        let body_len = u32::try_from(body.len())
            .map_err(|_| DnsError::MalformedPacket("DNS wire query exceeds u32 length"))?;

        let conn = self.get_or_connect(endpoint)?;
        let verb = to_wide_null("POST");
        let path = to_wide_null(&endpoint.path);
        let flags = if endpoint.use_tls {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };

        // SAFETY: `conn` is a valid WinHTTP connection handle; `verb` and `path` are NUL-terminated UTF-16.
        let raw_req = unsafe {
            WinHttpOpenRequest(
                conn.as_ptr(),
                PCWSTR(verb.as_ptr()),
                PCWSTR(path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                ptr::null(),
                flags,
            )
        };
        let req = OwnedHinternet::from_raw(raw_req, "WinHttpOpenRequest")?;

        let timeout_i32 = i32::try_from(timeout_ms.clamp(100, 60_000)).unwrap_or(3_000);
        // SAFETY: `req` is a valid open WinHTTP request handle.
        unsafe {
            WinHttpSetTimeouts(
                req.as_ptr(),
                timeout_i32,
                timeout_i32,
                timeout_i32,
                timeout_i32,
            )
        }
        .map_err(|e| WinError::from_windows("WinHttpSetTimeouts(request)", e))?;

        let headers_utf16: Vec<u16> = DOH_HEADERS_UTF8.encode_utf16().collect();
        // SAFETY: `req` is valid and `headers_utf16` is a valid UTF-16 slice with exact length.
        unsafe {
            WinHttpAddRequestHeaders(
                req.as_ptr(),
                &headers_utf16,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
        }
        .map_err(|e| WinError::from_windows("WinHttpAddRequestHeaders", e))?;

        // SAFETY: `req` is valid and `body` remains alive and immutable for the duration of `WinHttpSendRequest`.
        unsafe {
            WinHttpSendRequest(
                req.as_ptr(),
                None,
                Some(body.as_ptr().cast::<c_void>()),
                body_len,
                body_len,
                0,
            )
        }
        .map_err(|e| WinError::from_windows("WinHttpSendRequest", e))?;

        // SAFETY: `req` is valid and the request has been sent; `lpreserved` must be null.
        unsafe { WinHttpReceiveResponse(req.as_ptr(), ptr::null_mut()) }
            .map_err(|e| WinError::from_windows("WinHttpReceiveResponse", e))?;

        let mut status_code: u32 = 0;
        let mut status_len = u32::try_from(size_of::<u32>()).unwrap_or(4);
        // SAFETY: `req` has received headers and `status_code` is writable for `status_len` bytes.
        unsafe {
            WinHttpQueryHeaders(
                req.as_ptr(),
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut status_code as *mut u32).cast::<c_void>()),
                &mut status_len,
                ptr::null_mut(),
            )
        }
        .map_err(|e| WinError::from_windows("WinHttpQueryHeaders(STATUS_CODE)", e))?;

        if status_code != 200 {
            return Err(DnsError::Doh(format!(
                "DoH upstream '{}' returned HTTP {status_code}",
                endpoint.host
            )));
        }

        let mut out = Vec::with_capacity(512);
        loop {
            let mut available: u32 = 0;
            // SAFETY: `req` is valid and `available` is a valid mutable pointer.
            unsafe { WinHttpQueryDataAvailable(req.as_ptr(), &mut available) }
                .map_err(|e| WinError::from_windows("WinHttpQueryDataAvailable", e))?;

            if available == 0 {
                break;
            }
            let chunk_len = (available as usize).min(DOH_MAX_RESPONSE_BYTES.saturating_sub(out.len()));
            if chunk_len == 0 {
                return Err(DnsError::Doh("DoH response exceeded 64 KiB cap".to_owned()));
            }
            let chunk_u32 = u32::try_from(chunk_len).unwrap_or(4096);
            let old_len = out.len();
            out.resize(old_len + chunk_len, 0);

            let mut read: u32 = 0;
            // SAFETY: `out[old_len..]` has `chunk_len` writable bytes and `read` is a valid mutable pointer.
            unsafe {
                WinHttpReadData(
                    req.as_ptr(),
                    out.as_mut_ptr().add(old_len).cast::<c_void>(),
                    chunk_u32,
                    &mut read,
                )
            }
            .map_err(|e| WinError::from_windows("WinHttpReadData", e))?;

            out.truncate(old_len + (read as usize));
            if read == 0 {
                break;
            }
        }

        if out.len() < DNS_HEADER_LEN {
            return Err(DnsError::MalformedPacket("DoH response shorter than DNS header"));
        }
        rewrite_query_id(&mut out, orig_id)?;
        Ok(out)
    }

    /// Races multiple DoH endpoints concurrently using this pooled client and returns the fastest valid response.
    pub fn race_query(
        self: &Arc<Self>,
        upstreams: &[DohEndpoint],
        dns_wire_query: &[u8],
        timeout_ms: u32,
    ) -> DnsResult<Vec<u8>> {
        if upstreams.is_empty() {
            return Err(DnsError::NoUpstreams);
        }
        if upstreams.len() == 1 {
            return self.query_endpoint(&upstreams[0], dns_wire_query, timeout_ms);
        }

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let shared_query = Arc::new(dns_wire_query.to_vec());
        for ep in upstreams {
            let client = Arc::clone(self);
            let endpoint = ep.clone();
            let q = Arc::clone(&shared_query);
            let tx_clone = tx.clone();
            std::thread::spawn(move || {
                if let Ok(resp) = client.query_endpoint(&endpoint, &q, timeout_ms) {
                    let _ = tx_clone.send(resp);
                }
            });
        }
        drop(tx);

        rx.recv_timeout(std::time::Duration::from_millis(u64::from(
            timeout_ms.max(100),
        )))
        .map_err(|_| DnsError::UpstreamFailed)
    }
}

/// Convenience one-shot helper that parses DoH URLs and races them over pooled WinHTTP.
pub fn race_doh_query(
    upstreams: &[String],
    dns_wire_query: &[u8],
    timeout_ms: u32,
) -> DnsResult<Vec<u8>> {
    let mut parsed = Vec::with_capacity(upstreams.len());
    for url in upstreams {
        parsed.push(parse_doh_url(url)?);
    }
    let client = Arc::new(DohClient::new(timeout_ms)?);
    client.race_query(&parsed, dns_wire_query, timeout_ms)
}

/// Single-shot DoH domain resolution helper for CLI `doh-test`.
pub fn resolve_domain_doh(
    domain: &str,
    qtype: u16,
    upstream_url: &str,
    timeout_ms: u32,
) -> DnsResult<ResolveResult> {
    let endpoint = parse_doh_url(upstream_url)?;
    let id = 0x4D48u16;
    let query = build_query_packet(id, domain, qtype)?;
    let client = DohClient::new(timeout_ms)?;

    let t0 = Instant::now();
    let resp = client.query_endpoint(&endpoint, &query, timeout_ms)?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (rcode, answers) = parse_answer_records(&resp)?;

    Ok(ResolveResult {
        domain: domain.to_owned(),
        server: upstream_url.to_owned(),
        rcode,
        elapsed_ms,
        answers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_question;

    #[test]
    fn test_doh_url_parsing_variants_and_errors() {
        let cf = parse_doh_url("https://cloudflare-dns.com/dns-query").expect("cloudflare url");
        assert_eq!(cf.host, "cloudflare-dns.com");
        assert_eq!(cf.port, 443);
        assert_eq!(cf.path, "/dns-query");
        assert!(cf.use_tls);

        let custom = parse_doh_url("https://dns.quad9.net:8443/custom?edns=0").expect("custom port");
        assert_eq!(custom.host, "dns.quad9.net");
        assert_eq!(custom.port, 8443);
        assert_eq!(custom.path, "/custom?edns=0");
        assert!(custom.use_tls);

        let ipv6 = parse_doh_url("https://[2606:4700:4700::1111]:443").expect("ipv6 literal");
        assert_eq!(ipv6.host, "2606:4700:4700::1111");
        assert_eq!(ipv6.port, 443);
        assert_eq!(ipv6.path, "/dns-query");

        assert!(parse_doh_url("ftp://example.com/dns-query").is_err());
        assert!(parse_doh_url("https:///dns-query").is_err());
        assert!(parse_doh_url("https://example.com:notaport/dns-query").is_err());
    }

    #[test]
    fn test_rfc8484_wire_query_normalization() {
        let q = build_query_packet(0xCAFE, "example.com", 28).expect("build AAAA query");
        let (orig_id, normalized) = prepare_doh_wire_query(&q).expect("normalize query");
        assert_eq!(orig_id, 0xCAFE);
        assert_eq!(u16::from_be_bytes([normalized[0], normalized[1]]), 0);

        let parsed = parse_question(&normalized).expect("parse normalized wire query");
        assert_eq!(parsed.qname, "example.com");
        assert_eq!(parsed.qtype, 28);
        assert_eq!(parsed.qclass, 1);

        assert!(prepare_doh_wire_query(&[0u8; 4]).is_err());
    }

    #[test]
    fn test_doh_client_offline_error_handling_graceful() {
        // Connect to a closed local port so no internet access is required.
        let q = build_query_packet(0x1234, "offline.test", 1).expect("query");
        let res = race_doh_query(&["https://127.0.0.1:1/dns-query".to_owned()], &q, 200);
        assert!(res.is_err(), "unreachable local port must return Err cleanly");
    }
}
