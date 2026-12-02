#![cfg(windows)]

pub mod blocklist;
pub mod doh;
pub mod mdns;

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, RwLock};
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use win_safe::{OwnedHandle, WinError};
use windows::core::PWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const DNS_HEADER_LEN: usize = 12;
const DNS_MAX_UDP_PACKET: usize = 4096;
const DNS_MAX_NAME_LEN: usize = 255;
const DNS_MAX_PTR_HOPS: usize = 64;
const DNS_TYPE_OPT: u16 = 41;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Malformed DNS packet: {0}")]
    MalformedPacket(&'static str),

    #[error("No upstream DNS servers configured")]
    NoUpstreams,

    #[error("All upstream DNS queries timed out or failed")]
    UpstreamFailed,

    #[error("Windows IpHelper API '{func}' failed with error code {code}")]
    IpHelper { func: &'static str, code: u32 },

    #[error("DoH error: {0}")]
    Doh(String),
}

pub type DnsResult<T> = Result<T, DnsError>;

pub use blocklist::{build_blocked_nxdomain_reply, BlockCheckReport, BlocklistTrie};
pub use doh::{
    parse_doh_url, prepare_doh_wire_query, race_doh_query, resolve_domain_doh, DohClient,
    DohEndpoint,
};
pub use mdns::{is_mdns_local_domain, resolve_mdns_local, MdnsCache, MdnsResolveResult};

// ============================================================================
// RFC 1035 Zero-Panic DNS Wire Parser & Rewriter
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DnsCacheKey {
    pub qname_lower: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

impl DnsQuestion {
    #[inline]
    pub fn cache_key(&self) -> DnsCacheKey {
        DnsCacheKey {
            qname_lower: self.qname.to_ascii_lowercase(),
            qtype: self.qtype,
            qclass: self.qclass,
        }
    }
}

#[inline]
fn read_u16_be(buf: &[u8], off: usize) -> DnsResult<u16> {
    let slice = buf
        .get(off..off + 2)
        .ok_or(DnsError::MalformedPacket("unexpected EOF reading u16"))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_be(buf: &[u8], off: usize) -> DnsResult<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or(DnsError::MalformedPacket("unexpected EOF reading u32"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parses an RFC 1035 domain name starting at `start` (handling compression pointers safely).
/// Returns `(decoded_name, offset_after_name_in_stream)`.
pub fn parse_dns_name(packet: &[u8], start: usize) -> DnsResult<(String, usize)> {
    let mut name = String::with_capacity(64);
    let mut pos = start;
    let mut end_pos = start;
    let mut jumped = false;
    let mut hops = 0usize;

    loop {
        let len_byte = *packet
            .get(pos)
            .ok_or(DnsError::MalformedPacket("truncated domain label"))?;

        if len_byte == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }

        match len_byte & 0xC0 {
            0xC0 => {
                let second = *packet
                    .get(pos + 1)
                    .ok_or(DnsError::MalformedPacket("truncated compression pointer"))?;
                let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(second);
                if ptr >= packet.len() {
                    return Err(DnsError::MalformedPacket("compression pointer out of bounds"));
                }
                if !jumped {
                    end_pos = pos + 2;
                    jumped = true;
                }
                hops += 1;
                if hops > DNS_MAX_PTR_HOPS {
                    return Err(DnsError::MalformedPacket("compression pointer loop detected"));
                }
                pos = ptr;
            }
            0x00 => {
                let label_len = usize::from(len_byte);
                let label_start = pos + 1;
                let label_end = label_start
                    .checked_add(label_len)
                    .ok_or(DnsError::MalformedPacket("label length overflow"))?;
                let label = packet
                    .get(label_start..label_end)
                    .ok_or(DnsError::MalformedPacket("label extends past packet end"))?;

                if !name.is_empty() {
                    name.push('.');
                }
                if name.len() + label_len > DNS_MAX_NAME_LEN {
                    return Err(DnsError::MalformedPacket("domain name exceeds 255 bytes"));
                }
                for &b in label {
                    if b.is_ascii() && !b.is_ascii_control() {
                        name.push(b as char);
                    } else {
                        name.push('?');
                    }
                }
                pos = label_end;
            }
            _ => {
                return Err(DnsError::MalformedPacket("invalid RFC 1035 label type bits"));
            }
        }
    }

    Ok((name, end_pos))
}

/// Skips an RFC 1035 domain name without allocating a `String`.
fn skip_dns_name(packet: &[u8], start: usize) -> DnsResult<usize> {
    let mut pos = start;
    let mut steps = 0usize;
    loop {
        let b = *packet
            .get(pos)
            .ok_or(DnsError::MalformedPacket("truncated name while skipping"))?;
        if b == 0 {
            return Ok(pos + 1);
        }
        match b & 0xC0 {
            0xC0 => {
                if pos + 2 > packet.len() {
                    return Err(DnsError::MalformedPacket("truncated pointer while skipping"));
                }
                return Ok(pos + 2);
            }
            0x00 => {
                pos = pos
                    .checked_add(1 + usize::from(b))
                    .ok_or(DnsError::MalformedPacket("label skip overflow"))?;
                if pos > packet.len() {
                    return Err(DnsError::MalformedPacket("label exceeds packet end"));
                }
            }
            _ => return Err(DnsError::MalformedPacket("invalid label prefix")),
        }
        steps += 1;
        if steps > DNS_MAX_NAME_LEN {
            return Err(DnsError::MalformedPacket("name label count limit exceeded"));
        }
    }
}

/// Parses the first question in a DNS packet.
pub fn parse_question(packet: &[u8]) -> DnsResult<DnsQuestion> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("packet shorter than 12-byte header"));
    }
    let id = read_u16_be(packet, 0)?;
    let flags = read_u16_be(packet, 2)?;
    let qdcount = read_u16_be(packet, 4)?;
    if qdcount == 0 {
        return Err(DnsError::MalformedPacket("QDCOUNT is zero"));
    }

    let (qname, after_name) = parse_dns_name(packet, DNS_HEADER_LEN)?;
    let qtype = read_u16_be(packet, after_name)?;
    let qclass = read_u16_be(packet, after_name + 2)?;

    Ok(DnsQuestion {
        id,
        flags,
        qname,
        qtype,
        qclass,
        end_offset: after_name + 4,
    })
}

/// Rewrites the 2-byte big-endian transaction ID at bytes `[0..2]`.
#[inline]
pub fn rewrite_query_id(packet: &mut [u8], new_id: u16) -> DnsResult<()> {
    if packet.len() < 2 {
        return Err(DnsError::MalformedPacket("packet too short for transaction ID"));
    }
    let bytes = new_id.to_be_bytes();
    packet[0] = bytes[0];
    packet[1] = bytes[1];
    Ok(())
}

/// Extracts the minimum TTL across answer RRs (or authority RRs when ANCOUNT == 0).
/// Skips EDNS OPT pseudo-records (`TYPE = 41`).
pub fn extract_min_ttl(packet: &[u8]) -> DnsResult<Option<u32>> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("packet shorter than header"));
    }
    let qdcount = read_u16_be(packet, 4)?;
    let ancount = read_u16_be(packet, 6)?;
    let nscount = read_u16_be(packet, 8)?;

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos
            .checked_add(4)
            .ok_or(DnsError::MalformedPacket("question section overflow"))?;
        if pos > packet.len() {
            return Err(DnsError::MalformedPacket("truncated question section"));
        }
    }

    let mut min_ttl: Option<u32> = None;
    let rr_count = if ancount > 0 { ancount } else { nscount };

    for _ in 0..rr_count {
        pos = skip_dns_name(packet, pos)?;
        let rtype = read_u16_be(packet, pos)?;
        let _rclass = read_u16_be(packet, pos + 2)?;
        let ttl = read_u32_be(packet, pos + 4)?;
        let rdlen = usize::from(read_u16_be(packet, pos + 8)?);
        pos = pos
            .checked_add(10 + rdlen)
            .ok_or(DnsError::MalformedPacket("RR length overflow"))?;
        if pos > packet.len() {
            return Err(DnsError::MalformedPacket("truncated RR rdata"));
        }
        if rtype != DNS_TYPE_OPT {
            min_ttl = Some(match min_ttl {
                Some(cur) => cur.min(ttl),
                None => ttl,
            });
        }
    }

    Ok(min_ttl)
}

/// Decrements all non-OPT RR TTLs in a cached DNS response by `elapsed_secs` (clamping non-zero TTLs to `>= 1`).
pub fn rewrite_response_ttls(packet: &mut [u8], elapsed_secs: u32) -> DnsResult<()> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("packet shorter than header"));
    }
    let qdcount = read_u16_be(packet, 4)?;
    let ancount = read_u16_be(packet, 6)?;
    let nscount = read_u16_be(packet, 8)?;
    let arcount = read_u16_be(packet, 10)?;

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos
            .checked_add(4)
            .ok_or(DnsError::MalformedPacket("question overflow"))?;
        if pos > packet.len() {
            return Err(DnsError::MalformedPacket("truncated question"));
        }
    }

    let total_rrs = usize::from(ancount) + usize::from(nscount) + usize::from(arcount);
    for _ in 0..total_rrs {
        pos = skip_dns_name(packet, pos)?;
        let rtype = read_u16_be(packet, pos)?;
        let ttl = read_u32_be(packet, pos + 4)?;
        let rdlen = usize::from(read_u16_be(packet, pos + 8)?);
        let next_pos = pos
            .checked_add(10 + rdlen)
            .ok_or(DnsError::MalformedPacket("RR overflow"))?;
        if next_pos > packet.len() {
            return Err(DnsError::MalformedPacket("truncated RR"));
        }

        if rtype != DNS_TYPE_OPT && ttl > 0 {
            let new_ttl = ttl.saturating_sub(elapsed_secs).max(1);
            packet[pos + 4..pos + 8].copy_from_slice(&new_ttl.to_be_bytes());
        }
        pos = next_pos;
    }

    Ok(())
}

/// Builds a standard recursive RFC 1035 query packet for `(domain, qtype)`.
pub fn build_query_packet(id: u16, domain: &str, qtype: u16) -> DnsResult<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > DNS_MAX_NAME_LEN {
        return Err(DnsError::MalformedPacket("invalid domain name"));
    }

    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::MalformedPacket("invalid DNS label length"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // Root label
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(buf)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveResult {
    pub domain: String,
    pub server: String,
    pub rcode: u8,
    pub elapsed_ms: f64,
    pub answers: Vec<ResolvedRecord>,
}

/// Parses human-readable answer records (`A`, `AAAA`, `CNAME`, `TXT`, or hex fallback) from a wire response.
pub fn parse_answer_records(packet: &[u8]) -> DnsResult<(u8, Vec<ResolvedRecord>)> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("response shorter than header"));
    }
    let flags = read_u16_be(packet, 2)?;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = read_u16_be(packet, 4)?;
    let ancount = read_u16_be(packet, 6)?;

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos
            .checked_add(4)
            .ok_or(DnsError::MalformedPacket("question overflow"))?;
        if pos > packet.len() {
            return Err(DnsError::MalformedPacket("truncated question"));
        }
    }

    let mut out = Vec::with_capacity(usize::from(ancount));
    for _ in 0..ancount {
        let (name, after_name) = parse_dns_name(packet, pos)?;
        let rtype = read_u16_be(packet, after_name)?;
        let ttl = read_u32_be(packet, after_name + 4)?;
        let rdlen = usize::from(read_u16_be(packet, after_name + 8)?);
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(DnsError::MalformedPacket("rdata overflow"))?;
        let rdata = packet
            .get(rdata_start..rdata_end)
            .ok_or(DnsError::MalformedPacket("truncated rdata"))?;

        let formatted = match rtype {
            1 if rdlen == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                Ipv6Addr::from(octets).to_string()
            }
            5 | 2 | 12 => parse_dns_name(packet, rdata_start)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| format!("{} bytes", rdlen)),
            16 => {
                let mut txt = String::new();
                let mut idx = 0;
                while idx < rdata.len() {
                    let seg_len = usize::from(rdata[idx]);
                    idx += 1;
                    let end = (idx + seg_len).min(rdata.len());
                    txt.push_str(&String::from_utf8_lossy(&rdata[idx..end]));
                    idx = end;
                }
                txt
            }
            _ => format!("len={rdlen}"),
        };

        out.push(ResolvedRecord {
            name,
            rtype,
            ttl,
            data: formatted,
        });
        pos = rdata_end;
    }

    Ok((rcode, out))
}

// ============================================================================
// Thread-Safe DNS Cache (FxHashMap + RwLock + <10% TTL Prefetch / SWR)
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct DnsCacheConfig {
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub stale_grace: Duration,
    pub max_entries: usize,
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            min_ttl: Duration::from_secs(30),
            max_ttl: Duration::from_secs(86_400),
            stale_grace: Duration::from_secs(300),
            max_entries: 16_384,
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    response: Vec<u8>,
    inserted_at: Instant,
    effective_ttl: Duration,
    prefetch_inflight: Arc<AtomicBool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    Hit {
        packet: Vec<u8>,
        remaining_ttl: u32,
        should_prefetch: bool,
    },
    StaleHit {
        packet: Vec<u8>,
        should_prefetch: bool,
    },
    Miss,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DnsCacheStats {
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    pub prefetches: u64,
    pub entries: usize,
}

pub struct DnsCache {
    cfg: DnsCacheConfig,
    map: RwLock<FxHashMap<DnsCacheKey, CacheEntry>>,
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    prefetches: AtomicU64,
}

impl DnsCache {
    pub fn new(cfg: DnsCacheConfig) -> Self {
        Self {
            cfg,
            map: RwLock::new(FxHashMap::default()),
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prefetches: AtomicU64::new(0),
        }
    }

    /// Looks up a cached response at `now`, rewriting its transaction ID and decrementing TTLs.
    /// Triggers `should_prefetch = true` once when `<10%` of TTL remains or inside `stale_grace`.
    pub fn lookup_at(&self, key: &DnsCacheKey, query_id: u16, now: Instant) -> CacheLookup {
        let guard = self.map.read().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return CacheLookup::Miss;
        };

        let elapsed = now.saturating_duration_since(entry.inserted_at);
        if elapsed < entry.effective_ttl {
            let remaining = entry.effective_ttl.saturating_sub(elapsed);
            // Trigger prefetch when strictly less than 10% of effective TTL remains.
            let threshold = entry.effective_ttl / 10;
            let should_prefetch = remaining <= threshold
                && !entry.prefetch_inflight.swap(true, Ordering::AcqRel);
            if should_prefetch {
                self.prefetches.fetch_add(1, Ordering::Relaxed);
            }

            let mut packet = entry.response.clone();
            let _ = rewrite_query_id(&mut packet, query_id);
            let _ = rewrite_response_ttls(&mut packet, elapsed.as_secs() as u32);
            self.hits.fetch_add(1, Ordering::Relaxed);

            return CacheLookup::Hit {
                packet,
                remaining_ttl: remaining.as_secs().max(1) as u32,
                should_prefetch,
            };
        }

        // Stale-while-revalidate window: serve stale immediately with TTL=1 and refresh async.
        if elapsed < entry.effective_ttl.saturating_add(self.cfg.stale_grace) {
            let should_prefetch = !entry.prefetch_inflight.swap(true, Ordering::AcqRel);
            if should_prefetch {
                self.prefetches.fetch_add(1, Ordering::Relaxed);
            }
            let mut packet = entry.response.clone();
            let _ = rewrite_query_id(&mut packet, query_id);
            let _ = rewrite_response_ttls(&mut packet, u32::MAX / 2);
            self.stale_hits.fetch_add(1, Ordering::Relaxed);
            return CacheLookup::StaleHit {
                packet,
                should_prefetch,
            };
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        CacheLookup::Miss
    }

    pub fn lookup(&self, key: &DnsCacheKey, query_id: u16) -> CacheLookup {
        self.lookup_at(key, query_id, Instant::now())
    }

    /// Inserts a validated DNS wire response, clamping its TTL to `[min_ttl, max_ttl]`.
    pub fn insert_at(&self, key: DnsCacheKey, response: Vec<u8>, now: Instant) {
        let raw_ttl = extract_min_ttl(&response).ok().flatten().unwrap_or(0);
        let clamped = Duration::from_secs(u64::from(raw_ttl))
            .clamp(self.cfg.min_ttl, self.cfg.max_ttl);

        let mut guard = self.map.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= self.cfg.max_entries && !guard.contains_key(&key) {
            // Evict expired entries first; if still full, drop oldest 10%.
            let grace = self.cfg.stale_grace;
            guard.retain(|_, v| {
                now.saturating_duration_since(v.inserted_at) < v.effective_ttl + grace
            });
            if guard.len() >= self.cfg.max_entries {
                let to_drop = (self.cfg.max_entries / 10).max(1);
                let mut oldest: Vec<(DnsCacheKey, Instant)> = guard
                    .iter()
                    .map(|(k, v)| (k.clone(), v.inserted_at))
                    .collect();
                oldest.sort_by_key(|&(_, ts)| ts);
                for (k, _) in oldest.into_iter().take(to_drop) {
                    guard.remove(&k);
                }
            }
        }

        guard.insert(
            key,
            CacheEntry {
                response,
                inserted_at: now,
                effective_ttl: clamped,
                prefetch_inflight: Arc::new(AtomicBool::new(false)),
            },
        );
    }

    pub fn insert(&self, key: DnsCacheKey, response: Vec<u8>) {
        self.insert_at(key, response, Instant::now());
    }

    pub fn clear_prefetch_flag(&self, key: &DnsCacheKey) {
        let guard = self.map.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(key) {
            entry.prefetch_inflight.store(false, Ordering::Release);
        }
    }

    pub fn stats(&self) -> DnsCacheStats {
        let entries = self.map.read().unwrap_or_else(|e| e.into_inner()).len();
        DnsCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            prefetches: self.prefetches.load(Ordering::Relaxed),
            entries,
        }
    }
}

// ============================================================================
// UDP Forwarder (Sequential & Racing) + Proxy Server + Mock Benchmark
// ============================================================================

fn query_single_upstream(
    upstream: SocketAddr,
    query: &[u8],
    expected_id: u16,
    timeout: Duration,
) -> DnsResult<Vec<u8>> {
    let bind_addr: SocketAddr = if upstream.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.send_to(query, upstream)?;

    let mut buf = vec![0u8; DNS_MAX_UDP_PACKET];
    let (n, _) = sock.recv_from(&mut buf)?;
    if n < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("upstream response truncated"));
    }
    let resp_id = read_u16_be(&buf[..n], 0)?;
    if resp_id != expected_id {
        return Err(DnsError::MalformedPacket("upstream transaction ID mismatch"));
    }
    buf.truncate(n);
    Ok(buf)
}

/// Forwards a DNS query to upstreams sequentially or concurrently (`race = true`).
pub fn forward_query(
    query: &[u8],
    upstreams: &[SocketAddr],
    race: bool,
    timeout: Duration,
) -> DnsResult<Vec<u8>> {
    if upstreams.is_empty() {
        return Err(DnsError::NoUpstreams);
    }
    let expected_id = read_u16_be(query, 0)?;

    if !race || upstreams.len() == 1 {
        for &up in upstreams {
            if let Ok(resp) = query_single_upstream(up, query, expected_id, timeout) {
                return Ok(resp);
            }
        }
        return Err(DnsError::UpstreamFailed);
    }

    // Racing mode: return immediately on the first valid response without blocking on slow stragglers.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let shared_query = Arc::new(query.to_vec());
    for &up in upstreams {
        let tx_clone = tx.clone();
        let q_clone = Arc::clone(&shared_query);
        std::thread::spawn(move || {
            if let Ok(resp) = query_single_upstream(up, &q_clone, expected_id, timeout) {
                let _ = tx_clone.send(resp);
            }
        });
    }
    drop(tx);

    rx.recv_timeout(timeout).map_err(|_| DnsError::UpstreamFailed)
}

/// Single-shot DNS resolver (`resolve <domain> [--server ...]`).
pub fn resolve_domain(
    domain: &str,
    qtype: u16,
    server: SocketAddr,
    timeout: Duration,
) -> DnsResult<ResolveResult> {
    let id = (Instant::now().elapsed().subsec_nanos() as u16) ^ 0x5A3C;
    let query = build_query_packet(id, domain, qtype)?;
    let t0 = Instant::now();
    let resp = query_single_upstream(server, &query, id, timeout)?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (rcode, answers) = parse_answer_records(&resp)?;

    Ok(ResolveResult {
        domain: domain.to_owned(),
        server: server.to_string(),
        rcode,
        elapsed_ms,
        answers,
    })
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub bind_addr: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
    pub race: bool,
    pub upstream_timeout: Duration,
    pub cache_cfg: DnsCacheConfig,
    pub max_requests: Option<u64>,
    pub blocklist: Option<Arc<BlocklistTrie>>,
    pub doh_upstreams: Vec<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 5353)),
            upstreams: Vec::new(),
            race: false,
            upstream_timeout: Duration::from_secs(2),
            cache_cfg: DnsCacheConfig::default(),
            max_requests: None,
            blocklist: None,
            doh_upstreams: Vec::new(),
        }
    }
}

pub struct DnsProxyHandle {
    pub local_addr: SocketAddr,
    pub cache: Arc<DnsCache>,
    pub shutdown: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<DnsResult<u64>>>,
}

impl DnsProxyHandle {
    pub fn stop(mut self) -> DnsResult<u64> {
        self.shutdown.store(true, Ordering::Release);
        match self.join.take() {
            Some(h) => h.join().unwrap_or(Ok(0)),
            None => Ok(0),
        }
    }
}

/// Runs the UDP proxy synchronously until `shutdown` is set or `max_requests` is reached.
pub fn serve_udp_proxy(
    cfg: ProxyConfig,
    cache: Arc<DnsCache>,
    shutdown: Arc<AtomicBool>,
) -> DnsResult<u64> {
    if cfg.upstreams.is_empty() && cfg.doh_upstreams.is_empty() {
        return Err(DnsError::NoUpstreams);
    }
    let socket = UdpSocket::bind(cfg.bind_addr)?;
    serve_on_bound_socket(socket, cfg, cache, shutdown)
}

/// Starts the UDP proxy on a background thread and returns its bound address + shutdown handle.
pub fn start_udp_proxy_background(cfg: ProxyConfig) -> DnsResult<DnsProxyHandle> {
    if cfg.upstreams.is_empty() && cfg.doh_upstreams.is_empty() {
        return Err(DnsError::NoUpstreams);
    }
    let socket = UdpSocket::bind(cfg.bind_addr)?;
    let local_addr = socket.local_addr()?;
    let cache = Arc::new(DnsCache::new(cfg.cache_cfg));
    let shutdown = Arc::new(AtomicBool::new(false));

    let cache_bg = Arc::clone(&cache);
    let shutdown_bg = Arc::clone(&shutdown);
    let join = std::thread::spawn(move || serve_on_bound_socket(socket, cfg, cache_bg, shutdown_bg));

    Ok(DnsProxyHandle {
        local_addr,
        cache,
        shutdown,
        join: Some(join),
    })
}

fn forward_upstream_or_doh(
    query: &[u8],
    upstreams: &[SocketAddr],
    doh_endpoints: &[DohEndpoint],
    doh_client: Option<&Arc<DohClient>>,
    race: bool,
    timeout: Duration,
) -> DnsResult<Vec<u8>> {
    if let (Some(client), false) = (doh_client, doh_endpoints.is_empty()) {
        let timeout_ms = u32::try_from(timeout.as_millis().clamp(100, 60_000)).unwrap_or(2_000);
        if let Ok(resp) = client.race_query(doh_endpoints, query, timeout_ms) {
            return Ok(resp);
        }
        if upstreams.is_empty() {
            return Err(DnsError::UpstreamFailed);
        }
    }
    forward_query(query, upstreams, race, timeout)
}

fn serve_on_bound_socket(
    socket: UdpSocket,
    cfg: ProxyConfig,
    cache: Arc<DnsCache>,
    shutdown: Arc<AtomicBool>,
) -> DnsResult<u64> {
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    let mut buf = [0u8; DNS_MAX_UDP_PACKET];
    let upstreams = Arc::new(cfg.upstreams);
    let blocklist = cfg.blocklist;

    let mut parsed_doh = Vec::with_capacity(cfg.doh_upstreams.len());
    for url in &cfg.doh_upstreams {
        parsed_doh.push(parse_doh_url(url)?);
    }
    let doh_endpoints = Arc::new(parsed_doh);
    let doh_client = if doh_endpoints.is_empty() {
        None
    } else {
        let timeout_ms =
            u32::try_from(cfg.upstream_timeout.as_millis().clamp(100, 60_000)).unwrap_or(2_000);
        Some(Arc::new(DohClient::new(timeout_ms)?))
    };

    let mut handled: u64 = 0;

    while !shutdown.load(Ordering::Acquire) {
        if let Some(limit) = cfg.max_requests {
            if handled >= limit {
                break;
            }
        }

        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(DnsError::Io(e)),
        };

        let req_bytes = &buf[..n];
        let Ok(question) = parse_question(req_bytes) else {
            continue;
        };
        handled += 1;

        if let Some(ref bl) = blocklist {
            if bl.contains_host(&question.qname) {
                if let Some(reply) = build_blocked_nxdomain_reply(req_bytes) {
                    let _ = socket.send_to(&reply, peer);
                }
                continue;
            }
        }

        let key = question.cache_key();
        match cache.lookup(&key, question.id) {
            CacheLookup::Hit {
                packet,
                should_prefetch,
                ..
            }
            | CacheLookup::StaleHit {
                packet,
                should_prefetch,
            } => {
                let _ = socket.send_to(&packet, peer);
                if should_prefetch {
                    let q_owned = req_bytes.to_vec();
                    let ups = Arc::clone(&upstreams);
                    let doh_eps = Arc::clone(&doh_endpoints);
                    let doh_ref = doh_client.clone();
                    let cache_ref = Arc::clone(&cache);
                    let key_owned = key;
                    let race = cfg.race;
                    let timeout = cfg.upstream_timeout;
                    std::thread::spawn(move || {
                        if let Ok(fresh) = forward_upstream_or_doh(
                            &q_owned,
                            &ups,
                            &doh_eps,
                            doh_ref.as_ref(),
                            race,
                            timeout,
                        ) {
                            cache_ref.insert(key_owned, fresh);
                        } else {
                            cache_ref.clear_prefetch_flag(&key_owned);
                        }
                    });
                }
            }
            CacheLookup::Miss => {
                if let Ok(resp) = forward_upstream_or_doh(
                    req_bytes,
                    &upstreams,
                    &doh_endpoints,
                    doh_client.as_ref(),
                    cfg.race,
                    cfg.upstream_timeout,
                ) {
                    let _ = socket.send_to(&resp, peer);
                    // Only cache NOERROR (0) or NXDOMAIN (3) responses.
                    let rcode = read_u16_be(&resp, 2).unwrap_or(2) & 0x000F;
                    if rcode == 0 || rcode == 3 {
                        cache.insert(key, resp);
                    }
                }
            }
        }
    }

    Ok(handled)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub iterations: usize,
    pub simulated_upstream_delay_ms: u64,
    pub miss_p50_us: f64,
    pub hit_p50_us: f64,
    pub hit_p95_us: f64,
    pub speedup_factor: f64,
    pub cache_stats: DnsCacheStats,
}

/// Builds a minimal valid RFC 1035 A-record response for a given query packet.
pub fn build_mock_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32) -> DnsResult<Vec<u8>> {
    let q = parse_question(query)?;
    let mut resp = Vec::with_capacity(q.end_offset + 16);
    resp.extend_from_slice(&q.id.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(&query[DNS_HEADER_LEN..q.end_offset]);
    // Answer: compression pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL, RDLEN=4, IP
    resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    Ok(resp)
}

/// Self-contained local benchmark comparing cold cache misses (against mock UDP upstream) vs warm cache hits.
pub fn run_self_benchmark(iterations: usize, mock_delay_ms: u64) -> DnsResult<BenchReport> {
    let mock_sock = UdpSocket::bind("127.0.0.1:0")?;
    mock_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    let mock_addr = mock_sock.local_addr()?;
    let mock_stop = Arc::new(AtomicBool::new(false));
    let mock_stop_bg = Arc::clone(&mock_stop);

    let mock_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !mock_stop_bg.load(Ordering::Acquire) {
            if let Ok((n, peer)) = mock_sock.recv_from(&mut buf) {
                if mock_delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(mock_delay_ms));
                }
                if let Ok(resp) = build_mock_a_response(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 300) {
                    let _ = mock_sock.send_to(&resp, peer);
                }
            }
        }
    });

    let proxy = start_udp_proxy_background(ProxyConfig {
        bind_addr: "127.0.0.1:0".parse().expect("valid addr"),
        upstreams: vec![mock_addr],
        race: false,
        upstream_timeout: Duration::from_secs(2),
        cache_cfg: DnsCacheConfig::default(),
        max_requests: None,
        blocklist: None,
        doh_upstreams: Vec::new(),
    })?;

    let client = UdpSocket::bind("127.0.0.1:0")?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut recv_buf = [0u8; 512];

    let miss_iters = iterations.clamp(5, 30);
    let mut miss_us = Vec::with_capacity(miss_iters);
    for i in 0..miss_iters {
        let q = build_query_packet((i + 1) as u16, &format!("miss-{i}.bench.local"), 1)?;
        let t0 = Instant::now();
        client.send_to(&q, proxy.local_addr)?;
        let _ = client.recv_from(&mut recv_buf)?;
        miss_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }

    let hit_iters = iterations.max(50);
    let mut hit_us = Vec::with_capacity(hit_iters);
    for i in 0..hit_iters {
        let q = build_query_packet((1000 + i) as u16, "miss-0.bench.local", 1)?;
        let t0 = Instant::now();
        client.send_to(&q, proxy.local_addr)?;
        let _ = client.recv_from(&mut recv_buf)?;
        hit_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }

    let stats = proxy.cache.stats();
    let _ = proxy.stop();
    mock_stop.store(true, Ordering::Release);
    let _ = mock_thread.join();

    miss_us.sort_by(|a, b| a.total_cmp(b));
    hit_us.sort_by(|a, b| a.total_cmp(b));
    let miss_p50 = miss_us[miss_us.len() / 2];
    let hit_p50 = hit_us[hit_us.len() / 2];
    let hit_p95 = hit_us[(hit_us.len() * 95 / 100).min(hit_us.len() - 1)];

    Ok(BenchReport {
        iterations: hit_iters,
        simulated_upstream_delay_ms: mock_delay_ms,
        miss_p50_us: miss_p50,
        hit_p50_us: hit_p50,
        hit_p95_us: hit_p95,
        speedup_factor: if hit_p50 > 0.0 { miss_p50 / hit_p50 } else { 0.0 },
        cache_stats: stats,
    })
}

// ============================================================================
// Active Socket Table Inspector (GetExtendedTcpTable / GetExtendedUdpTable)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketEntry {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: Option<String>,
    pub pid: u32,
    pub process_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSocketSummary {
    pub pid: u32,
    pub process_name: String,
    pub tcp_count: usize,
    pub udp_count: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketTableReport {
    pub total_tcp: usize,
    pub total_udp: usize,
    pub top_processes: Vec<ProcessSocketSummary>,
    pub sockets: Vec<SocketEntry>,
}

#[inline]
fn decode_win_port(raw_port: u32) -> u16 {
    // Windows stores the 16-bit port in network byte order inside the low 2 bytes of `u32`.
    u16::from_be_bytes([(raw_port & 0xFF) as u8, ((raw_port >> 8) & 0xFF) as u8])
}

#[inline]
fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn lookup_process_name(pid: u32, cache: &mut HashMap<u32, String>) -> String {
    if let Some(existing) = cache.get(&pid) {
        return existing.clone();
    }
    let resolved = match pid {
        0 => "System Idle Process".to_owned(),
        4 => "System".to_owned(),
        _ => query_process_image_name(pid).unwrap_or_else(|| format!("pid:{pid}")),
    };
    cache.insert(pid, resolved.clone());
    resolved
}

fn query_process_image_name(pid: u32) -> Option<String> {
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is safe for any PID.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // SAFETY: `raw` was just returned by `OpenProcess`.
    let handle = unsafe { OwnedHandle::from_raw(raw, "OpenProcess(socket_owner)") }.ok()?;

    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `handle` is valid; `buf` is writable for `len` UTF-16 code units.
    unsafe {
        QueryFullProcessImageNameW(
            handle.raw(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;

    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let base = full.rsplit('\\').next().unwrap_or(&full);
    Some(base.to_owned())
}

fn query_tcp_v4(out: &mut Vec<SocketEntry>, names: &mut HashMap<u32, String>) -> DnsResult<()> {
    let mut size: u32 = 0;
    // SAFETY: Initial size probe with `None` buffer is the documented IpHelper pattern.
    let rc = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
        return Err(DnsError::IpHelper {
            func: "GetExtendedTcpTable(AF_INET)",
            code: rc,
        });
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u32; (size as usize).div_ceil(size_of::<u32>()) + 16];
    for _ in 0..3 {
        let mut cap = (buf.len() * size_of::<u32>()) as u32;
        // SAFETY: `buf` is 4-byte aligned (matching `MIB_TCPTABLE_OWNER_PID`) and writable for `cap` bytes.
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut cap,
                false,
                u32::from(AF_INET.0),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((cap as usize).div_ceil(size_of::<u32>()) + 32, 0);
            continue;
        }
        if status != NO_ERROR.0 {
            return Err(DnsError::IpHelper {
                func: "GetExtendedTcpTable(AF_INET)",
                code: status,
            });
        }

        let total_bytes = buf.len() * size_of::<u32>();
        if total_bytes < size_of::<u32>() {
            return Ok(());
        }
        let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        // SAFETY: `buf` is 4-byte aligned and initialized across `cap` bytes by `GetExtendedTcpTable`.
        let num_entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
        let rows_offset = size_of::<u32>();
        let needed = rows_offset.saturating_add(num_entries.saturating_mul(size_of::<MIB_TCPROW_OWNER_PID>()));
        if total_bytes < needed {
            return Ok(());
        }
        // SAFETY: `rows_ptr` points to `num_entries` initialized `MIB_TCPROW_OWNER_PID` entries within `buf`.
        let rows = unsafe {
            let rows_ptr = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>();
            std::slice::from_raw_parts(rows_ptr, num_entries)
        };

        for row in rows {
            let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
            let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
            let pname = lookup_process_name(row.dwOwningPid, names);
            out.push(SocketEntry {
                protocol: "TCP4".to_owned(),
                local_addr: local_ip.to_string(),
                local_port: decode_win_port(row.dwLocalPort),
                remote_addr: Some(remote_ip.to_string()),
                remote_port: Some(decode_win_port(row.dwRemotePort)),
                state: Some(tcp_state_name(row.dwState).to_owned()),
                pid: row.dwOwningPid,
                process_name: pname,
            });
        }
        return Ok(());
    }
    Ok(())
}

fn query_tcp_v6(out: &mut Vec<SocketEntry>, names: &mut HashMap<u32, String>) -> DnsResult<()> {
    let mut size: u32 = 0;
    // SAFETY: Initial size probe with `None` buffer.
    let rc = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET6.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
        return Ok(()); // IPv6 may be disabled on host
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u32; (size as usize).div_ceil(size_of::<u32>()) + 32];
    for _ in 0..3 {
        let mut cap = (buf.len() * size_of::<u32>()) as u32;
        // SAFETY: `buf` is 4-byte aligned and writable for `cap` bytes.
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut cap,
                false,
                u32::from(AF_INET6.0),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((cap as usize).div_ceil(size_of::<u32>()) + 64, 0);
            continue;
        }
        if status != NO_ERROR.0 {
            return Ok(());
        }

        let total_bytes = buf.len() * size_of::<u32>();
        let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        // SAFETY: `buf` holds a valid `MIB_TCP6TABLE_OWNER_PID` header.
        let num_entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
        let rows_offset = size_of::<u32>();
        let needed = rows_offset.saturating_add(num_entries.saturating_mul(size_of::<MIB_TCP6ROW_OWNER_PID>()));
        if total_bytes < needed {
            return Ok(());
        }
        // SAFETY: `rows_ptr` points to `num_entries` valid `MIB_TCP6ROW_OWNER_PID` structs within `buf`.
        let rows = unsafe {
            let rows_ptr = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCP6ROW_OWNER_PID>();
            std::slice::from_raw_parts(rows_ptr, num_entries)
        };

        for row in rows {
            let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
            let pname = lookup_process_name(row.dwOwningPid, names);
            out.push(SocketEntry {
                protocol: "TCP6".to_owned(),
                local_addr: local_ip.to_string(),
                local_port: decode_win_port(row.dwLocalPort),
                remote_addr: Some(remote_ip.to_string()),
                remote_port: Some(decode_win_port(row.dwRemotePort)),
                state: Some(tcp_state_name(row.dwState).to_owned()),
                pid: row.dwOwningPid,
                process_name: pname,
            });
        }
        return Ok(());
    }
    Ok(())
}

fn query_udp_v4(out: &mut Vec<SocketEntry>, names: &mut HashMap<u32, String>) -> DnsResult<()> {
    let mut size: u32 = 0;
    // SAFETY: Size probe with `None` buffer.
    let rc = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET.0),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
        return Err(DnsError::IpHelper {
            func: "GetExtendedUdpTable(AF_INET)",
            code: rc,
        });
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u32; (size as usize).div_ceil(size_of::<u32>()) + 16];
    for _ in 0..3 {
        let mut cap = (buf.len() * size_of::<u32>()) as u32;
        // SAFETY: `buf` is 4-byte aligned and writable for `cap` bytes.
        let status = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut cap,
                false,
                u32::from(AF_INET.0),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((cap as usize).div_ceil(size_of::<u32>()) + 32, 0);
            continue;
        }
        if status != NO_ERROR.0 {
            return Err(DnsError::IpHelper {
                func: "GetExtendedUdpTable(AF_INET)",
                code: status,
            });
        }

        let total_bytes = buf.len() * size_of::<u32>();
        let table_ptr = buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
        // SAFETY: `buf` contains an initialized `MIB_UDPTABLE_OWNER_PID`.
        let num_entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
        let needed = size_of::<u32>()
            .saturating_add(num_entries.saturating_mul(size_of::<MIB_UDPROW_OWNER_PID>()));
        if total_bytes < needed {
            return Ok(());
        }
        // SAFETY: `rows_ptr` points to `num_entries` valid `MIB_UDPROW_OWNER_PID` entries.
        let rows = unsafe {
            let rows_ptr = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_UDPROW_OWNER_PID>();
            std::slice::from_raw_parts(rows_ptr, num_entries)
        };

        for row in rows {
            let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
            let pname = lookup_process_name(row.dwOwningPid, names);
            out.push(SocketEntry {
                protocol: "UDP4".to_owned(),
                local_addr: local_ip.to_string(),
                local_port: decode_win_port(row.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: None,
                pid: row.dwOwningPid,
                process_name: pname,
            });
        }
        return Ok(());
    }
    Ok(())
}

fn query_udp_v6(out: &mut Vec<SocketEntry>, names: &mut HashMap<u32, String>) -> DnsResult<()> {
    let mut size: u32 = 0;
    // SAFETY: Size probe with `None` buffer.
    let rc = unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET6.0),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
        return Ok(());
    }
    if size == 0 {
        return Ok(());
    }

    let mut buf = vec![0u32; (size as usize).div_ceil(size_of::<u32>()) + 32];
    for _ in 0..3 {
        let mut cap = (buf.len() * size_of::<u32>()) as u32;
        // SAFETY: `buf` is 4-byte aligned and writable for `cap` bytes.
        let status = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast::<c_void>()),
                &mut cap,
                false,
                u32::from(AF_INET6.0),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((cap as usize).div_ceil(size_of::<u32>()) + 64, 0);
            continue;
        }
        if status != NO_ERROR.0 {
            return Ok(());
        }

        let total_bytes = buf.len() * size_of::<u32>();
        let table_ptr = buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
        // SAFETY: `buf` contains an initialized `MIB_UDP6TABLE_OWNER_PID`.
        let num_entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
        let needed = size_of::<u32>()
            .saturating_add(num_entries.saturating_mul(size_of::<MIB_UDP6ROW_OWNER_PID>()));
        if total_bytes < needed {
            return Ok(());
        }
        // SAFETY: `rows_ptr` points to `num_entries` valid `MIB_UDP6ROW_OWNER_PID` entries.
        let rows = unsafe {
            let rows_ptr = std::ptr::addr_of!((*table_ptr).table).cast::<MIB_UDP6ROW_OWNER_PID>();
            std::slice::from_raw_parts(rows_ptr, num_entries)
        };

        for row in rows {
            let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            let pname = lookup_process_name(row.dwOwningPid, names);
            out.push(SocketEntry {
                protocol: "UDP6".to_owned(),
                local_addr: local_ip.to_string(),
                local_port: decode_win_port(row.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: None,
                pid: row.dwOwningPid,
                process_name: pname,
            });
        }
        return Ok(());
    }
    Ok(())
}

/// Enumerates active TCP/UDP IPv4+IPv6 sockets with owning PID and process name.
pub fn inspect_active_sockets(top_n: usize) -> DnsResult<SocketTableReport> {
    let mut sockets = Vec::with_capacity(256);
    let mut pid_names = HashMap::with_capacity(64);

    query_tcp_v4(&mut sockets, &mut pid_names)?;
    query_tcp_v6(&mut sockets, &mut pid_names)?;
    let total_tcp = sockets.len();

    query_udp_v4(&mut sockets, &mut pid_names)?;
    query_udp_v6(&mut sockets, &mut pid_names)?;
    let total_udp = sockets.len() - total_tcp;

    let mut per_pid: HashMap<u32, ProcessSocketSummary> = HashMap::new();
    for s in &sockets {
        let entry = per_pid.entry(s.pid).or_insert_with(|| ProcessSocketSummary {
            pid: s.pid,
            process_name: s.process_name.clone(),
            tcp_count: 0,
            udp_count: 0,
            total: 0,
        });
        if s.protocol.starts_with("TCP") {
            entry.tcp_count += 1;
        } else {
            entry.udp_count += 1;
        }
        entry.total += 1;
    }

    let mut top_processes: Vec<ProcessSocketSummary> = per_pid.into_values().collect();
    top_processes.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.pid.cmp(&b.pid)));
    if top_n > 0 {
        top_processes.truncate(top_n);
    }

    Ok(SocketTableReport {
        total_tcp,
        total_udp,
        top_processes,
        sockets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wire_parse_id_rewrite_and_ttl_decrement() {
        let q = build_query_packet(0xABCD, "Example.COM", 1).expect("build query");
        let parsed = parse_question(&q).expect("parse question");
        assert_eq!(parsed.id, 0xABCD);
        assert_eq!(parsed.qname, "Example.COM");
        assert_eq!(parsed.cache_key().qname_lower, "example.com");
        assert_eq!(parsed.qtype, 1);
        assert_eq!(parsed.qclass, 1);

        let mut resp = build_mock_a_response(&q, Ipv4Addr::new(1, 1, 1, 1), 120).expect("mock resp");
        assert_eq!(extract_min_ttl(&resp).expect("ttl"), Some(120));

        rewrite_query_id(&mut resp, 0x1234).expect("rewrite id");
        assert_eq!(read_u16_be(&resp, 0).expect("id"), 0x1234);

        rewrite_response_ttls(&mut resp, 45).expect("rewrite ttl");
        assert_eq!(extract_min_ttl(&resp).expect("new ttl"), Some(75));

        let (rcode, answers) = parse_answer_records(&resp).expect("answers");
        assert_eq!(rcode, 0);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].data, "1.1.1.1");
        assert_eq!(answers[0].ttl, 75);
    }

    #[test]
    fn test_malformed_and_pointer_loop_never_panic() {
        // Empty / truncated
        assert!(parse_question(&[]).is_err());
        assert!(parse_question(&[0u8; 11]).is_err());

        // Self-referencing compression pointer at offset 12 -> 0xC00C
        let mut loop_pkt = vec![0u8; 18];
        loop_pkt[5] = 1; // QDCOUNT=1
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C;
        assert!(parse_question(&loop_pkt).is_err());
    }

    #[test]
    fn test_cache_hit_ttl_and_prefetch_threshold() {
        let cache = DnsCache::new(DnsCacheConfig {
            min_ttl: Duration::from_secs(10),
            max_ttl: Duration::from_secs(100),
            stale_grace: Duration::from_secs(30),
            max_entries: 64,
        });

        let q = build_query_packet(0x0001, "api.example.org", 1).expect("q");
        let parsed = parse_question(&q).expect("parsed");
        let key = parsed.cache_key();
        let resp = build_mock_a_response(&q, Ipv4Addr::new(10, 0, 0, 1), 100).expect("resp");

        let t0 = Instant::now();
        cache.insert_at(key.clone(), resp, t0);

        // At t+50s (50% left): Hit without prefetch, TTL rewritten to 50.
        match cache.lookup_at(&key, 0x2222, t0 + Duration::from_secs(50)) {
            CacheLookup::Hit {
                packet,
                should_prefetch,
                ..
            } => {
                assert!(!should_prefetch);
                assert_eq!(read_u16_be(&packet, 0).unwrap(), 0x2222);
                assert_eq!(extract_min_ttl(&packet).unwrap(), Some(50));
            }
            other => panic!("expected Hit, got {other:?}"),
        }

        // At t+92s (8% left < 10%): first caller triggers prefetch, second does not (deduped).
        match cache.lookup_at(&key, 0x3333, t0 + Duration::from_secs(92)) {
            CacheLookup::Hit { should_prefetch, .. } => assert!(should_prefetch),
            other => panic!("expected Hit with prefetch, got {other:?}"),
        }
        match cache.lookup_at(&key, 0x4444, t0 + Duration::from_secs(93)) {
            CacheLookup::Hit { should_prefetch, .. } => assert!(!should_prefetch),
            other => panic!("expected Hit without duplicate prefetch, got {other:?}"),
        }

        // At t+110s (inside 30s stale_grace): StaleHit served with TTL=1.
        match cache.lookup_at(&key, 0x5555, t0 + Duration::from_secs(110)) {
            CacheLookup::StaleHit { packet, .. } => {
                assert_eq!(extract_min_ttl(&packet).unwrap(), Some(1));
            }
            other => panic!("expected StaleHit, got {other:?}"),
        }

        // At t+140s (past TTL + grace): Miss.
        assert_eq!(
            cache.lookup_at(&key, 0x6666, t0 + Duration::from_secs(140)),
            CacheLookup::Miss
        );
    }

    #[test]
    fn test_mock_udp_proxy_e2e_and_cache_hit() {
        let upstream_hits = Arc::new(AtomicU64::new(0));
        let upstream_hits_bg = Arc::clone(&upstream_hits);

        let mock_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock");
        mock_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let mock_addr = mock_sock.local_addr().expect("addr");
        let stop_mock = Arc::new(AtomicBool::new(false));
        let stop_mock_bg = Arc::clone(&stop_mock);

        let mock_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop_mock_bg.load(Ordering::Acquire) {
                if let Ok((n, peer)) = mock_sock.recv_from(&mut buf) {
                    upstream_hits_bg.fetch_add(1, Ordering::Relaxed);
                    let resp =
                        build_mock_a_response(&buf[..n], Ipv4Addr::new(198, 51, 100, 42), 120)
                            .expect("mock resp");
                    let _ = mock_sock.send_to(&resp, peer);
                }
            }
        });

        let proxy = start_udp_proxy_background(ProxyConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            upstreams: vec![mock_addr],
            race: false,
            upstream_timeout: Duration::from_secs(2),
            cache_cfg: DnsCacheConfig::default(),
            max_requests: None,
            blocklist: None,
            doh_upstreams: Vec::new(),
        })
        .expect("start proxy");

        // First query: cache miss -> hits mock upstream.
        let r1 = resolve_domain("cached.win-turbo.local", 1, proxy.local_addr, Duration::from_secs(2))
            .expect("resolve 1");
        assert_eq!(r1.answers[0].data, "198.51.100.42");

        // Second query (different case): cache hit -> mock upstream NOT called again.
        let r2 = resolve_domain("CACHED.WIN-TURBO.LOCAL", 1, proxy.local_addr, Duration::from_secs(2))
            .expect("resolve 2");
        assert_eq!(r2.answers[0].data, "198.51.100.42");

        let stats = proxy.cache.stats();
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.hits, 1);
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

        let _ = proxy.stop();
        stop_mock.store(true, Ordering::Release);
        let _ = mock_handle.join();
    }

    #[test]
    fn test_live_extended_tcp_udp_table_smoke() {
        let report = inspect_active_sockets(10).expect("GetExtendedTcpTable/UdpTable");
        // Every running Windows 10 host has at least one active TCP or UDP socket.
        assert!(report.total_tcp + report.total_udp > 0);
        assert!(!report.top_processes.is_empty());
    }
}
