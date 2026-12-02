#![cfg(windows)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::{build_query_packet, parse_answer_records, DnsError, DnsResult, ResolvedRecord};

pub const MDNS_MULTICAST_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdnsResolveResult {
    pub domain: String,
    pub cache_hit: bool,
    pub elapsed_ms: f64,
    pub ips: Vec<String>,
    pub records: Vec<ResolvedRecord>,
}

struct CachedMdnsEntry {
    ips: Vec<String>,
    records: Vec<ResolvedRecord>,
    expires_at: Instant,
}

#[derive(Default)]
pub struct MdnsCache {
    inner: Mutex<FxHashMap<String, CachedMdnsEntry>>,
}

impl MdnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, domain: &str) -> Option<(Vec<String>, Vec<ResolvedRecord>)> {
        let key = normalize_mdns_domain(domain);
        let now = Instant::now();
        let mut guard = self.inner.lock().ok()?;
        if let Some(entry) = guard.get(&key) {
            if now < entry.expires_at {
                return Some((entry.ips.clone(), entry.records.clone()));
            }
            guard.remove(&key);
        }
        None
    }

    pub fn insert(&self, domain: &str, ips: Vec<String>, records: Vec<ResolvedRecord>, ttl: Duration) {
        let key = normalize_mdns_domain(domain);
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(
                key,
                CachedMdnsEntry {
                    ips,
                    records,
                    expires_at: Instant::now() + ttl,
                },
            );
        }
    }
}

pub fn normalize_mdns_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_mdns_local_domain(domain: &str) -> bool {
    let norm = normalize_mdns_domain(domain);
    norm == "local" || norm.ends_with(".local")
}

/// Sends a unicast-capable RFC 6762 mDNS query to `224.0.0.251:5353` and returns A/AAAA records.
pub fn resolve_mdns_local(
    domain: &str,
    timeout: Duration,
    cache: Option<&MdnsCache>,
) -> DnsResult<MdnsResolveResult> {
    let t0 = Instant::now();
    let norm = normalize_mdns_domain(domain);
    if norm.is_empty() {
        return Err(DnsError::MalformedPacket("empty mDNS domain"));
    }

    if let Some(c) = cache {
        if let Some((ips, records)) = c.get(&norm) {
            return Ok(MdnsResolveResult {
                domain: norm,
                cache_hit: true,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ips,
                records,
            });
        }
    }

    let query = build_query_packet(0, &norm, 1)?;
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_multicast_ttl_v4(255)?;
    socket.set_read_timeout(Some(timeout.max(Duration::from_millis(50))))?;

    let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_IP, MDNS_PORT));
    socket.send_to(&query, target)?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    let mut records = Vec::new();
    let mut ips = Vec::new();
    let mut min_ttl = 60u32;

    while Instant::now() < deadline {
        match socket.recv_from(&mut buf) {
            Ok((len, _src)) => {
                if let Ok((_, parsed)) = parse_answer_records(&buf[..len]) {
                    for rec in parsed {
                        if normalize_mdns_domain(&rec.name) == norm || rec.rtype == 1 || rec.rtype == 28 {
                            if rec.rtype == 1 || rec.rtype == 28 {
                                if !ips.contains(&rec.data) {
                                    ips.push(rec.data.clone());
                                }
                                min_ttl = min_ttl.min(rec.ttl.max(5));
                            }
                            records.push(rec);
                        }
                    }
                    if !ips.is_empty() {
                        break;
                    }
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(err) => return Err(DnsError::Io(err)),
        }
    }

    if !ips.is_empty() {
        if let Some(c) = cache {
            c.insert(&norm, ips.clone(), records.clone(), Duration::from_secs(u64::from(min_ttl)));
        }
    }

    Ok(MdnsResolveResult {
        domain: norm,
        cache_hit: false,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        ips,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_dot_local_mdns_names() {
        assert!(is_mdns_local_domain("Freebox-Server.local"));
        assert!(is_mdns_local_domain("nas.local."));
        assert!(!is_mdns_local_domain("example.com"));
    }

    #[test]
    fn mdns_cache_hit_returns_sub_millisecond_cached_ips() {
        let cache = MdnsCache::new();
        let rec = ResolvedRecord {
            name: "nas.local".to_string(),
            rtype: 1,
            ttl: 60,
            data: "192.168.1.254".to_string(),
        };
        cache.insert(
            "NAS.local.",
            vec!["192.168.1.254".to_string()],
            vec![rec],
            Duration::from_secs(60),
        );
        let res = resolve_mdns_local("nas.local", Duration::from_millis(50), Some(&cache))
            .expect("cache hit must succeed");
        assert!(res.cache_hit);
        assert_eq!(res.ips, vec!["192.168.1.254"]);
    }
}
