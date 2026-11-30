#![cfg(windows)]

use std::cmp::Ordering;
use std::ffi::c_void;
use std::path::Path;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use win_safe::{to_wide_null, OwnedHandle, WinError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileSizeEx, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ,
    OPEN_EXISTING,
};
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS,
    PAGE_READONLY,
};

use crate::{parse_question, DnsError, DnsResult};

const DNS_HEADER_LEN: usize = 12;
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Debug, Clone, Copy)]
struct TrieNode {
    edges_start: u32,
    edges_len: u32,
    is_terminal: bool,
}

#[derive(Debug, Clone, Copy)]
struct TrieEdge {
    label_hash: u64,
    label_off: u32,
    label_len: u16,
    child_idx: u32,
}

#[derive(Debug, Clone, Copy)]
struct BuilderEdge {
    parent_idx: u32,
    label_hash: u64,
    label_off: u32,
    label_len: u16,
    child_idx: u32,
    next_collision: u32,
}

/// Zero-allocation flat-arena reverse-label suffix trie for DNS domain blocking.
///
/// Blocking `example.com` automatically matches `example.com` and any subdomain
/// (`ads.example.com`, `a.b.example.com`) by walking labels right-to-left.
#[derive(Debug, Clone)]
pub struct BlocklistTrie {
    nodes: Vec<TrieNode>,
    edges: Vec<TrieEdge>,
    arena: Vec<u8>,
    domain_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockCheckReport {
    pub domain: String,
    pub blocked: bool,
    pub loaded_domains: usize,
    pub iterations: usize,
    pub avg_lookup_us: f64,
    pub total_us: f64,
}

struct MappedFileView {
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    len: usize,
}

impl MappedFileView {
    fn as_slice(&self) -> &[u8] {
        if self.len == 0 || self.view.Value.is_null() {
            return &[];
        }
        // SAFETY: `self.view.Value` was mapped read-only for at least `self.len` bytes by `MapViewOfFile`
        // and remains valid until `UnmapViewOfFile` runs in `Drop`.
        unsafe { std::slice::from_raw_parts(self.view.Value.cast::<u8>(), self.len) }
    }
}

impl Drop for MappedFileView {
    fn drop(&mut self) {
        if !self.view.Value.is_null() {
            // SAFETY: `self.view` was returned by `MapViewOfFile` and is unmapped exactly once.
            let _ = unsafe { UnmapViewOfFile(self.view) };
            self.view = MEMORY_MAPPED_VIEW_ADDRESS {
                Value: std::ptr::null_mut::<c_void>(),
            };
        }
    }
}

#[inline]
fn fnv1a_lower(label: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in label {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[inline]
fn cmp_arena_vs_query_lower(arena_label: &[u8], query_label: &[u8]) -> Ordering {
    for (&a, &q) in arena_label.iter().zip(query_label.iter()) {
        let ord = a.cmp(&q.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    arena_label.len().cmp(&query_label.len())
}

#[inline]
fn is_ignorable_hosts_name(token: &[u8]) -> bool {
    token.eq_ignore_ascii_case(b"localhost")
        || token.eq_ignore_ascii_case(b"localhost.localdomain")
        || token.eq_ignore_ascii_case(b"local")
        || token.eq_ignore_ascii_case(b"broadcasthost")
        || token.eq_ignore_ascii_case(b"ip6-localhost")
        || token.eq_ignore_ascii_case(b"ip6-loopback")
        || token.eq_ignore_ascii_case(b"ip6-localnet")
        || token.eq_ignore_ascii_case(b"ip6-mcastprefix")
        || token.eq_ignore_ascii_case(b"ip6-allnodes")
        || token.eq_ignore_ascii_case(b"ip6-allrouters")
        || token.eq_ignore_ascii_case(b"ip6-allhosts")
}

#[inline]
fn is_hosts_ip_prefix(token: &[u8]) -> bool {
    token == b"0.0.0.0"
        || token == b"127.0.0.1"
        || token == b"::"
        || token == b"::1"
        || std::str::from_utf8(token)
            .ok()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .is_some()
}

#[inline]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn normalize_domain_bytes(mut raw: &[u8]) -> Option<&[u8]> {
    if let Some(stripped) = raw.strip_prefix(b"*.") {
        raw = stripped;
    }
    while let Some(&b'.') = raw.first() {
        raw = &raw[1..];
    }
    while let Some(&b'.') = raw.last() {
        raw = &raw[..raw.len() - 1];
    }
    if raw.is_empty() || raw.len() > 255 {
        return None;
    }
    for &b in raw {
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_') {
            return None;
        }
    }
    Some(raw)
}

struct TrieBuilder {
    node_terminal: Vec<bool>,
    edges: Vec<BuilderEdge>,
    arena: Vec<u8>,
    edge_head: FxHashMap<(u32, u64), u32>,
    domain_count: usize,
}

impl TrieBuilder {
    fn new() -> Self {
        Self {
            node_terminal: vec![false],
            edges: Vec::new(),
            arena: Vec::new(),
            edge_head: FxHashMap::default(),
            domain_count: 0,
        }
    }

    fn insert_domain(&mut self, domain_bytes: &[u8]) {
        let Some(clean) = normalize_domain_bytes(domain_bytes) else {
            return;
        };

        let mut cur_node: u32 = 0;
        let mut label_count = 0usize;

        for label in clean.rsplit(|&b| b == b'.') {
            if label.is_empty() || label.len() > 63 {
                return;
            }
            label_count += 1;

            if self.node_terminal[cur_node as usize] {
                // Already subsumed by a shorter parent suffix rule.
                return;
            }

            let hash = fnv1a_lower(label);
            let mut found_child: Option<u32> = None;

            if let Some(&head_idx) = self.edge_head.get(&(cur_node, hash)) {
                let mut idx = head_idx;
                while idx != u32::MAX {
                    let edge = self.edges[idx as usize];
                    if usize::from(edge.label_len) == label.len() {
                        let start = edge.label_off as usize;
                        let end = start + usize::from(edge.label_len);
                        if cmp_arena_vs_query_lower(&self.arena[start..end], label)
                            == Ordering::Equal
                        {
                            found_child = Some(edge.child_idx);
                            break;
                        }
                    }
                    idx = edge.next_collision;
                }
            }

            cur_node = if let Some(child) = found_child {
                child
            } else {
                let Ok(child_idx) = u32::try_from(self.node_terminal.len()) else {
                    return;
                };
                let Ok(label_off) = u32::try_from(self.arena.len()) else {
                    return;
                };
                let Ok(label_len) = u16::try_from(label.len()) else {
                    return;
                };
                let Ok(new_edge_idx) = u32::try_from(self.edges.len()) else {
                    return;
                };

                self.node_terminal.push(false);
                self.arena
                    .extend(label.iter().map(u8::to_ascii_lowercase));

                let prev_head = self
                    .edge_head
                    .insert((cur_node, hash), new_edge_idx)
                    .unwrap_or(u32::MAX);

                self.edges.push(BuilderEdge {
                    parent_idx: cur_node,
                    label_hash: hash,
                    label_off,
                    label_len,
                    child_idx,
                    next_collision: prev_head,
                });
                child_idx
            };
        }

        if label_count > 0 && !self.node_terminal[cur_node as usize] {
            self.node_terminal[cur_node as usize] = true;
            self.domain_count += 1;
        }
    }

    fn finish(mut self) -> BlocklistTrie {
        let arena = self.arena;
        self.edges.sort_unstable_by(|a, b| {
            a.parent_idx
                .cmp(&b.parent_idx)
                .then_with(|| a.label_hash.cmp(&b.label_hash))
                .then_with(|| a.label_len.cmp(&b.label_len))
                .then_with(|| {
                    let a_slice =
                        &arena[a.label_off as usize..a.label_off as usize + usize::from(a.label_len)];
                    let b_slice =
                        &arena[b.label_off as usize..b.label_off as usize + usize::from(b.label_len)];
                    a_slice.cmp(b_slice)
                })
        });

        let mut nodes: Vec<TrieNode> = self
            .node_terminal
            .into_iter()
            .map(|is_terminal| TrieNode {
                edges_start: 0,
                edges_len: 0,
                is_terminal,
            })
            .collect();

        let mut flat_edges = Vec::with_capacity(self.edges.len());
        let mut cursor = 0usize;
        while cursor < self.edges.len() {
            let parent = self.edges[cursor].parent_idx;
            let start = cursor;
            while cursor < self.edges.len() && self.edges[cursor].parent_idx == parent {
                let e = self.edges[cursor];
                flat_edges.push(TrieEdge {
                    label_hash: e.label_hash,
                    label_off: e.label_off,
                    label_len: e.label_len,
                    child_idx: e.child_idx,
                });
                cursor += 1;
            }
            nodes[parent as usize].edges_start = u32::try_from(start).unwrap_or(0);
            nodes[parent as usize].edges_len = u32::try_from(cursor - start).unwrap_or(0);
        }

        BlocklistTrie {
            nodes,
            edges: flat_edges,
            arena,
            domain_count: self.domain_count,
        }
    }
}

impl Default for BlocklistTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl BlocklistTrie {
    /// Creates an empty blocklist trie.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: vec![TrieNode {
                edges_start: 0,
                edges_len: 0,
                is_terminal: false,
            }],
            edges: Vec::new(),
            arena: Vec::new(),
            domain_count: 0,
        }
    }

    /// Returns the number of unique domain rules loaded into the trie.
    #[must_use]
    pub fn domain_count(&self) -> usize {
        self.domain_count
    }

    /// Parses a hosts-format (`0.0.0.0 ads.example.com`, `127.0.0.1 tracker.net`) or bare-domain
    /// blocklist directly from a raw byte slice without allocating intermediate line `String`s.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut builder = TrieBuilder::new();
        let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);

        for raw_line in data.split(|&b| b == b'\n') {
            let no_comment = match raw_line.iter().position(|&b| b == b'#') {
                Some(idx) => &raw_line[..idx],
                None => raw_line,
            };
            let line = trim_ascii(no_comment);
            if line.is_empty() {
                continue;
            }

            let mut tokens = line
                .split(u8::is_ascii_whitespace)
                .filter(|tok| !tok.is_empty());

            let Some(first) = tokens.next() else {
                continue;
            };

            if is_hosts_ip_prefix(first) {
                for host in tokens {
                    if !is_ignorable_hosts_name(host) {
                        builder.insert_domain(host);
                    }
                }
            } else if !is_ignorable_hosts_name(first) {
                builder.insert_domain(first);
            }
        }

        builder.finish()
    }

    /// Loads a blocklist file via read-only Win32 memory mapping (`CreateFileMappingW` + `MapViewOfFile`)
    /// so multi-megabyte hosts lists parse with zero line-by-line heap thrashing.
    pub fn from_file(path: &Path) -> DnsResult<Self> {
        let path_str = path.to_string_lossy();
        let wide = to_wide_null(&*path_str);

        // SAFETY: `wide` is NUL-terminated UTF-16; `CreateFileW` opens the file read-only with shared read access.
        let raw_file = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            )
        }
        .map_err(|e| WinError::from_windows("CreateFileW(blocklist)", e))?;

        // SAFETY: `raw_file` was returned by a successful `CreateFileW` call and is owned exclusively here.
        let file_handle = unsafe { OwnedHandle::from_raw(raw_file, "CreateFileW(blocklist)") }?;

        let mut file_size: i64 = 0;
        // SAFETY: `file_handle` is a valid open file handle and `file_size` is a valid mutable pointer.
        unsafe { GetFileSizeEx(file_handle.raw(), &mut file_size) }
            .map_err(|e| WinError::from_windows("GetFileSizeEx(blocklist)", e))?;

        if file_size <= 0 {
            return Ok(Self::new());
        }
        let len = usize::try_from(file_size)
            .map_err(|_| DnsError::Io(std::io::Error::other("blocklist file size exceeds addressable memory")))?;

        // SAFETY: `file_handle` is valid and non-empty; creating an anonymous read-only mapping is safe.
        let raw_mapping = unsafe {
            CreateFileMappingW(
                file_handle.raw(),
                None,
                PAGE_READONLY,
                0,
                0,
                PCWSTR::null(),
            )
        }
        .map_err(|e| WinError::from_windows("CreateFileMappingW(blocklist)", e))?;

        // SAFETY: `raw_mapping` was returned by `CreateFileMappingW` and is owned exclusively here.
        let mapping_handle =
            unsafe { OwnedHandle::from_raw(raw_mapping, "CreateFileMappingW(blocklist)") }?;

        // SAFETY: `mapping_handle` is a valid read-only file mapping handle; mapping the full view is safe.
        let view = unsafe { MapViewOfFile(mapping_handle.raw(), FILE_MAP_READ, 0, 0, 0) };
        if view.Value.is_null() {
            return Err(
                WinError::from_windows("MapViewOfFile(blocklist)", windows::core::Error::from_win32())
                    .into(),
            );
        }

        let mapped = MappedFileView { view, len };
        Ok(Self::from_bytes(mapped.as_slice()))
    }

    /// Zero-allocation reverse-label lookup. Matches exact blocked domains and any subdomain.
    #[must_use]
    pub fn contains_host(&self, qname: &str) -> bool {
        if self.domain_count == 0 {
            return false;
        }
        let raw = qname.as_bytes();
        let mut end = raw.len();
        while end > 0 && raw[end - 1] == b'.' {
            end -= 1;
        }
        let mut start = 0usize;
        while start < end && raw[start] == b'.' {
            start += 1;
        }
        if start >= end {
            return false;
        }

        let clean = &raw[start..end];
        let mut node_idx = 0usize;

        for label in clean.rsplit(|&b| b == b'.') {
            if label.is_empty() {
                return false;
            }
            let node = self.nodes[node_idx];
            if node.edges_len == 0 {
                return false;
            }
            let slice_start = node.edges_start as usize;
            let slice_end = slice_start + node.edges_len as usize;
            let edges = &self.edges[slice_start..slice_end];

            let h = fnv1a_lower(label);
            let found = edges.binary_search_by(|edge| {
                edge.label_hash
                    .cmp(&h)
                    .then_with(|| usize::from(edge.label_len).cmp(&label.len()))
                    .then_with(|| {
                        let off = edge.label_off as usize;
                        let arena_slice = &self.arena[off..off + usize::from(edge.label_len)];
                        cmp_arena_vs_query_lower(arena_slice, label)
                    })
            });

            match found {
                Ok(pos) => {
                    node_idx = edges[pos].child_idx as usize;
                    if self.nodes[node_idx].is_terminal {
                        return true;
                    }
                }
                Err(_) => return false,
            }
        }

        self.nodes[node_idx].is_terminal
    }
}

/// Builds an RFC 1035 `NXDOMAIN` (`RCODE=3`) response preserving transaction ID, OPCODE/RD flags,
/// and the original Question section for instant local blocking without touching Windows `hosts`.
#[must_use]
pub fn build_blocked_nxdomain_reply(query: &[u8]) -> Option<Vec<u8>> {
    let q = parse_question(query).ok()?;
    let question_slice = query.get(DNS_HEADER_LEN..q.end_offset)?;

    let mut resp = Vec::with_capacity(DNS_HEADER_LEN + question_slice.len());
    resp.extend_from_slice(&q.id.to_be_bytes());
    // QR=1 (0x8000), preserve OPCODE (0x7800) + RD (0x0100), RA=1 (0x0080), RCODE=NXDOMAIN (0x0003).
    let flags = 0x8083u16 | (q.flags & 0x7900u16);
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp.extend_from_slice(question_slice);
    Some(resp)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::{build_query_packet, parse_answer_records};

    #[test]
    fn test_reverse_label_exact_subdomain_and_negative_matches() {
        let sample = b"\
# Comment line
0.0.0.0 ads.example.com
127.0.0.1 tracker.metrics.io # inline comment
doubleclick.net
*.telemetry.vendor.org
0.0.0.0 localhost
";
        let trie = BlocklistTrie::from_bytes(sample);
        assert_eq!(trie.domain_count(), 4);

        // Exact matches (case-insensitive + trailing dot)
        assert!(trie.contains_host("ads.example.com"));
        assert!(trie.contains_host("ADS.EXAMPLE.COM."));
        assert!(trie.contains_host("tracker.metrics.io"));
        assert!(trie.contains_host("doubleclick.net"));
        assert!(trie.contains_host("telemetry.vendor.org"));

        // Wildcard subdomain matching
        assert!(trie.contains_host("a.b.c.ads.example.com"));
        assert!(trie.contains_host("pixel.doubleclick.net"));
        assert!(trie.contains_host("eu-west.telemetry.vendor.org"));

        // Negative non-matches (parent domain, sibling, partial label suffix)
        assert!(!trie.contains_host("example.com"));
        assert!(!trie.contains_host("myads.example.com"));
        assert!(!trie.contains_host("safe.vendor.org"));
        assert!(!trie.contains_host("localhost"));
        assert!(!trie.contains_host(""));
    }

    #[test]
    fn test_mmap_file_load_and_hosts_parser() {
        let tmp = std::env::temp_dir().join(format!(
            "win_dns_blocklist_test_{}.txt",
            std::process::id()
        ));
        let content = "\u{FEFF}# hosts file\r\n0.0.0.0 one.bad.test two.bad.test\r\n::1 ip6-localhost\r\nbare.malware.invalid\r\n";
        std::fs::write(&tmp, content).expect("write temp blocklist");

        let trie = BlocklistTrie::from_file(&tmp).expect("mmap load blocklist");
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(trie.domain_count(), 3);
        assert!(trie.contains_host("one.bad.test"));
        assert!(trie.contains_host("sub.two.bad.test"));
        assert!(trie.contains_host("bare.malware.invalid"));
        assert!(!trie.contains_host("ip6-localhost"));
        assert!(!trie.contains_host("good.test"));
    }

    #[test]
    fn test_lookup_speed_under_15us_and_nxdomain_reply() {
        let mut raw = String::with_capacity(64 * 1024);
        for i in 0..2000 {
            raw.push_str(&format!("0.0.0.0 tracker-{i}.ads-network.example\n"));
        }
        let trie = BlocklistTrie::from_bytes(raw.as_bytes());
        assert_eq!(trie.domain_count(), 2000);

        let iters = 5_000usize;
        let t0 = Instant::now();
        let mut hits = 0usize;
        for _ in 0..iters {
            if trie.contains_host("sub.tracker-1999.ads-network.example") {
                hits += 1;
            }
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        let avg_us = elapsed_us / (iters as f64);
        assert_eq!(hits, iters);
        assert!(
            avg_us < 15.0,
            "expected average blocklist lookup < 15us, got {avg_us:.3}us"
        );

        let query = build_query_packet(0xBEEF, "sub.tracker-1999.ads-network.example", 1)
            .expect("build query");
        let reply = build_blocked_nxdomain_reply(&query).expect("build nxdomain reply");
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0xBEEF);

        let (rcode, answers) = parse_answer_records(&reply).expect("parse nxdomain reply");
        assert_eq!(rcode, 3, "blocked reply must carry RCODE=3 (NXDOMAIN)");
        assert!(answers.is_empty());
    }
}
