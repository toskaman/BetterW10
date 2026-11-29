#![cfg(windows)]

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use fast_parse::{find_all_offsets, search_bytes_parallel, SearchEngine};

fn build_synthetic_log(size_bytes: usize) -> Vec<u8> {
    let line_ok = b"2026-11-29T04:52:00Z INFO worker=04 latency_us=142 status=OK msg=processed_batch\n";
    let line_err = b"2026-11-29T04:52:01Z ERROR worker=04 latency_us=9812 status=CRITICAL_FAULT msg=timeout\n";

    let mut buf = Vec::with_capacity(size_bytes + 128);
    let mut counter = 0usize;
    while buf.len() < size_bytes {
        if counter % 500 == 0 {
            buf.extend_from_slice(line_err);
        } else {
            buf.extend_from_slice(line_ok);
        }
        counter += 1;
    }
    buf.truncate(size_bytes);
    buf
}

fn bench_simd_search(c: &mut Criterion) {
    let size = 16 * 1024 * 1024;
    let haystack = build_synthetic_log(size);
    let needle = b"CRITICAL_FAULT";

    let mut group = c.benchmark_group("fast_parse_16mib");
    group.throughput(Throughput::Bytes(size as u64));

    for (name, engine) in [
        ("avx2_single", SearchEngine::Avx2),
        ("memchr_single", SearchEngine::Memchr),
        ("scalar_single", SearchEngine::Scalar),
    ] {
        group.bench_with_input(BenchmarkId::new("engine", name), &engine, |b, &eng| {
            b.iter(|| {
                let hits = find_all_offsets(&haystack, needle, eng);
                std::hint::black_box(hits.len());
            });
        });
    }

    group.bench_function("avx2_rayon_parallel", |b| {
        b.iter(|| {
            let hits = search_bytes_parallel(&haystack, needle, SearchEngine::Avx2);
            std::hint::black_box(hits.len());
        });
    });

    group.finish();
}

criterion_group!(benches, bench_simd_search);
criterion_main!(benches);
