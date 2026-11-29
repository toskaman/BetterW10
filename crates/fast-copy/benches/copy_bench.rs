#![cfg(windows)]

use std::fs;
use std::path::PathBuf;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use fast_copy::{copy_file_iocp, hash_file_blake3};

fn bench_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("win_turbo_copy_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create bench dir");
    dir
}

fn bench_copy_and_hash(c: &mut Criterion) {
    let root = bench_dir();
    let payload_size: usize = 8 * 1024 * 1024;
    let data: Vec<u8> = (0..payload_size)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
        .collect();

    let src = root.join("src_8m.bin");
    let dst = root.join("dst_8m.bin");
    fs::write(&src, &data).expect("write benchmark payload");

    let mut group = c.benchmark_group("fast_copy_8mib");
    group.throughput(Throughput::Bytes(payload_size as u64));
    group.sample_size(15);

    group.bench_with_input(BenchmarkId::new("iocp_copy", "qd16"), &16usize, |b, &qd| {
        b.iter(|| {
            let (copied, _) = copy_file_iocp(&src, &dst, qd, false).expect("iocp copy");
            assert_eq!(copied, payload_size as u64);
        });
    });

    group.bench_function("blake3_hash", |b| {
        b.iter(|| {
            let h = hash_file_blake3(&src).expect("blake3 hash");
            std::hint::black_box(h);
        });
    });

    group.finish();
    let _ = fs::remove_dir_all(&root);
}

criterion_group!(benches, bench_copy_and_hash);
criterion_main!(benches);
