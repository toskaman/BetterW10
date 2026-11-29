use std::collections::BTreeSet;
use std::fs;
use std::time::Duration;

use tests_e2e::corpus::{self, HostileCorpusConfig};
use tests_e2e::oracle_copy;
use tests_e2e::oracle_index;
use tests_e2e::paths;
use tests_e2e::soak::{self, ProcessSample, SoakConfig};

fn require_binaries() -> bool {
    std::env::var("WIN_TURBO_REQUIRE_BINARIES").as_deref() == Ok("1")
}

#[test]
fn hostile_corpus_and_win32_oracle_roundtrip() {
    let (root, _tmp) = corpus::resolve_test_root("hostile_roundtrip").expect("resolve root");
    let mut cfg = HostileCorpusConfig::from_env_or_root(root.clone());
    // Default fast smoke count for unit CI unless WIN_TURBO_CORPUS_COUNT overrides (e.g. 50000).
    if std::env::var("WIN_TURBO_CORPUS_COUNT").is_err() {
        cfg.file_count = 250;
    }

    let (mut guard, report) =
        corpus::generate_hostile_corpus(&cfg).expect("generate hostile corpus");
    assert_eq!(report.unicode_files, 6);
    assert_eq!(report.trailing_space_files, 3);
    assert!(report.long_path_max_chars > 260, "long path must exceed MAX_PATH");
    assert_eq!(report.readonly_files, 1);
    assert_eq!(report.locked_files, 1);

    let oracle_set = oracle_index::traverse_win32_oracle(&root).expect("win32 oracle walk");
    assert!(oracle_set.len() >= cfg.file_count + 10);

    // Verify 1,000 rapid create/rename/delete mutations update the Win32 oracle cleanly
    let mutations = corpus::apply_rapid_mutations(&root, 1_000).expect("apply 1000 rapid ops");
    assert_eq!(mutations.created + mutations.renamed + mutations.deleted, 1_000);

    let post_set = oracle_index::traverse_win32_oracle(&root).expect("post-mutation walk");
    assert!(!post_set.is_empty());

    guard.cleanup().expect("verbatim \\\\?\\ cleanup");
}

#[test]
fn differential_symmetric_diff_logic_detects_zero_and_mismatch() {
    let a: BTreeSet<String> = ["a.txt", "dir\\b.txt"].into_iter().map(String::from).collect();
    let b = a.clone();
    let zero = oracle_index::compute_symmetric_diff(&a, &b);
    assert!(zero.is_zero());

    let c: BTreeSet<String> = ["a.txt", "dir\\extra.txt"]
        .into_iter()
        .map(String::from)
        .collect();
    let non_zero = oracle_index::compute_symmetric_diff(&a, &c);
    assert!(!non_zero.is_zero());
    assert_eq!(non_zero.missing_in_index, vec!["dir\\b.txt"]);
    assert_eq!(non_zero.extra_in_index, vec!["dir\\extra.txt"]);
}

#[test]
fn ntfs_index_differential_oracle_live() {
    let bin = match oracle_index::resolve_binary("ntfs-index.exe", "WIN_TURBO_NTFS_INDEX_BIN") {
        Some(b) => b,
        None if !require_binaries() => {
            eprintln!("[SKIP] ntfs-index.exe not built yet; set WIN_TURBO_REQUIRE_BINARIES=1 to enforce");
            return;
        }
        None => panic!("ntfs-index.exe missing with WIN_TURBO_REQUIRE_BINARIES=1"),
    };

    let (root, _tmp) = corpus::resolve_test_root("ntfs_index_live").expect("resolve root");
    let cfg = HostileCorpusConfig::from_env_or_root(root.clone());
    let (mut guard, _) = corpus::generate_hostile_corpus(&cfg).expect("generate corpus");

    let res = oracle_index::verify_ntfs_index_differential(&bin, &root, 1_000)
        .expect("ntfs-index differential oracle");
    assert!(res.pre_mutation_diff.is_zero());
    assert!(res.post_mutation_diff.is_zero());

    guard.cleanup().expect("cleanup");
}

#[test]
fn fast_copy_differential_oracle_and_abrupt_kill_live() {
    let bin = match oracle_index::resolve_binary("fast-copy.exe", "WIN_TURBO_FAST_COPY_BIN") {
        Some(b) => b,
        None if !require_binaries() => {
            eprintln!("[SKIP] fast-copy.exe not built yet; set WIN_TURBO_REQUIRE_BINARIES=1 to enforce");
            return;
        }
        None => panic!("fast-copy.exe missing with WIN_TURBO_REQUIRE_BINARIES=1"),
    };

    let (root, _tmp) = corpus::resolve_test_root("fast_copy_live").expect("resolve root");
    let src = root.join("src");
    let dst = root.join("dst");
    let kill_dst = root.join("kill_dst");

    let mut cfg = HostileCorpusConfig::from_env_or_root(src.clone());
    cfg.include_locked = false; // copy oracle checks 100% unlocked tree parity
    if std::env::var("WIN_TURBO_CORPUS_COUNT").is_err() {
        cfg.file_count = 1_000;
    }

    let (mut guard, _) = corpus::generate_hostile_corpus(&cfg).expect("generate src corpus");

    oracle_copy::invoke_fast_copy(&bin, &src, &dst).expect("fast-copy execution");
    let parity = oracle_copy::verify_copy_parity(&src, &dst).expect("verify copy parity");
    assert!(parity.is_clean(), "copy parity mismatch: {:?}", parity);

    // Abrupt process kill mid-copy + recovery verification
    let kill_report =
        oracle_copy::run_abrupt_kill_test(&bin, &src, &kill_dst, Duration::from_millis(80))
            .expect("abrupt kill test");
    assert!(kill_report.corrupted_post_kill.is_empty());
    assert!(kill_report.post_recovery_parity.is_clean());

    let _ = paths::delete_tree_verbatim(&dst);
    let _ = paths::delete_tree_verbatim(&kill_dst);
    guard.cleanup().expect("cleanup");
}

#[test]
fn copy_parity_oracle_detects_corruption_and_tmp() {
    let (root, _tmp) = corpus::resolve_test_root("copy_parity_unit").expect("resolve root");
    let src = root.join("src");
    let dst = root.join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    fs::write(src.join("a.bin"), b"hello-blake3").unwrap();
    fs::write(dst.join("a.bin"), b"hello-corrup").unwrap();
    fs::write(dst.join("a.bin.tmp"), b"leftover").unwrap();

    let report = oracle_copy::verify_copy_parity(&src, &dst).expect("parity check");
    assert!(!report.is_clean());
    assert_eq!(report.stray_tmp_files, vec!["a.bin.tmp"]);
    assert_eq!(report.mismatches.len(), 1);
}

#[test]
fn soak_leak_checker_slopes_and_win_safe_metrics() {
    // 1. Flat synthetic series passes
    let flat: Vec<ProcessSample> = (0..10)
        .map(|i| ProcessSample {
            elapsed_secs: i as f64,
            handle_count: 100,
            gdi_objects: 20,
            user_objects: 15,
            private_working_set_bytes: 16 * 1024 * 1024,
        })
        .collect();
    let cfg = SoakConfig::default();
    let pass_report = soak::evaluate_soak_samples(&flat, &cfg);
    assert!(pass_report.passed);

    // 2. Linearly leaking series fails
    let leaking: Vec<ProcessSample> = (0..10)
        .map(|i| ProcessSample {
            elapsed_secs: i as f64,
            handle_count: 100 + (i as u32) * 10,
            gdi_objects: 20 + (i as u32) * 5,
            user_objects: 15,
            private_working_set_bytes: (16 + i as u64 * 4) * 1024 * 1024,
        })
        .collect();
    let fail_report = soak::evaluate_soak_samples(&leaking, &cfg);
    assert!(!fail_report.passed);
    assert!(fail_report.violations.len() >= 3);

    // 3. Live self-process metrics via win_safe::current_process_metrics()
    // (Other cargo test threads share this process, so test-runner handle count fluctuates;
    //  verify sampling succeeds and yields valid non-zero metrics.)
    let live_cfg = SoakConfig {
        warmup_samples: 1,
        sample_count: 4,
        interval: Duration::from_millis(25),
        ..Default::default()
    };
    let live_report = soak::run_soak_monitor(None, &live_cfg).expect("live soak via win-safe");
    assert_eq!(live_report.samples.len(), 4);
    assert!(live_report.samples.iter().all(|s| s.handle_count > 0 && s.private_working_set_bytes > 0));
}
