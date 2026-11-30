#![cfg(windows)]

pub mod dedup;
pub mod dupes;
pub mod error;
pub mod rm;
pub mod win_fs;

pub use dedup::{
    dedup_hardlink, restore_manifest, DedupEntry, DedupManifest, DedupOptions, DedupReport,
    RestoreReport,
};
pub use dupes::{find_duplicates, DupOptions, DuplicateFile, DuplicateGroup, DuplicateReport};
pub use error::{CleanerError, CleanerResult};
pub use rm::{fast_remove_dir_all, fast_remove_paths, RemoveOptions, RemoveReport};
pub use win_fs::{
    get_file_attributes, get_file_identity, query_volume_trim_support, run_retrim_for_paths,
    run_volume_retrim, set_readonly_attribute, trim_file_extents, FileIdentity, FileTrimReport,
    VolumeRetrimReport,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("win_cleaner_test_{label}_{pid}_{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let opts = RemoveOptions {
                force: true,
                dry_run: false,
                unlink_reparse_points: true,
            };
            let _ = fast_remove_dir_all(&self.path, &opts);
        }
    }

    #[test]
    fn fast_remove_dry_run_and_apply() {
        let tmp = TempDirGuard::new("rm_basic");
        let root = tmp.path().join("tree");
        for i in 0..8 {
            let sub = root.join(format!("sub_{i}"));
            fs::create_dir_all(&sub).expect("create subdir");
            for j in 0..10 {
                let mut f = File::create(sub.join(format!("file_{j}.txt"))).expect("create file");
                writeln!(f, "payload {i} {j}").expect("write file");
            }
        }

        let dry = fast_remove_dir_all(
            &root,
            &RemoveOptions {
                force: false,
                dry_run: true,
                unlink_reparse_points: true,
            },
        )
        .expect("dry run succeeds");
        assert_eq!(dry.files_deleted, 80);
        assert_eq!(dry.dirs_deleted, 9);
        assert!(root.exists(), "dry-run must not delete tree");

        let real = fast_remove_dir_all(&root, &RemoveOptions::default()).expect("real rm succeeds");
        assert_eq!(real.files_deleted, 80);
        assert_eq!(real.dirs_deleted, 9);
        assert!(!root.exists(), "tree must be removed");
    }

    #[test]
    fn readonly_requires_force_flag() {
        let tmp = TempDirGuard::new("rm_ro");
        let dir = tmp.path().join("ro_dir");
        fs::create_dir_all(&dir).expect("create dir");
        let ro_file = dir.join("locked.txt");
        fs::write(&ro_file, b"readonly bytes").expect("write");
        set_readonly_attribute(&ro_file).expect("mark readonly");

        let err = fast_remove_dir_all(
            &dir,
            &RemoveOptions {
                force: false,
                dry_run: false,
                unlink_reparse_points: true,
            },
        );
        assert!(err.is_err(), "removing readonly without --force must fail");
        assert!(ro_file.exists(), "readonly file must still exist");

        let ok = fast_remove_dir_all(
            &dir,
            &RemoveOptions {
                force: true,
                dry_run: false,
                unlink_reparse_points: true,
            },
        )
        .expect("force remove must clear readonly and delete");
        assert_eq!(ok.files_deleted, 1);
        assert!(!dir.exists());
    }

    #[test]
    fn junction_reparse_point_never_deletes_target_contents() {
        let tmp = TempDirGuard::new("rm_junction");
        let target_dir = tmp.path().join("protected_target");
        let victim_dir = tmp.path().join("victim_tree");
        fs::create_dir_all(&target_dir).expect("create target");
        fs::create_dir_all(&victim_dir).expect("create victim");

        let sentinel = target_dir.join("precious.txt");
        fs::write(&sentinel, b"do not delete me").expect("write sentinel");

        let junction_path = victim_dir.join("link_to_target");
        // NTFS directory junctions (`mklink /J`) work without elevation on Windows.
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .expect("invoke mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let report = fast_remove_dir_all(
            &victim_dir,
            &RemoveOptions {
                force: true,
                dry_run: false,
                unlink_reparse_points: true,
            },
        )
        .expect("remove victim tree");

        assert!(!victim_dir.exists(), "victim tree should be removed");
        assert!(!junction_path.exists(), "junction itself should be unlinked");
        assert_eq!(report.reparse_points_unlinked, 1);
        assert!(target_dir.exists(), "target dir must survive");
        assert!(sentinel.exists(), "target contents must NEVER be deleted");
        assert_eq!(
            fs::read(&sentinel).expect("read sentinel"),
            b"do not delete me"
        );
    }

    #[test]
    fn duplicate_finder_detects_exact_and_ignores_partial_collisions() {
        let tmp = TempDirGuard::new("dupes");
        let root = tmp.path();

        // 1. Two identical 20KB files
        let mut a = vec![0xAAu8; 20_000];
        a[10_000] = 0x11;
        let b = a.clone();

        // 2. Same size (20KB), identical 4KB header & 4KB tail, DIFFERENT middle byte -> must NOT match!
        let mut c = a.clone();
        c[10_000] = 0x99;

        // 3. Unique size file + 0-byte empty files (skipped by default)
        fs::write(root.join("dup_1.bin"), &a).expect("write a");
        fs::write(root.join("sub_dup_2.bin"), &b).expect("write b");
        fs::write(root.join("false_positive_partial.bin"), &c).expect("write c");
        fs::write(root.join("unique.bin"), b"unique_content").expect("write unique");
        fs::write(root.join("empty1.bin"), b"").expect("write empty1");
        fs::write(root.join("empty2.bin"), b"").expect("write empty2");

        let report = find_duplicates(root, &DupOptions::default()).expect("find_duplicates");
        assert_eq!(report.duplicate_groups.len(), 1);
        assert_eq!(report.duplicate_groups[0].files.len(), 2);
        assert_eq!(report.duplicate_groups[0].size_bytes, 20_000);
        assert_eq!(report.total_reclaimable_bytes, 20_000);
        assert!(report.partial_hash_checks >= 3);
        assert!(report.full_hash_checks >= 2);
    }

    #[test]
    fn hardlink_dedup_verifies_ntfs_links_and_restores_cleanly() {
        let tmp = TempDirGuard::new("dedup_restore");
        let root = tmp.path().join("data");
        fs::create_dir_all(&root).expect("create root");

        let payload = vec![0x5Cu8; 32 * 1024];
        let f1 = root.join("alpha.dat");
        let f2 = root.join("beta.dat");
        let f3 = root.join("gamma.dat");
        fs::write(&f1, &payload).expect("write f1");
        fs::write(&f2, &payload).expect("write f2");
        fs::write(&f3, &payload).expect("write f3");

        let manifest_path = tmp.path().join("manifest.json");

        // Dry-run first
        let dry = dedup_hardlink(
            &root,
            &DedupOptions {
                apply: false,
                min_size: 1,
                manifest_path: Some(manifest_path.clone()),
            },
        )
        .expect("dedup dry-run");
        assert!(!dry.applied);
        assert_eq!(dry.files_linked, 2);
        assert_eq!(dry.bytes_reclaimed, 64 * 1024);
        assert!(!manifest_path.exists());
        assert_eq!(get_file_identity(&f1).expect("id1").link_count, 1);

        // Apply hardlink deduplication
        let applied = dedup_hardlink(
            &root,
            &DedupOptions {
                apply: true,
                min_size: 1,
                manifest_path: Some(manifest_path.clone()),
            },
        )
        .expect("dedup apply");
        assert!(applied.applied);
        assert_eq!(applied.files_linked, 2);
        assert_eq!(applied.bytes_reclaimed, 64 * 1024);
        assert!(manifest_path.exists());

        let id1 = get_file_identity(&f1).expect("id1 after");
        let id2 = get_file_identity(&f2).expect("id2 after");
        let id3 = get_file_identity(&f3).expect("id3 after");
        assert_eq!(id1.link_count, 3);
        assert_eq!(id2.link_count, 3);
        assert_eq!(id1.file_index, id2.file_index);
        assert_eq!(id1.file_index, id3.file_index);

        // Re-scanning duplicates now reports 0 remaining reclaimable duplicates!
        let after_dupes = find_duplicates(&root, &DupOptions::default()).expect("rescan");
        assert_eq!(after_dupes.duplicate_groups.len(), 0);
        assert_eq!(after_dupes.already_hardlinked_groups, 1);

        // Restore via manifest -> breaks hardlinks back into independent MFT records
        let restored = restore_manifest(&manifest_path, false).expect("restore manifest");
        assert_eq!(restored.files_restored, 2);
        assert_eq!(restored.bytes_restored, 64 * 1024);

        let r1 = get_file_identity(&f1).expect("r1");
        let r2 = get_file_identity(&f2).expect("r2");
        let r3 = get_file_identity(&f3).expect("r3");
        assert_eq!(r1.link_count, 1);
        assert_eq!(r2.link_count, 1);
        assert_eq!(r3.link_count, 1);
        assert_ne!(r1.file_index, r2.file_index);
        assert_ne!(r1.file_index, r3.file_index);
        assert_eq!(fs::read(&f2).expect("read f2"), payload);
    }

    #[test]
    fn hardlink_dedup_exact_two_links_check() {
        let tmp = TempDirGuard::new("dedup_two");
        let root = tmp.path().join("pair");
        fs::create_dir_all(&root).expect("create root");
        let p1 = root.join("one.bin");
        let p2 = root.join("two.bin");
        fs::write(&p1, b"exact duplicate content over 16 bytes").expect("p1");
        fs::write(&p2, b"exact duplicate content over 16 bytes").expect("p2");

        let manifest = tmp.path().join("pair_manifest.json");
        let rep = dedup_hardlink(
            &root,
            &DedupOptions {
                apply: true,
                min_size: 1,
                manifest_path: Some(manifest),
            },
        )
        .expect("dedup pair");
        assert_eq!(rep.files_linked, 1);
        let id1 = get_file_identity(&p1).expect("id1");
        let id2 = get_file_identity(&p2).expect("id2");
        assert_eq!(id1.link_count, 2);
        assert_eq!(id2.link_count, 2);
        assert_eq!(id1.file_index, id2.file_index);
    }

    #[test]
    fn long_path_over_max_path_is_deleted() {
        let tmp = TempDirGuard::new("long_path");
        let mut deep = tmp.path().to_path_buf();
        for i in 0..8 {
            deep = deep.join(format!("very_long_segment_number_{i}_aaaaaaaaaaaaaaa"));
        }
        let wide_dir = crate::win_fs::to_extended_wide(&deep);
        assert!(wide_dir.len() > 260, "test path must exceed MAX_PATH");
        fs::create_dir_all(crate::win_fs::normalize_extended_string(&deep))
            .expect("create deep dir");
        let deep_file = PathBuf::from(crate::win_fs::normalize_extended_string(&deep.join("f.txt")));
        fs::write(&deep_file, b"long path payload").expect("write deep file");

        let rep = fast_remove_dir_all(tmp.path(), &RemoveOptions::default()).expect("rm long path");
        assert!(rep.files_deleted >= 1);
        assert!(!deep_file.exists());
    }

    #[test]
    fn query_volume_trim_support_on_system_temp_drive() {
        let temp = std::env::temp_dir();
        let supported = query_volume_trim_support(&temp)
            .expect("query_volume_trim_support must succeed cleanly on temp drive");
        // Verify type & graceful handling of non-local UNC path without crashing
        let _ = supported;
        let unc = query_volume_trim_support(Path::new(r"\\127.0.0.1\nonexistent_share\file.bin"))
            .expect("UNC path must return Ok(false) gracefully");
        assert!(!unc);
    }

    #[test]
    fn trim_file_extents_on_temp_file_handles_cleanly() {
        let tmp = TempDirGuard::new("trim_extents");
        let file_path = tmp.path().join("trim_target.bin");
        let payload = vec![0xA5u8; 64 * 1024];
        fs::write(&file_path, &payload).expect("write 64KiB temp file");

        let report = trim_file_extents(&file_path).expect("trim_file_extents must not crash");
        assert_eq!(report.file_bytes, 64 * 1024);
        if report.trim_supported && report.executed {
            assert_eq!(report.aligned_trim_bytes, 64 * 1024);
            assert_eq!(report.ranges_submitted, 1);
        }

        // Small (< 4KiB) file must return cleanly with executed = false
        let tiny_path = tmp.path().join("tiny.bin");
        fs::write(&tiny_path, b"tiny").expect("write tiny file");
        let tiny_rep = trim_file_extents(&tiny_path).expect("tiny trim_file_extents");
        assert_eq!(tiny_rep.file_bytes, 4);
        assert!(!tiny_rep.executed);

        // Directory must return InvalidInput
        assert!(matches!(
            trim_file_extents(tmp.path()),
            Err(CleanerError::InvalidInput(_))
        ));

        // Volume retrim helper on temp directory must never crash even without elevation
        let retrim = run_volume_retrim(tmp.path()).expect("run_volume_retrim");
        assert!(!retrim.volume_mount.is_empty());
    }
}
