//! A mutable partial file requires a verified snapshot of the whole part.

use super::{
    ED2K_EMBLOCK_SIZE, ED2K_PART_SIZE, Ed2kTransferRuntime, Instant, fs, partial_payload_pair,
    unique_test_dir,
};
use std::io::{Seek, SeekFrom, Write};

const PART: usize = ED2K_PART_SIZE as usize;

#[tokio::test]
async fn partial_upload_part_switch_checks_integrity_before_reusing_storage() {
    let root = unique_test_dir("partial-switch");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let (hash, job) = partial_payload_pair(&runtime, &vec![1; PART], &vec![2; PART]).await;
    let (_, mut reader) = runtime
        .admit_upload_reader(&hash, None)
        .await
        .unwrap()
        .unwrap();
    let second = ED2K_PART_SIZE;
    for (start, expected) in [(0, 1), (second, 2)] {
        assert_eq!(
            reader.read_range(start, start + 16).await.unwrap().unwrap(),
            [expected; 16]
        );
        assert_eq!(
            reader
                .read_range(start + 8, start + 24)
                .await
                .unwrap()
                .unwrap(),
            [expected; 16]
        );
    }
    assert_eq!(reader.disk_read_count(), 2);
    assert_eq!(reader.cache_hit_count(), 2);
    let peak = reader.peak_part_buffer_bytes;

    // A change outside the requested block still invalidates its whole part.
    let path = runtime.payload_path(job.token.job_id).unwrap();
    let mut file = fs::File::options().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(second - 1)).unwrap();
    file.write_all(&[9]).unwrap();
    file.sync_data().unwrap();
    assert!(reader.read_range(0, 16).await.is_err());
    assert_eq!(reader.cached_len(), 0);
    assert_eq!(
        reader
            .read_range(second, second + 16)
            .await
            .unwrap()
            .unwrap(),
        [2; 16]
    );

    file.set_len(16).unwrap();
    let mut retained = 0;
    for _ in 0..2 {
        assert!(reader.read_range(0, 16).await.is_err());
        retained = retained.max(reader.cached_len());
    }
    drop((file, reader, runtime));
    fs::remove_dir_all(root).unwrap();
    assert_eq!((peak, retained), (PART, 0));
}

#[tokio::test]
#[ignore = "opt-in mixed partial upload snapshot measurements"]
async fn compare_partial_upload_buffers() {
    let root = unique_test_dir("partial-switch-measurement");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let (hash, _) = partial_payload_pair(&runtime, &vec![1; PART], &vec![2; PART]).await;
    for trial in 1..=5 {
        let (_, mut left) = runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .unwrap();
        let (_, mut right) = runtime
            .admit_upload_reader(&hash, None)
            .await
            .unwrap()
            .unwrap();
        let mut first = None;
        let start = Instant::now();
        // One reader takes three contiguous blocks before each part switch.
        // The other alternates between parts for every block.
        for i in 0..24 {
            let a = (i / 3) % 2;
            let b = (i + 1) % 2;
            let x = ED2K_PART_SIZE * a + ED2K_EMBLOCK_SIZE * (i % 3);
            let y = ED2K_PART_SIZE * b + ED2K_EMBLOCK_SIZE * i;
            let (one, two) = tokio::join!(
                left.read_range(x, x + ED2K_EMBLOCK_SIZE),
                right.read_range(y, y + ED2K_EMBLOCK_SIZE)
            );
            first.get_or_insert_with(|| start.elapsed());
            for (bytes, part) in [(one, a), (two, b)] {
                let bytes = bytes.unwrap().unwrap();
                assert_eq!(bytes.len(), ED2K_EMBLOCK_SIZE as usize);
                assert!(bytes.iter().all(|&v| u64::from(v) == part + 1));
            }
        }
        let elapsed = start.elapsed();
        let reads = left.disk_read_count() + right.disk_read_count();
        let hits = left.cache_hit_count() + right.cache_hit_count();
        let read_bytes = left.disk_read_bytes() + right.disk_read_bytes();
        assert_eq!((reads, hits, read_bytes), (32, 16, 32 * ED2K_PART_SIZE));
        let left_peak = left.peak_part_buffer_bytes;
        let right_peak = right.peak_part_buffer_bytes;
        let first_pair_us = first.unwrap().as_micros();
        let elapsed_us = elapsed.as_micros();
        let verified = 48 * ED2K_EMBLOCK_SIZE;
        println!(
            "partial trial={trial} reads={reads} hits={hits} disk={read_bytes} verified={verified} left_peak={left_peak} right_peak={right_peak} first_pair_us={first_pair_us} elapsed_us={elapsed_us}"
        );
    }
    drop(runtime);
    fs::remove_dir_all(root).unwrap();
}
