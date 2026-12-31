//! Compare verified reader policies over warm files and two raw TCP loopback
//! receivers. The measured path excludes packet encoding, pacing and peer queues.
use std::{fs, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::{
    ED2K_EMBLOCK_SIZE as BLOCK, Ed2kHash, Ed2kTransferRuntime, Ed2kVerifiedRangeReader, Instant,
    MAX_UPLOAD_REQUEST_RANGE_BYTES, Result, UploadRange, VecDeque, next_block,
};
use crate::{ed2k_transfer::test_support::admit_local_share, paths::unique_test_dir};

const BATCHES: u64 = 16;
const BLOCKS_PER_PEER: u64 = BATCHES * 5;
// Force the two slots to share less than two maximum windows.
const CACHE_BLOCKS: u64 = 5;

fn requested_window(ranges: &VecDeque<UploadRange>) -> u64 {
    let mut through = ranges[0].end;
    for range in ranges.iter().skip(1) {
        if range.start != through {
            break;
        }
        through = range.end;
    }
    (through - ranges[0].cursor).min(MAX_UPLOAD_REQUEST_RANGE_BYTES)
}

fn range(start: u64, cursor: u64, end: u64) -> UploadRange {
    UploadRange { start, cursor, end }
}

#[test]
fn read_ahead_advances_to_a_one_byte_remainder() {
    let mut ranges = VecDeque::from([range(0, 0, BLOCK + 1)]);
    assert_eq!(next_block(&ranges), (0, BLOCK, 3 * BLOCK));
    assert_eq!(requested_window(&ranges), BLOCK + 1);
    ranges[0].cursor = BLOCK;
    assert_eq!(next_block(&ranges), (BLOCK, BLOCK + 1, 1));
    assert_eq!(requested_window(&ranges), 1);
}

#[test]
fn read_ahead_includes_only_the_contiguous_tail_after_a_partial_cursor() {
    let ranges = VecDeque::from([
        range(0, BLOCK, 2 * BLOCK),
        range(2 * BLOCK, 2 * BLOCK, 2 * BLOCK + 7),
        range(3 * BLOCK, 3 * BLOCK, 4 * BLOCK),
    ]);
    assert_eq!(next_block(&ranges), (BLOCK, 2 * BLOCK, 3 * BLOCK));
    assert_eq!(requested_window(&ranges), BLOCK + 7);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pattern {
    Sequential,
    PairThenGap,
    Scattered,
    SequentialThenScattered,
    Disconnect,
}

impl Pattern {
    fn batch(self, peer: usize, turn: u64) -> VecDeque<UploadRange> {
        (0..3)
            .map(|i| {
                let offset = match self {
                    Self::Sequential | Self::Disconnect => turn * 3 + i,
                    Self::PairThenGap => turn * 5 + if i == 2 { 4 } else { i },
                    // A fixed permutation keeps the scattered trace reproducible.
                    Self::Scattered => (turn * 3 + i) * 17 % BLOCKS_PER_PEER,
                    Self::SequentialThenScattered if turn < BATCHES / 2 => turn * 3 + i,
                    Self::SequentialThenScattered => {
                        let half = BLOCKS_PER_PEER / 2;
                        half + (turn * 3 + i) * 17 % half
                    }
                };
                let start = (peer as u64 * BLOCKS_PER_PEER + offset) * BLOCK;
                range(start, start, start + BLOCK)
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Window {
    Current,
    Requested,
    Rate,
}

struct Slot {
    sender: TcpStream,
    receiver: TcpStream,
    reader: Option<Ed2kVerifiedRangeReader>,
    delivered: u64,
}

impl Slot {
    async fn connect() -> Result<Self> {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await?;
        let sender = TcpStream::connect(listener.local_addr()?).await?;
        let (receiver, _) = listener.accept().await?;
        sender.set_nodelay(true)?;
        Ok(Self {
            sender,
            receiver,
            reader: None,
            delivered: 0,
        })
    }

    fn window(&self, policy: Window, ranges: &VecDeque<UploadRange>, elapsed: Duration) -> u64 {
        let requested = requested_window(ranges);
        if policy == Window::Requested {
            return requested;
        }
        // Start at one block. Reserve at most two milliseconds of this peer's
        // measured receive rate, rounded up to the next whole block.
        let lead = Duration::from_millis(2);
        let blocks = (u128::from(self.delivered / BLOCK) * lead.as_nanos())
            .div_ceil(elapsed.as_nanos().max(1))
            .clamp(1, u128::from(MAX_UPLOAD_REQUEST_RANGE_BYTES / BLOCK));
        requested.min(blocks as u64 * BLOCK)
    }
}

#[derive(Debug, Default)]
struct Counts {
    logical_opens: usize,
    reads: usize,
    hits: usize,
    read_bytes: u64,
    delivered: u64,
    peak_cache: usize,
    peak_cache_and_send: usize,
    final_cache: usize,
}

async fn measure(
    runtime: &Ed2kTransferRuntime,
    hash: &Ed2kHash,
    source: &[u8],
    pattern: Pattern,
    policy: Window,
    trial: usize,
) -> Result<()> {
    let mut slots = vec![Slot::connect().await?, Slot::connect().await?];
    let mut received = vec![0; BLOCK as usize];
    let mut counts = Counts::default();
    // Charge whole logical blocks independently of allocator rounding.
    let occupied = |reader: &Ed2kVerifiedRangeReader| (reader.cached_len() as u64).div_ceil(BLOCK);
    let mut used = 0_u64;
    let mut first = None;
    let mut last = Duration::ZERO;
    let started = Instant::now();
    for turn in 0..BATCHES {
        let mut batches = [pattern.batch(0, turn), pattern.batch(1, turn)];
        for step in 0..3 {
            for (slot, ranges) in slots.iter_mut().zip(&mut batches) {
                if let Some(reader) = &slot.reader {
                    used -= occupied(reader);
                    counts.final_cache -= reader.cached_capacity();
                }
                if step == 0 {
                    let (_, reader) = runtime
                        .admit_upload_reader(hash, slot.reader.take())
                        .await?
                        .expect("unchanged source must remain eligible");
                    // A reused reader has already completed at least one read.
                    counts.logical_opens += usize::from(reader.disk_read_count() == 0);
                    slot.reader = Some(reader);
                }
                let (start, end, baseline) = next_block(ranges);
                let wanted = match policy {
                    Window::Current => baseline,
                    _ => slot.window(policy, ranges, started.elapsed()),
                };
                let reader = slot.reader.as_mut().unwrap();
                let ahead = wanted.min((CACHE_BLOCKS - used) * BLOCK);
                let bytes_before = reader.disk_read_bytes();
                let reads_before = reader.disk_read_count();
                let hits_before = reader.cache_hit_count();
                let bytes = runtime
                    .read_verified_range_with_reader(reader, start, end, ahead)
                    .await?
                    .expect("verified fixture block");
                used += occupied(reader);
                assert!(used <= CACHE_BLOCKS);
                counts.final_cache += reader.cached_capacity();
                counts.peak_cache = counts.peak_cache.max(counts.final_cache);
                counts.peak_cache_and_send = counts
                    .peak_cache_and_send
                    .max(counts.final_cache + bytes.capacity());
                counts.read_bytes += reader.disk_read_bytes() - bytes_before;
                counts.reads += reader.disk_read_count() - reads_before;
                counts.hits += reader.cache_hit_count() - hits_before;

                assert_eq!(bytes.len(), received.len());
                let (_, at) = tokio::try_join!(slot.sender.write_all(&bytes), async {
                    slot.receiver
                        .read_exact(&mut received)
                        .await
                        .map(|_| started.elapsed())
                })?;
                last = at;
                first.get_or_insert(at);
                assert_eq!(received, source[start as usize..end as usize]);
                counts.delivered += BLOCK;
                slot.delivered += BLOCK;
                ranges.pop_front();
            }
            if pattern == Pattern::Disconnect && turn == 0 && step == 0 {
                // Close the second receiver after one block of its accepted triple.
                let closed = slots.pop().unwrap();
                let reader = closed.reader.as_ref().unwrap();
                used -= occupied(reader);
                counts.final_cache -= reader.cached_capacity();
            }
        }
    }
    let first = first.unwrap();
    let sustained = (counts.delivered - BLOCK) as f64 / (last - first).as_secs_f64();
    eprintln!(
        "{pattern:?} {policy:?} trial={trial} {counts:?} first_block={first:?} sustained_Bps={sustained:.0}"
    );
    let blocks = if pattern == Pattern::Disconnect {
        3 * BATCHES + 1
    } else {
        6 * BATCHES
    };
    if pattern == Pattern::SequentialThenScattered {
        assert_eq!(used, 2, "one final scattered block per reader");
    }
    assert_eq!(counts.logical_opens, 2);
    assert_eq!(counts.delivered, blocks * BLOCK);
    assert_eq!(counts.reads + counts.hits, blocks as usize);
    let extra = match (pattern, policy) {
        (Pattern::PairThenGap, Window::Current) => BATCHES,
        (Pattern::Disconnect, Window::Current | Window::Requested) => 1,
        _ => 0,
    };
    assert_eq!(counts.read_bytes, counts.delivered + extra * BLOCK);
    Ok(())
}

#[tokio::test]
#[ignore = "opt-in warm verified read-ahead comparison over loopback TCP"]
async fn compare_verified_upload_read_ahead() -> Result<()> {
    let root = unique_test_dir("upload-read-ahead");
    let runtime = Ed2kTransferRuntime::load_or_create(&root)?;
    let library = root.join("library");
    fs::create_dir_all(&library)?;
    let path = library.join("sample.bin");
    let mut source = (0..2 * BLOCKS_PER_PEER * BLOCK)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(&path, &source)?;
    let hash = runtime
        .ingest_local_file(&path, "sample.bin")
        .await?
        .file_hash
        .parse()?;
    admit_local_share(&runtime, &library, &path).await;
    for pattern in [
        Pattern::Sequential,
        Pattern::PairThenGap,
        Pattern::Scattered,
        Pattern::SequentialThenScattered,
        Pattern::Disconnect,
    ] {
        let mut order = [Window::Current, Window::Requested, Window::Rate];
        for trial in 1..=order.len() {
            for policy in order {
                measure(&runtime, &hash, &source, pattern, policy, trial).await?;
            }
            order.rotate_left(1);
        }
    }

    // An already accepted block is a snapshot. A fresh request must still
    // pass source admission even if its bytes were in the idle reader.
    let (_, mut reader) = runtime.admit_upload_reader(&hash, None).await?.unwrap();
    let first = reader.read_range(0, BLOCK).await?.unwrap();
    assert_eq!(first, source[..BLOCK as usize]);
    assert_eq!(reader.disk_read_bytes(), 3 * BLOCK);
    let saved = root.join("original.bin");
    let cached = Some(reader);
    #[cfg(windows)]
    let cached = {
        // Windows denies rename while the stable handle remains open.
        assert!(fs::rename(&path, &saved).is_err());
        drop(cached);
        None
    };
    fs::rename(&path, &saved)?;
    source.fill(0x55);
    fs::write(&path, source)?;
    assert!(runtime.admit_upload_reader(&hash, cached).await?.is_none());
    runtime.drain_local_mutations().await?;
    drop(runtime);
    fs::remove_dir_all(root)?;
    Ok(())
}
