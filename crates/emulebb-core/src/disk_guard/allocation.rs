//! Credit proven allocation only when the ordinary reservation falls short.
use super::*;

type Probe = Option<(String, Option<disk_space::VolumeSpace>)>;

pub(super) fn check_volume(
    key: &str,
    volume: &ProtectedVolume,
    input: &[StorageSpaceReservation],
    probes: &HashMap<&Path, Probe>,
    inspect: impl Fn(&Path) -> Probe,
    allocated_volume: impl Fn(&StorageSpaceReservation) -> Option<String>,
) -> Option<()> {
    let space = volume.space?;
    let floor = volume_floor_bytes(
        space.total_bytes,
        volume.free_floor_bytes,
        volume.automatic_floor,
    );
    let mut available = space.available_bytes;
    let mut reserved = volume.reserved_bytes;
    if volume_meets_reservation(available, reserved, floor) {
        return Some(());
    }
    // A saturated sum cannot safely be reduced. An allocation never
    // contributes free bytes to a volume already below its floor.
    if reserved == u64::MAX || available < floor {
        return None;
    }
    for item in input {
        // Do not revisit a skipped mount or discount a missing alias.
        let Some(Some((pool, Some(_)))) = probes.get(item.path.as_path()) else {
            continue;
        };
        if pool != key || item.bytes == 0 || allocated_volume(item).as_deref() != Some(key) {
            continue;
        }
        // A writer might have consumed the original free bytes between
        // the first probe and the allocation query. Sample in that order
        // again on the same pool before reducing the remaining commitment.
        let (current, fresh) = inspect(&item.path)?;
        let fresh = fresh?;
        if current != key || fresh.total_bytes != space.total_bytes {
            return None;
        }
        available = available.min(fresh.available_bytes);
        reserved = reserved.checked_sub(item.bytes)?;
        if volume_meets_reservation(available, reserved, floor) {
            return Some(());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const FLOOR: u64 = 2 * MIB;
    const REMAINING: u64 = 99 * MIB;
    const STAGE: u64 = 100 * MIB;

    fn sample(key: &str, available: u64) -> Probe {
        Some((
            key.to_owned(),
            Some(disk_space::VolumeSpace {
                available_bytes: available,
                total_bytes: 1024 * MIB,
            }),
        ))
    }

    fn claim(path: &str, bytes: u64) -> StorageSpaceReservation {
        StorageSpaceReservation {
            path: path.into(),
            bytes,
            floor: FLOOR,
            required: true,
            payload: None,
        }
    }

    // One 1 MiB write at the end of a 100 MiB file. Only the temp claim
    // may change, regardless of the incoming directory or other writers.
    fn permits(
        shared: bool,
        additional: u64,
        available: u64,
        fresh: Probe,
        allocated: Option<&str>,
    ) -> (bool, usize) {
        let input = [
            claim("temp", REMAINING),
            claim("incoming", STAGE),
            claim("other", additional),
        ];
        let mut volumes = HashMap::new();
        let mut probes = HashMap::new();
        for item in &input {
            let pool = if !shared && item.path == Path::new("incoming") {
                "other-pool"
            } else {
                "main"
            };
            let probe = sample(pool, available);
            let (key, space) = probe.clone().unwrap();
            reserve_on_volume_key(&mut volumes, key, space, item.bytes, item.floor);
            probes.insert(item.path.as_path(), probe);
        }
        let calls = Cell::new(0);
        let result = check_volume(
            "main",
            &volumes["main"],
            &input,
            &probes,
            |path| {
                assert_eq!(path, Path::new("temp"));
                fresh.clone()
            },
            |item| {
                if item.path != Path::new("temp") {
                    return None;
                }
                calls.set(calls.get() + 1);
                allocated.map(str::to_owned)
            },
        );
        (result.is_some(), calls.get())
    }

    #[test]
    fn dense_tail_avoids_double_charging_but_keeps_shared_stage_and_live_claims() {
        let other = 7 * MIB;
        for shared in [true, false] {
            let enough = FLOOR + other + if shared { STAGE } else { 0 };
            let run =
                |free, allocated| permits(shared, other, free, sample("main", free), allocated);
            assert_eq!(run(enough, Some("main")), (true, 1));
            assert_eq!(run(enough - 1, Some("main")), (false, 1));
            assert_eq!(run(enough, None), (false, 1));
            assert_eq!(run(enough, Some("foreign")), (false, 1));
            // No allocation I/O on a healthy volume or below the floor.
            assert_eq!(run(enough + REMAINING, None), (true, 0));
            assert_eq!(run(FLOOR - 1, Some("main")), (false, 0));
        }
    }

    #[test]
    fn credit_requires_fresh_space_on_the_same_pool_and_an_exact_sum() {
        let enough = FLOOR + STAGE;
        for fresh in [None, sample("foreign", enough), sample("main", enough - 1)] {
            assert_eq!(permits(true, 0, enough, fresh, Some("main")), (false, 1));
        }
        assert_eq!(
            permits(true, u64::MAX, enough, None, Some("main")),
            (false, 0)
        );
    }
}
