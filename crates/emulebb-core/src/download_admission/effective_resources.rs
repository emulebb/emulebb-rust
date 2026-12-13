use std::num::{NonZeroU64, NonZeroUsize};

#[derive(Clone, Copy)]
pub(super) struct Resources {
    pub(super) memory_bytes: u64,
    pub(super) cpus: usize,
    pub(super) source: &'static str,
}

pub(super) fn detect(system: &sysinfo::System) -> Option<Resources> {
    let ram = NonZeroU64::new(system.total_memory())?.get();
    let cpus = std::thread::available_parallelism().ok()?.get();
    let (memory_bytes, cpus, source) = platform_limits(system, ram, cpus)?;
    NonZeroU64::new(memory_bytes)?;
    NonZeroUsize::new(cpus)?;
    Some(Resources {
        memory_bytes,
        cpus,
        source,
    })
}

#[cfg(unix)]
fn process_memory_limit(ram: u64) -> Option<u64> {
    // OpenBSD caps the data segment and provides no address-space rlimit.
    #[cfg(target_os = "openbsd")]
    let resource = libc::RLIMIT_DATA;
    #[cfg(not(target_os = "openbsd"))]
    let resource = libc::RLIMIT_AS;

    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: limit supplies writable storage for one rlimit.
    if unsafe { libc::getrlimit(resource, limit.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: The successful getrlimit call initialized limit.
    let limit = unsafe { limit.assume_init() }.rlim_cur;
    if limit == libc::RLIM_INFINITY {
        return Some(ram);
    }
    // rlim_t is signed on FreeBSD and unsigned on Linux.
    u64::try_from(i128::from(ram).min(i128::from(limit))).ok()
}

#[cfg(target_os = "linux")]
fn platform_limits(
    system: &sysinfo::System,
    ram: u64,
    cpus: usize,
) -> Option<(u64, usize, &'static str)> {
    let ram = process_memory_limit(ram)?;
    let memberships = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let (mut ram, cpus, found) =
        linux_cgroup_limits(
            &memberships,
            &mounts,
            ram,
            cpus,
            |path| match std::fs::read_to_string(path) {
                Ok(value) => Some(Some(value)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(None),
                Err(_) => None,
            },
        )?;
    if let Some(limit) = system.cgroup_limits() {
        ram = ram.min(NonZeroU64::new(limit.total_memory)?.get());
    }
    Some((
        ram,
        cpus,
        if found {
            "linux_cgroup_and_process"
        } else {
            "linux_process"
        },
    ))
}

#[cfg(any(target_os = "linux", test))]
fn linux_cgroup_limits(
    memberships: &str,
    mounts: &str,
    ram: u64,
    cpus: usize,
    mut read: impl FnMut(&std::path::Path) -> Option<Option<String>>,
) -> Option<(u64, usize, bool)> {
    use std::path::Path;

    let mut detected = ram;
    let mut cpus = cpus;
    let mut found = false;
    for mount in mounts.lines() {
        let Some((before, after)) = mount.split_once(" - ") else {
            continue;
        };
        let mut filesystem = after.split_whitespace();
        let kind = filesystem.next()?;
        let _device = filesystem.next()?;
        let options = filesystem.next()?;
        if kind != "cgroup2" && kind != "cgroup" {
            continue;
        }
        let mut fields = before.split_whitespace().skip(3);
        let root = Path::new(fields.next()?);
        let mountpoint = Path::new(fields.next()?);
        let unified = kind == "cgroup2";
        for membership in memberships.lines() {
            let mut fields = membership.splitn(3, ':');
            fields.next()?;
            let controllers = fields.next()?;
            let member = Path::new(fields.next()?);
            if unified != controllers.is_empty() {
                continue;
            }
            let matches = |name| {
                unified
                    || (options.split(',').any(|item| item == name)
                        && controllers.split(',').any(|item| item == name))
            };
            if !matches("memory") && !matches("cpu") {
                continue;
            }
            let Ok(relative) = member.strip_prefix(root) else {
                continue;
            };
            // Reject paths escaping the mounted controller hierarchy.
            if !relative
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
            {
                return None;
            }
            found = true;
            for group in mountpoint
                .join(relative)
                .ancestors()
                .take_while(|group| group.starts_with(mountpoint))
            {
                let memory_file = group.join(if unified {
                    "memory.max"
                } else {
                    "memory.limit_in_bytes"
                });
                if matches("memory")
                    && let Some(contents) = read(&memory_file)?
                    && contents.trim() != "max"
                {
                    detected = detected.min(contents.trim().parse().ok()?);
                }
                if matches("cpu") && unified {
                    let cpu_file = group.join("cpu.max");
                    if let Some(text) = read(&cpu_file)? {
                        let mut parts = text.split_whitespace();
                        let quota = parts.next()?;
                        if quota != "max" {
                            cpus = cpus.min(quota_cpus(
                                quota.parse().ok()?,
                                parts.next()?.parse().ok()?,
                            )?);
                        }
                    }
                } else if matches("cpu")
                    && let Some(quota) = read(&group.join("cpu.cfs_quota_us"))?
                    && let Ok(quota) = quota.trim().parse::<i64>()
                    && quota > 0
                {
                    let period = read(&group.join("cpu.cfs_period_us"))??;
                    cpus = cpus.min(quota_cpus(quota as u64, period.trim().parse().ok()?)?);
                }
            }
        }
    }
    if !found
        && memberships
            .lines()
            .any(|line| line.splitn(3, ':').nth(2) != Some("/"))
    {
        return None;
    }
    Some((detected, cpus, found))
}

#[cfg(any(target_os = "linux", test))]
fn quota_cpus(quota: u64, period: u64) -> Option<usize> {
    if quota == 0 {
        return None;
    }
    let cpus = quota.checked_div(period)?.max(1);
    Some(usize::try_from(cpus).unwrap_or(usize::MAX))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn platform_limits(
    _system: &sysinfo::System,
    ram: u64,
    cpus: usize,
) -> Option<(u64, usize, &'static str)> {
    Some((process_memory_limit(ram)?, cpus, "unix_process"))
}

#[cfg(windows)]
fn platform_limits(
    _system: &sysinfo::System,
    ram: u64,
    cpus: usize,
) -> Option<(u64, usize, &'static str)> {
    use windows_sys::Win32::System::{JobObjects::*, Threading::GetCurrentProcess};
    let mut in_job = 0;
    // SAFETY: the current process pseudo-handle is valid and the flag is writable.
    if unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job) } == 0 {
        return None;
    }
    if in_job == 0 {
        return Some((ram, cpus, "windows_process"));
    }

    fn query<T: Default>(kind: JOBOBJECTINFOCLASS) -> Option<T> {
        let mut info = T::default();
        // SAFETY: each caller supplies the matching Windows layout; a null
        // job handle queries the calling process's associated job.
        let ok = unsafe {
            QueryInformationJobObject(
                std::ptr::null_mut(),
                kind,
                (&mut info as *mut T).cast(),
                std::mem::size_of::<T>() as u32,
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(info)
    }

    let memory: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = query(JobObjectExtendedLimitInformation)?;
    let flags = memory.BasicLimitInformation.LimitFlags;
    let mut ram = ram;
    if flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 {
        ram = ram.min(memory.JobMemoryLimit as u64);
    }
    if flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0 {
        ram = ram.min(memory.ProcessMemoryLimit as u64);
    }
    let cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = query(JobObjectCpuRateControlInformation)?;
    let mut worker_cpus = cpus;
    if cpu.ControlFlags & JOB_OBJECT_CPU_RATE_CONTROL_ENABLE != 0 {
        let rate = if cpu.ControlFlags & JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP != 0 {
            // SAFETY: HARD_CAP selects CpuRate.
            Some(unsafe { cpu.Anonymous.CpuRate })
        } else if cpu.ControlFlags & JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE != 0 {
            // SAFETY: MIN_MAX_RATE selects the MinRate/MaxRate layout.
            Some(unsafe { u32::from(cpu.Anonymous.Anonymous.MaxRate) })
        } else {
            None
        };
        if let Some(rate) = rate {
            if !(1..=10_000).contains(&rate) {
                return None;
            }
            worker_cpus = cpus.saturating_mul(rate as usize).div_euclid(10_000).max(1);
        }
    }
    Some((ram, worker_cpus, "windows_job"))
}

#[cfg(not(any(windows, unix)))]
fn platform_limits(
    _system: &sysinfo::System,
    _ram: u64,
    _cpus: usize,
) -> Option<(u64, usize, &'static str)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_cgroups_use_the_tightest_ancestor_ceilings() {
        let memberships = "0::/tenant/daemon";
        let mounts = "12 10 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw";
        let limits = linux_cgroup_limits(memberships, mounts, 8 << 30, 16, |path| {
            let key = path.to_string_lossy().replace('\\', "/");
            Some(match key.as_str() {
                "/sys/fs/cgroup/tenant/memory.max" => Some("1073741824".into()),
                "/sys/fs/cgroup/tenant/daemon/memory.max" => Some("max".into()),
                "/sys/fs/cgroup/tenant/cpu.max" => Some("350000 100000".into()),
                "/sys/fs/cgroup/tenant/daemon/cpu.max" => Some("200000 100000".into()),
                _ => None,
            })
        });
        assert_eq!(limits, Some((1 << 30, 2, true)));
        assert!(linux_cgroup_limits(memberships, mounts, 8 << 30, 16, |_| None).is_none());
    }

    #[test]
    fn a_fractional_quota_never_rounds_up() {
        assert_eq!(quota_cpus(50_000, 100_000), Some(1));
        assert_eq!(quota_cpus(175_000, 100_000), Some(1));
        assert_eq!(quota_cpus(799_000, 100_000), Some(7));
        assert_eq!(quota_cpus(100_000, 0), None);
    }
}
