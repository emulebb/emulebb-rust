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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MemoryBudget {
    pub(super) bytes: u64,
    pub(super) source: &'static str,
}

impl MemoryBudget {
    fn host(bytes: u64) -> Self {
        Self {
            bytes,
            source: "host",
        }
    }

    fn constrain(&mut self, bytes: u64, source: &'static str) {
        if bytes < self.bytes {
            *self = Self { bytes, source };
        }
    }
}

/// Sample the remaining headroom for new downloads, independently of CPU quotas.
pub(super) fn available_memory(system: &sysinfo::System) -> Option<MemoryBudget> {
    let ram = NonZeroU64::new(system.total_memory())?.get();
    let host = system.available_memory().min(ram);
    if host == 0 {
        return Some(MemoryBudget::host(0));
    }
    #[cfg(target_os = "linux")]
    {
        // Re-resolve membership on each scheduler tick so migration cannot leave
        // us sampling the old group's limits or usage.
        let (memberships, mounts) = linux_hierarchy()?;
        linux_available_memory(
            host,
            process_memory_limit(u64::MAX)?,
            &memberships,
            &mounts,
            read_linux_file,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut budget = MemoryBudget::host(host);
        let (limit, _, source) = platform_limits(system, ram, 1)?;
        budget.constrain(limit, source);
        if let Some(limit) = system.cgroup_limits() {
            budget.constrain(limit.free_memory.min(limit.total_memory), "cgroup");
        }
        Some(budget)
    }
}

#[cfg(target_os = "linux")]
fn linux_hierarchy() -> Option<(String, String)> {
    Some((
        std::fs::read_to_string("/proc/self/cgroup").ok()?,
        std::fs::read_to_string("/proc/self/mountinfo").ok()?,
    ))
}

#[cfg(target_os = "linux")]
fn read_linux_file(path: &std::path::Path) -> Option<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(value) => Some(Some(value)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_available_memory(
    host: u64,
    process_limit: u64,
    memberships: &str,
    mounts: &str,
    mut read: impl FnMut(&std::path::Path) -> Option<Option<String>>,
) -> Option<MemoryBudget> {
    let mut budget = MemoryBudget::host(host);
    if process_limit == 0 {
        budget.constrain(0, "linux_process");
    } else if process_limit != u64::MAX {
        // RLIMIT_AS constrains virtual mappings. Reclaiming file cache cannot
        // make more address space available to this process.
        let status = read(std::path::Path::new("/proc/self/status"))??;
        let mut size = status
            .lines()
            .find_map(|line| line.strip_prefix("VmSize:"))?
            .split_ascii_whitespace();
        let used = size.next()?.parse::<u64>().ok()?.checked_mul(1024)?;
        if size.next()? != "kB" {
            return None;
        }
        budget.constrain(process_limit.saturating_sub(used), "linux_process");
    }

    visit_linux_cgroups(memberships, mounts, |group| {
        if budget.bytes == 0 {
            return Some(());
        }
        let Some(limit) = group.memory_limit(&mut read)? else {
            return Some(());
        };
        let source = match (group.unified, group.ancestor) {
            (true, false) => "linux_cgroup_v2",
            (true, true) => "linux_cgroup_v2_ancestor",
            (false, false) => "linux_cgroup_v1",
            (false, true) => "linux_cgroup_v1_ancestor",
        };
        if limit == 0 {
            budget.constrain(0, source);
            return Some(());
        }
        let (usage_file, keys) = if group.unified {
            (
                "memory.current",
                ["inactive_file", "file_dirty", "file_writeback"],
            )
        } else {
            (
                "memory.usage_in_bytes",
                ["total_inactive_file", "total_dirty", "total_writeback"],
            )
        };
        let usage = read(&group.path.join(usage_file))??.trim().parse().ok()?;
        let free = limit.saturating_sub(usage);
        if free >= budget.bytes {
            return Some(());
        }
        // WHY: sibling charges can exhaust an ancestor with a larger limit.
        // Only credit clean pages from the same group as this charge, after
        // paying down any excess over a recently lowered limit.
        let cache = read(&group.path.join("memory.stat"))
            .flatten()
            .map_or(0, |stat| super::reclaimable_file_bytes(&stat, keys));
        let reclaimable = cache.saturating_sub(usage.saturating_sub(limit));
        budget.constrain(
            super::cgroup_available_memory(budget.bytes, limit, free, reclaimable),
            source,
        );
        Some(())
    })?;
    Some(budget)
}

#[cfg(target_os = "linux")]
fn platform_limits(
    system: &sysinfo::System,
    ram: u64,
    cpus: usize,
) -> Option<(u64, usize, &'static str)> {
    let ram = process_memory_limit(ram)?;
    let (memberships, mounts) = linux_hierarchy()?;
    let (mut ram, cpus, found) =
        linux_cgroup_limits(&memberships, &mounts, ram, cpus, read_linux_file)?;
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
    let mut detected = ram;
    let mut cpus = cpus;
    let found = visit_linux_cgroups(memberships, mounts, |group| {
        if let Some(limit) = group.memory_limit(&mut read)? {
            detected = detected.min(limit);
        }
        if !group.cpu {
            return Some(());
        }
        if group.unified {
            let Some(text) = read(&group.path.join("cpu.max"))? else {
                return Some(());
            };
            let mut parts = text.split_whitespace();
            let quota = parts.next()?;
            if quota != "max" {
                cpus = cpus.min(quota_cpus(
                    quota.parse().ok()?,
                    parts.next()?.parse().ok()?,
                )?);
            }
        } else if let Some(quota) = read(&group.path.join("cpu.cfs_quota_us"))?
            && let Ok(quota) = quota.trim().parse::<i64>()
            && quota > 0
        {
            let period = read(&group.path.join("cpu.cfs_period_us"))??;
            cpus = cpus.min(quota_cpus(quota as u64, period.trim().parse().ok()?)?);
        }
        Some(())
    })?;
    Some((detected, cpus, found))
}

#[cfg(any(target_os = "linux", test))]
struct LinuxGroup<'a> {
    path: &'a std::path::Path,
    ancestor: bool,
    unified: bool,
    memory: bool,
    cpu: bool,
}

#[cfg(any(target_os = "linux", test))]
impl LinuxGroup<'_> {
    fn memory_limit(
        &self,
        read: &mut impl FnMut(&std::path::Path) -> Option<Option<String>>,
    ) -> Option<Option<u64>> {
        if !self.memory {
            return Some(None);
        }
        let file = if self.unified {
            "memory.max"
        } else {
            "memory.limit_in_bytes"
        };
        let Some(text) = read(&self.path.join(file))? else {
            // The root or a group without a delegated controller has no limit file.
            return Some(None);
        };
        if self.unified && text.trim() == "max" {
            return Some(None);
        }
        text.trim().parse().ok().map(Some)
    }
}

/// Visit each applicable controller from the process group up to the mount root.
#[cfg(any(target_os = "linux", test))]
fn visit_linux_cgroups(
    memberships: &str,
    mounts: &str,
    mut visit: impl FnMut(LinuxGroup<'_>) -> Option<()>,
) -> Option<bool> {
    use std::path::Path;

    let legacy_memory = memberships.lines().any(|line| {
        line.split(':')
            .nth(1)
            .is_some_and(|list| list.split(',').any(|name| name == "memory"))
    });
    let mut found = false;
    let mut found_memory = false;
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
            let memory = matches("memory") && !(unified && legacy_memory);
            let cpu = matches("cpu");
            if !memory && !cpu {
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
            found_memory |= memory;
            for (depth, group) in mountpoint
                .join(relative)
                .ancestors()
                .take_while(|group| group.starts_with(mountpoint))
                .enumerate()
            {
                visit(LinuxGroup {
                    path: group,
                    ancestor: depth > 0,
                    unified,
                    memory,
                    cpu,
                })?;
            }
        }
    }
    // A CPU-only mount cannot establish the bounds of a hidden memory hierarchy.
    if !found_memory && (legacy_memory || memberships.lines().any(|line| line.starts_with("0::"))) {
        return None;
    }
    if !found
        && memberships
            .lines()
            .any(|line| line.splitn(3, ':').nth(2) != Some("/"))
    {
        return None;
    }
    Some(found)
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

    mod memory;

    const MEMBERSHIPS: &str = "0::/tenant/daemon";
    const MOUNTS: &str = "12 10 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw";

    #[test]
    fn nested_cgroups_use_the_tightest_ancestor_ceilings() {
        let read = |path: &std::path::Path| {
            let key = path.to_string_lossy().replace('\\', "/");
            Some(match key.as_str() {
                "/sys/fs/cgroup/tenant/memory.max" => Some("1073741824".into()),
                "/sys/fs/cgroup/tenant/memory.current" => Some("1006632960".into()),
                "/sys/fs/cgroup/tenant/daemon/memory.max" => Some("max".into()),
                "/sys/fs/cgroup/tenant/cpu.max" => Some("350000 100000".into()),
                "/sys/fs/cgroup/tenant/daemon/cpu.max" => Some("200000 100000".into()),
                _ => None,
            })
        };
        let limits = linux_cgroup_limits(MEMBERSHIPS, MOUNTS, 8 << 30, 16, read);
        assert_eq!(limits, Some((1 << 30, 2, true)));
        let budget = linux_available_memory(8 << 30, u64::MAX, MEMBERSHIPS, MOUNTS, read).unwrap();
        assert_eq!(budget.bytes, 64 << 20);
        assert_eq!(budget.source, "linux_cgroup_v2_ancestor");
        assert!(linux_cgroup_limits(MEMBERSHIPS, MOUNTS, 8 << 30, 16, |_| None).is_none());
        assert!(linux_available_memory(8 << 30, u64::MAX, MEMBERSHIPS, MOUNTS, |_| None).is_none());
    }

    #[test]
    fn a_fractional_quota_never_rounds_up() {
        assert_eq!(quota_cpus(50_000, 100_000), Some(1));
        assert_eq!(quota_cpus(175_000, 100_000), Some(1));
        assert_eq!(quota_cpus(799_000, 100_000), Some(7));
        assert_eq!(quota_cpus(100_000, 0), None);
    }
}
