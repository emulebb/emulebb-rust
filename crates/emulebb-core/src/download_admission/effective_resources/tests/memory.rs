use super::*;

fn nested(
    host: u64,
    process_limit: u64,
    mut read: impl FnMut(&str) -> Option<Option<String>>,
) -> Option<MemoryBudget> {
    linux_available_memory(host, process_limit, MEMBERSHIPS, MOUNTS, |path| {
        read(&path.to_string_lossy().replace('\\', "/"))
    })
}

#[test]
fn each_level_credits_only_its_own_clean_cache() {
    // A busier sibling can make the parent's *remaining* budget smaller
    // even though the child has the lowest nominal limit.
    for (parent_usage, expected, source) in [
        (900, 72, "linux_cgroup_v2"),
        (1010, 24, "linux_cgroup_v2_ancestor"),
    ] {
        let budget = nested(4096, u64::MAX, |path| {
            Some(match path {
                "/sys/fs/cgroup/tenant/daemon/memory.max" => Some("512".into()),
                "/sys/fs/cgroup/tenant/daemon/memory.current" => Some("500".into()),
                "/sys/fs/cgroup/tenant/daemon/memory.stat" => {
                    Some("anon 400\ninactive_file 90\nfile_dirty 20\nfile_writeback 10".into())
                }
                "/sys/fs/cgroup/tenant/memory.max" => Some("1024".into()),
                "/sys/fs/cgroup/tenant/memory.current" => Some(parent_usage.to_string()),
                "/sys/fs/cgroup/tenant/memory.stat" => {
                    Some("inactive_file 160\nfile_dirty 120\nfile_writeback 30".into())
                }
                "/sys/fs/cgroup/memory.max" => Some("2048".into()),
                "/sys/fs/cgroup/memory.current" => Some("2048".into()),
                "/sys/fs/cgroup/memory.stat" => {
                    Some("inactive_file 900\nfile_dirty 120\nfile_writeback 30".into())
                }
                _ => panic!("unexpected runtime read of {path}"),
            })
        })
        .unwrap();
        assert_eq!((budget.bytes, budget.source), (expected, source));
    }
}

#[test]
fn v1_uses_hierarchical_stats_inside_the_mounted_subtree() {
    let budget = linux_available_memory(
        1024,
        u64::MAX,
        "3:memory:/tenant/daemon\n2:cpu:/tenant/daemon",
        "12 10 0:32 /tenant /limits rw - cgroup cgroup rw,memory",
        |path| {
            let path = path.to_string_lossy().replace('\\', "/");
            Some(match path.as_str() {
                "/limits/daemon/memory.limit_in_bytes" => Some("512".into()),
                "/limits/daemon/memory.usage_in_bytes" => Some("522".into()),
                "/limits/daemon/memory.stat" => Some(
                    "inactive_file 400\ntotal_inactive_file 80\ntotal_dirty 20\ntotal_writeback 10"
                        .into(),
                ),
                "/limits/memory.limit_in_bytes" => None,
                _ => panic!("unexpected runtime read of {path}"),
            })
        },
    )
    .unwrap();
    assert_eq!((budget.bytes, budget.source), (40, "linux_cgroup_v1"));
}

#[test]
fn a_cpu_mount_does_not_mask_unresolved_memory_membership() {
    let budget = linux_available_memory(
        4096,
        u64::MAX,
        "3:memory:/tenant/daemon\n2:cpu:/tenant/daemon\n0::/tenant/daemon",
        "12 10 0:32 / /cpu rw - cgroup cgroup rw,cpu\n13 10 0:33 / /unified rw - cgroup2 cgroup rw",
        |_| panic!("no visible memory controller"),
    );
    assert!(budget.is_none());
    let hidden_v2 = linux_available_memory(
        4096,
        u64::MAX,
        "2:cpu:/tenant/daemon\n0::/tenant/daemon",
        "12 10 0:32 / /cpu rw - cgroup cgroup rw,cpu\n13 10 0:33 /other /unified rw - cgroup2 cgroup rw",
        |_| panic!("no visible unified memory controller"),
    );
    assert!(hidden_v2.is_none());
}

#[test]
fn host_and_process_headroom_can_bind_without_sampling_cache() {
    for (host, process, expected, source) in [
        (50, u64::MAX, 50, "host"),
        (4096, 2100, 52, "linux_process"),
        (4096, 1024, 0, "linux_process"),
    ] {
        let budget = nested(host, process, |path| {
            Some(match path {
                "/proc/self/status" if process != u64::MAX => {
                    Some("VmSize:\t 2 kB\nVmRSS:\t 1 kB".into())
                }
                "/sys/fs/cgroup/tenant/daemon/memory.max" => Some("1024".into()),
                "/sys/fs/cgroup/tenant/daemon/memory.current" => Some("900".into()),
                "/sys/fs/cgroup/tenant/memory.max" => Some("max".into()),
                "/sys/fs/cgroup/memory.max" => None,
                _ => panic!("unnecessary runtime read of {path}"),
            })
        })
        .unwrap();
        assert_eq!((budget.bytes, budget.source), (expected, source));
    }
}

#[test]
fn unknown_usage_falls_back_and_missing_cache_gives_no_credit() {
    for (current, stat, expected) in [
        (None, None, None),
        (Some("invalid"), None, None),
        (Some("500"), None, Some(12)),
        (
            Some("500"),
            Some("inactive_file 200\nfile_dirty 0"),
            Some(12),
        ),
        (Some("512"), Some("anon 512"), Some(0)),
    ] {
        let budget = nested(1024, u64::MAX, |path| {
            Some(match path {
                "/sys/fs/cgroup/tenant/daemon/memory.max" => Some("512".into()),
                "/sys/fs/cgroup/tenant/daemon/memory.current" => current.map(String::from),
                "/sys/fs/cgroup/tenant/daemon/memory.stat" => stat.map(String::from),
                "/sys/fs/cgroup/tenant/memory.max" | "/sys/fs/cgroup/memory.max" => None,
                _ => panic!("unexpected runtime read of {path}"),
            })
        });
        assert_eq!(budget.map(|budget| budget.bytes), expected);
    }
    assert!(nested(4096, 1024, |_| Some(None)).is_none());
}
