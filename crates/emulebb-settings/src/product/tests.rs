use super::*;
use serde_json::json;

fn key(value: &str) -> SettingKey {
    SettingKey::parse(value).unwrap()
}
fn edit(value: Value) -> SettingsEdit {
    serde_json::from_value(value).unwrap()
}
fn apply_value(
    saved: &SavedSettings,
    field: &str,
    value: &Value,
) -> Result<SavedSettings, SettingsError> {
    saved.edited(&SettingsEdit::setting_value(key(field), value)?)
}

#[test]
fn kad_service_limits_are_independent_validated_live_settings() {
    let initial = SavedSettings::default();
    let publish = "sharing.kadPublishMaxPacketsPerSecond";
    let serving = "sharing.kadBuddyMaxSlots";
    let constrained = apply_value(&initial, publish, &json!(2)).unwrap();
    let stopped = apply_value(&constrained, serving, &json!(0)).unwrap();
    let values = stopped.values();
    assert_eq!(values.sharing.kad_publish_max_packets_per_second, 2);
    assert_eq!(values.sharing.kad_buddy_max_slots, 0);
    assert!(values.sharing.kad_publishing_enabled && values.network.kad_enabled);
    let plan = SettingsApplicationPlan::new(&initial.values(), &values).unwrap();
    assert!(plan.pending_restart().is_empty());
    assert_eq!(plan.candidate(), &values);
    for (field, value) in [(publish, 1), (publish, 129), (serving, 9), (serving, -1)] {
        let edit = apply_value(&initial, field, &json!(value));
        assert!(edit.is_err() || !edit.unwrap().values().validate().is_empty());
    }
}

#[test]
fn remembering_kad_candidates_is_independent_of_live_buddy_service() {
    let initial = SavedSettings::default();
    let field = "network.rememberKadBuddies";
    assert!(initial.values().network.remember_kad_buddies);
    let disabled = apply_value(&initial, field, &json!(false)).unwrap();
    let saved =
        SavedSettings::decode_overrides(&disabled.to_overrides_json_bytes().unwrap()).unwrap();
    let plan = SettingsApplicationPlan::new(&initial.values(), &saved.values()).unwrap();
    assert!(plan.pending_restart().is_empty());
    assert!(!plan.candidate().network.remember_kad_buddies);
    assert!(plan.candidate().network.kad_enabled);
    assert_eq!(plan.candidate().sharing, initial.values().sharing);
    assert!(apply_value(&initial, field, &json!(1)).is_err());
}

#[test]
fn automatic_discovery_has_a_durable_separate_restart_switch() {
    let initial = SavedSettings::default();
    let field = "network.autoSeedDiscovery";
    let platform_default = cfg!(not(target_os = "android"));
    assert_eq!(
        initial.values().network.auto_seed_discovery,
        platform_default
    );
    for enabled in [false, true] {
        let edited = apply_value(&initial, field, &json!(enabled)).unwrap();
        let saved =
            SavedSettings::decode_overrides(&edited.to_overrides_json_bytes().unwrap()).unwrap();
        assert_eq!(saved.values().network.auto_seed_discovery, enabled);
        assert!(saved.values().network.auto_connect);
        let plan = SettingsApplicationPlan::new(&initial.values(), &saved.values()).unwrap();
        assert_eq!(
            plan.pending_restart().len(),
            usize::from(enabled != platform_default)
        );
        assert_eq!(
            plan.candidate().network.auto_seed_discovery,
            platform_default
        );
    }
    assert!(apply_value(&initial, field, &json!("off")).is_err());
}

#[test]
fn public_stun_permission_survives_a_round_trip_independently_of_list_downloads() {
    let initial = SavedSettings::default();
    let field = "network.publicStun";
    let default = cfg!(not(target_os = "android"));
    assert_eq!(initial.values().network.public_stun, default);
    for seed in [false, true] {
        let lists = apply_value(&initial, "network.autoSeedDiscovery", &json!(seed)).unwrap();
        assert_eq!(lists.values().network.public_stun, default);
        for enabled in [false, true] {
            let edited = apply_value(&lists, field, &json!(enabled)).unwrap();
            let bytes = edited.to_overrides_json_bytes().unwrap();
            let stored: Value = serde_json::from_slice(&bytes).unwrap();
            // Setting the current default explicitly clears a sparse override.
            assert_eq!(
                stored["network"].get("publicStun"),
                (enabled != default).then_some(json!(enabled)).as_ref()
            );
            let saved = SavedSettings::decode_overrides(&bytes).unwrap();
            assert_eq!(saved.values().network.public_stun, enabled);
            assert_eq!(saved.values().network.auto_seed_discovery, seed);
            let plan = SettingsApplicationPlan::new(&lists.values(), &saved.values()).unwrap();
            assert_eq!(
                plan.pending_restart().len(),
                usize::from(enabled != default)
            );
            assert_eq!(plan.candidate(), &lists.values());
        }
    }
    // A custom choice already stored on another target remains custom even
    // when its value coincides with the local default.
    let imported = json!({"network":{"publicStun":default}});
    let saved = SavedSettings::decode_overrides(&serde_json::to_vec(&imported).unwrap()).unwrap();
    assert_eq!(saved.network.public_stun.mode, ValueMode::Custom);
    assert_eq!(saved.network.public_stun.value, default);
    assert_eq!(
        serde_json::from_slice::<Value>(&saved.to_overrides_json_bytes().unwrap()).unwrap(),
        imported
    );
    assert!(apply_value(&initial, field, &json!("true")).is_err());
}

#[test]
fn complete_defaults_and_metadata_have_exactly_the_same_typed_leaves() {
    let saved = SavedSettings::default();
    let values = saved.values();
    assert!(values.validate().is_empty());
    let specs = setting_specs();
    // Pin the reviewed public inventory once. Other checks compare against the catalog.
    assert_eq!(specs.len(), 69);
    assert_eq!(
        specs
            .iter()
            .map(|spec| spec.key)
            .collect::<HashSet<_>>()
            .len(),
        specs.len()
    );
    let plain = serde_json::to_value(values).unwrap();
    let document = serde_json::to_value(&saved).unwrap();
    // The Python fixture initializer consumes this generated snapshot. Product
    // runtime code always uses the typed declaration, never this test fixture.
    let mut fixture: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/default-settings.json")).unwrap();
    // The shared snapshot is for non-Android targets.
    for key in ["autoSeedDiscovery", "publicStun"] {
        assert_eq!(fixture["network"][key]["value"], true);
        if cfg!(target_os = "android") {
            fixture["network"][key]["value"] = json!(false);
        }
    }
    assert_eq!(
        document, fixture,
        "Regenerate the harness fixture from compiled setting metadata after changing defaults."
    );
    for spec in specs {
        let pointer = format!("/{}", spec.key.replace('.', "/"));
        assert_eq!(plain.pointer(&pointer), Some(&spec.default_value));
        assert_eq!(
            document.pointer(&(pointer.clone() + "/mode")),
            Some(&json!("default"))
        );
        assert_eq!(
            document.pointer(&(pointer + "/value")),
            Some(&spec.default_value)
        );
    }
    assert_eq!(saved.to_overrides_json_bytes().unwrap(), b"{}");
    assert_eq!(SavedSettings::decode_overrides(b"{}").unwrap(), saved);
}

#[test]
fn startup_resolves_only_default_modes_before_validation() {
    let mut saved = SavedSettings::default();
    saved.network.p2p.tcp_port.value = 0;
    let resolved = saved.resolved().unwrap();
    assert_eq!(resolved.network.p2p.tcp_port.value, 20019);
    assert_eq!(
        saved.network.p2p.tcp_port.value, 0,
        "resolution does not mutate saved input"
    );
    saved.network.p2p.tcp_port.mode = ValueMode::Custom;
    assert!(matches!(
        saved.resolved(),
        Err(SettingsError::Validation(_))
    ));
}

#[test]
fn storage_reserve_overrides_survive_lower_automatic_defaults() {
    let saved = SavedSettings::decode_overrides(
        br#"{"storage":{"minFreeProfileBytes":1073741824,"minFreeTempBytes":5368709120}}"#,
    )
    .unwrap();
    let resolved = saved.resolved().unwrap();
    assert_eq!(resolved.storage.min_free_profile_bytes.value, 1073741824);
    assert_eq!(resolved.storage.min_free_temp_bytes.value, 5368709120);
    assert_eq!(resolved.storage.min_free_incoming_bytes.value, 0);
    let lowered = apply_value(&resolved, "storage.minFreeTempBytes", &json!(33554432)).unwrap();
    assert_eq!(lowered.storage.min_free_temp_bytes.value, 33554432);
    let reset = apply_value(&lowered, "storage.minFreeTempBytes", &json!(0)).unwrap();
    assert_eq!(reset.storage.min_free_temp_bytes.mode, ValueMode::Default);
}

#[test]
fn validation_diagnostics_name_all_fields_without_echoing_input_values() {
    let mut values = SettingsValues::default();
    values.network.nickname = "Private Sample Value\n".into();
    values.network.hostname_lookup.enabled = true;
    let message = SettingsError::Validation(values.validate()).to_string();
    assert!(message.contains("network.nickname [invalid-value]"));
    assert!(message.contains("network.hostnameLookup.dnsServers [required]"));
    assert!(!message.contains("Private Sample Value"));
}

#[test]
fn re_resolving_defaults_preserves_explicit_values_and_null() {
    let mut saved = SavedSettings::default();
    saved.network.nickname = SavedValue {
        mode: ValueMode::Custom,
        value: "Sample".into(),
    };
    saved.network.p2p.bind_ip = SavedValue {
        mode: ValueMode::Custom,
        value: None,
    };
    let mut release = SettingsValues::default();
    release.network.nickname = "Sample".into();
    release.network.p2p.bind_ip = Some(Ipv4Addr::new(192, 0, 2, 1));
    release.network.p2p.tcp_port = 21019;
    saved.resolve_with(&release);
    assert_eq!(saved.network.nickname.mode, ValueMode::Custom);
    assert_eq!(saved.network.p2p.bind_ip.value, None);
    assert_eq!(saved.network.p2p.tcp_port.mode, ValueMode::Default);
    assert_eq!(saved.network.p2p.tcp_port.value, 21019);
    release.network.p2p.bind_ip = None;
    release.network.p2p.tcp_port = 22019;
    saved.resolve_with(&release);
    assert_eq!(saved.network.p2p.bind_ip.mode, ValueMode::Custom);
    assert_eq!(saved.network.p2p.bind_ip.value, None);
    assert_eq!(saved.network.p2p.tcp_port.mode, ValueMode::Default);
    assert_eq!(saved.network.p2p.tcp_port.value, 22019);
}

#[test]
fn explicit_sets_classify_equality_and_reset_selects_defaults() {
    let initial = SavedSettings::default();
    let changed = apply_value(&initial, "network.nickname", &json!("Sample")).unwrap();
    assert_eq!(changed.network.nickname.mode, ValueMode::Custom);
    let same = apply_value(&changed, "network.nickname", &json!(DEFAULT_NICKNAME)).unwrap();
    assert_eq!(same.network.nickname.mode, ValueMode::Default);
    let reset = changed
        .edited(&edit(json!({"reset":["network.nickname"]})))
        .unwrap();
    assert_eq!(reset, initial);
    assert_eq!(changed.network.nickname.value, "Sample");
}

#[test]
fn nullable_presence_and_whole_array_replacement_are_preserved() {
    let initial = apply_value(
        &SavedSettings::default(),
        "network.p2p.bindInterface",
        &json!("Sample Interface"),
    )
    .unwrap();
    let untouched = initial
        .edited(&edit(
            json!({"set":{"network":{"nickname":"Sample","p2p":{}}}}),
        ))
        .unwrap();
    assert_eq!(
        untouched.network.p2p.bind_interface,
        initial.network.p2p.bind_interface
    );
    let cleared = initial
        .edited(&edit(
            json!({"set":{"network":{"p2p":{"bindInterface":null}}}}),
        ))
        .unwrap();
    assert_eq!(cleared.network.p2p.bind_interface.value, None);
    assert_eq!(cleared.network.p2p.bind_interface.mode, ValueMode::Default);
    assert!(
        serde_json::from_value::<SettingsEdit>(json!({"set":{"network":{"ed2kEnabled":null}}}))
            .is_err()
    );
    let list = apply_value(
        &initial,
        "network.hostnameLookup.dnsServers",
        &json!(["192.0.2.1:53", "192.0.2.2:53"]),
    )
    .unwrap();
    let replaced = apply_value(
        &list,
        "network.hostnameLookup.dnsServers",
        &json!(["192.0.2.3:53"]),
    )
    .unwrap();
    assert_eq!(replaced.network.hostname_lookup.dns_servers.value.len(), 1);
    assert_eq!(
        replaced.network.hostname_lookup.dns_servers.value[0].ip(),
        &Ipv4Addr::new(192, 0, 2, 3)
    );
}

#[test]
fn whole_candidate_reports_independent_issues_without_mutating_the_receiver() {
    let initial = SavedSettings::default();
    let invalid = edit(json!({"set":{
        "network":{"connections":{"maxConnections":1},"hostnameLookup":{"enabled":true}},
        "security":{"vpnGuard":{"mode":"block"},"ipFilter":{"enabled":true},"tcpErrorFloodDetection":{"intervalSeconds":61}},
        "transfers":{"upload":{"elasticPercent":101}}
    }}));
    let SettingsError::Validation(issues) = initial.edited(&invalid).unwrap_err() else {
        panic!("expected validation issues")
    };
    let paths = issues
        .iter()
        .map(|issue| issue.key.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(paths.len(), issues.len());
    for path in [
        "network.connections.maxHalfOpenConnections",
        "transfers.maxParallelDownloadPeers",
        "transfers.upload.baseSlots",
        "network.hostnameLookup.dnsServers",
        "security.vpnGuard.mode",
        "security.ipFilter.filePath",
        "security.tcpErrorFloodDetection.intervalSeconds",
        "transfers.upload.elasticPercent",
    ] {
        assert!(paths.contains(path), "missing {path}");
    }
    assert_eq!(initial, SavedSettings::default());
}

#[test]
fn dependent_checks_do_not_report_secondary_connection_errors_after_invalid_cap() {
    let mut values = SettingsValues::default();
    values.network.connections.max_connections = 0;
    let issues = values.validate();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key.as_str(), "network.connections.maxConnections");
}

#[test]
fn external_listener_assignment_requires_an_exclusive_guarded_interface() {
    let mut values = SavedSettings::default().values();
    assert_eq!(
        values.network.p2p.forwarded_port_source,
        ForwardedPortSource::Configured
    );
    for source in [ForwardedPortSource::Gluetun, ForwardedPortSource::LeaseFile] {
        values.network.p2p.forwarded_port_source = source;
        values.security.vpn_guard.mode = VpnMode::Off;
        values.network.nat.enabled = true;
        values.network.p2p.bind_interface = None;
        assert!(!values.validate().is_empty());
        values.network.p2p.bind_ip = Some(Ipv4Addr::new(10, 8, 0, 2));
        values.security.vpn_guard.mode = VpnMode::Block;
        values.network.nat.enabled = false;
        assert!(!values.validate().is_empty());
        values.network.p2p.bind_interface = Some("tun0".to_owned());
        assert!(values.validate().is_empty());
        values.network.nat.enabled = true;
        assert!(!values.validate().is_empty());
        values.network.nat.enabled = false;
        values.network.nat.require_initial_mapping = true;
        assert!(!values.validate().is_empty());
        values.network.nat.require_initial_mapping = false;
        values.network.nat.external_ip_override = Some(Ipv4Addr::new(8, 8, 4, 4));
        assert!(!values.validate().is_empty());
        values.network.nat.external_ip_override = None;
        values.security.vpn_guard.mode = VpnMode::Off;
        assert!(!values.validate().is_empty());
    }
}

#[test]
fn public_ipv4_ranges_exclude_reserved_space_after_rounding() {
    for cidr in [
        "240.0.0.0/4",
        "240.17.4.6/4",
        "250.8.1.5/3",
        "250.0.0.1/32",
        "255.255.255.255/32",
    ] {
        assert!(!is_public_ipv4_range_only(&cidr.parse().unwrap()), "{cidr}");
    }
    for cidr in ["223.255.254.0/24", "223.255.254.254/32", "8.8.8.0/24"] {
        assert!(is_public_ipv4_range_only(&cidr.parse().unwrap()), "{cidr}");
    }
}

#[test]
fn lists_addresses_controls_and_canonical_cidrs_use_current_typed_rules() {
    let initial = SavedSettings::default();
    for (path, value) in [
        ("network.nat.backendOrder", json!([])),
        ("network.nat.backendOrder", json!(["upnp", "upnp"])),
        ("network.hostnameLookup.dnsServers", json!(["192.0.2.1:0"])),
        ("network.hostnameLookup.dnsServers", json!(["224.0.0.1:53"])),
        (
            "network.hostnameLookup.dnsServers",
            json!(["127.0.0.11:53"]),
        ),
        (
            "network.hostnameLookup.dnsServers",
            json!(["192.0.2.1:53", "127.255.255.254:53"]),
        ),
        (
            "network.hostnameLookup.dnsServers",
            json!(["192.0.2.1:53", "192.0.2.1:53"]),
        ),
        (
            "security.vpnGuard.allowedPublicIpCidrs",
            json!(["8.8.8.1/24"]),
        ),
        (
            "security.vpnGuard.allowedPublicIpCidrs",
            json!(["8.8.8.0/24", "8.8.8.0/24"]),
        ),
        (
            "security.vpnGuard.allowedPublicIpCidrs",
            json!(["127.0.0.0/8"]),
        ),
        (
            "security.vpnGuard.allowedPublicIpCidrs",
            json!(["0.0.0.0/0"]),
        ),
        (
            "security.vpnGuard.allowedPublicIpCidrs",
            json!(["8.8.8.0/24", "250.0.0.1/32"]),
        ),
        ("network.p2p.bindIp", json!("0.0.0.0")),
        ("network.nickname", json!("Sample\nName")),
        ("network.nickname", json!("界".repeat(43))),
        ("storage.tempDirectory", json!("")),
    ] {
        assert!(
            matches!(
                apply_value(&initial, path, &value),
                Err(SettingsError::Validation(_))
            ),
            "accepted invalid {path}"
        );
    }
    assert!(
        apply_value(
            &initial,
            "security.vpnGuard.allowedPublicIpCidrs",
            &json!(["8.8.8.0/24"])
        )
        .is_ok()
    );
    assert!(apply_value(&initial, "network.nickname", &json!("界".repeat(42))).is_ok());
}

#[test]
fn edits_reject_empty_duplicate_and_overlapping_operations() {
    let saved = SavedSettings::default();
    assert_eq!(
        saved.edited(&edit(json!({"set":{"network":{"p2p":{}}}}))),
        Err(SettingsError::EmptyOperation)
    );
    assert_eq!(
        saved.edited(&edit(
            json!({"reset":["network.nickname","network.nickname"]})
        )),
        Err(SettingsError::DuplicateReset)
    );
    assert_eq!(
        saved.edited(&edit(
            json!({"set":{"network":{"nickname":"Sample"}},"reset":["network.nickname"]})
        )),
        Err(SettingsError::OverlappingEdit)
    );
    assert!(SettingKey::parse("network.notAControl").is_err());
    assert!(
        serde_json::from_value::<SettingsEdit>(json!({"set":{"network":{"notAControl":true}}}))
            .is_err()
    );
}

#[test]
fn complete_saved_documents_require_all_groups_leaves_and_mode_fields() {
    let original = serde_json::to_value(SavedSettings::default()).unwrap();
    let mut missing = original.clone();
    missing.as_object_mut().unwrap().remove("network");
    assert!(serde_json::from_value::<SavedSettings>(missing).is_err());
    let mut missing = original.clone();
    missing["network"]
        .as_object_mut()
        .unwrap()
        .remove("nickname");
    assert!(serde_json::from_value::<SavedSettings>(missing).is_err());
    let mut missing = original;
    missing["network"]["nickname"]
        .as_object_mut()
        .unwrap()
        .remove("mode");
    assert!(serde_json::from_value::<SavedSettings>(missing).is_err());
}

#[test]
fn serialized_document_limit_counts_exact_utf8_and_json_escaping() {
    let mut saved = SavedSettings::default();
    saved.storage.incoming_directory = SavedValue {
        mode: ValueMode::Custom,
        value: PathBuf::new(),
    };
    let overhead = saved.to_json_bytes().unwrap().len();
    let prefix = r"界\".repeat(1000);
    let escaped = serde_json::to_string(&prefix).unwrap().len() - 2;
    let path = prefix + &"x".repeat(MAX_SAVED_BYTES - overhead - escaped);
    saved.storage.incoming_directory.value = PathBuf::from(&path);
    let exact = saved.to_json_bytes().unwrap();
    assert_eq!(exact.len(), MAX_SAVED_BYTES);
    assert_eq!(serde_json::to_vec(&saved).unwrap(), exact);
    saved.storage.incoming_directory.value.push("x");
    assert_eq!(saved.to_json_bytes(), Err(SettingsError::DocumentTooLarge));
    assert_eq!(
        apply_value(
            &SavedSettings::default(),
            "storage.incomingDirectory",
            &json!(path + "x")
        ),
        Err(SettingsError::DocumentTooLarge)
    );
}
