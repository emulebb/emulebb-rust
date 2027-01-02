//! Apple file events can combine flags and report each rename endpoint
//! separately. Keep the bounded settle window and the ordinary path owners.
use super::{
    Event, EventKind, HashMap, ModifyKind, MonitorAction, PathBuf, RemoveKind, classify_event,
};
use crate::core_state::MonitoredSharedFile;

pub(super) fn actions(event: &Event) -> Vec<MonitorAction> {
    // A late removal may refer to the previous occupant. The Share owner
    // checks the settled path and withdraws it only if it really disappeared.
    if !event.need_rescan()
        && let [path] = event.paths.as_slice()
    {
        match event.kind {
            EventKind::Modify(ModifyKind::Name(_))
            | EventKind::Remove(RemoveKind::Any | RemoveKind::Other) => {
                return vec![
                    MonitorAction::Share(path.clone()),
                    MonitorAction::ScanRequired(event.paths.clone()),
                ];
            }
            EventKind::Remove(RemoveKind::File) => return vec![MonitorAction::Share(path.clone())],
            _ => {}
        }
    }
    classify_event(event)
}

pub(super) fn order_candidates(
    actions: &mut [MonitorAction],
    known: &HashMap<PathBuf, MonitoredSharedFile>,
) {
    // Check new paths before retiring vanished sources from the same burst.
    // Only the existing native fingerprint check may prove a relocation.
    // Preserve paired renames, loss barriers and order within each group.
    for group in actions.split_mut(|action| !matches!(action, MonitorAction::Share(_))) {
        // Cache the single lookup per path and keep the original order for
        // equal keys. The bounded ingress limits the temporary sort indices.
        group.sort_by_cached_key(
            |action| matches!(action, MonitorAction::Share(path) if known.contains_key(path)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EmulebbCore,
        shared_dir_monitor::{apply_monitor_action, coalesce_actions, monitor_shared_key},
    };
    use notify::event::{Flag, RenameMode};
    use std::{fs, path::Path};

    fn event(kind: EventKind, path: &Path) -> Event {
        Event::new(kind).add_path(monitor_shared_key(path))
    }

    #[test]
    fn rescan_flags_and_paired_moves_keep_their_original_scope() {
        let path = Path::new("A.bin");
        let rename = event(EventKind::Modify(ModifyKind::Name(RenameMode::Any)), path);
        let rescan = rename.clone().set_flag(Flag::Rescan);
        assert_eq!(actions(&rescan), classify_event(&rescan));
        let pair = rename.add_path(PathBuf::from("B.bin"));
        assert_eq!(actions(&pair), classify_event(&pair));
        let removed = event(EventKind::Remove(RemoveKind::Folder), path);
        assert_eq!(actions(&removed), classify_event(&removed));
    }

    #[tokio::test]
    async fn split_rename_and_delayed_delete_follow_the_settled_occupant() {
        let root = crate::unique_runtime_dir("watch-fsevents");
        let source = root.join("Before.bin");
        let destination = root.join("After.bin");
        fs::write(&source, b"before rename").unwrap();
        let core =
            EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap())
                .unwrap();
        let id = core
            .metadata_store
            .create_library_root(&root, true, true)
            .unwrap()
            .unwrap()
            .id;
        core.state.lock().await.shared_directories =
            core.metadata_store.shared_directory_roots().unwrap();
        let roots = [(monitor_shared_key(&root), id)];
        apply_monitor_action(&core, &roots, MonitorAction::Share(source.clone())).await;
        let hash = core.shares().await[0].hash.clone();
        fs::rename(&source, &destination).unwrap();
        let rename =
            |path: &Path| event(EventKind::Modify(ModifyKind::Name(RenameMode::Any)), path);
        let mut batch = coalesce_actions(
            [rename(&source), rename(&destination)]
                .iter()
                .flat_map(actions)
                .collect(),
        );
        order_candidates(&mut batch, &core.state.lock().await.monitor_shared_hashes);
        assert_eq!(
            batch.first(),
            Some(&MonitorAction::Share(monitor_shared_key(&destination)))
        );
        for action in batch {
            apply_monitor_action(&core, &roots, action).await;
        }
        let moved = core.shares().await;
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].hash, hash);
        assert_eq!(moved[0].name, "After.bin");
        assert!(
            core.metadata_store
                .library_root(id)
                .unwrap()
                .unwrap()
                .scan_required
        );

        fs::remove_file(&destination).unwrap();
        let delayed = event(EventKind::Remove(RemoveKind::File), &destination);
        fs::write(&destination, b"new occupant after the move").unwrap();
        for action in actions(&delayed) {
            apply_monitor_action(&core, &roots, action).await;
        }
        let current = core.shares().await;
        assert_eq!(current.len(), 1);
        assert_ne!(current[0].hash, hash);
        fs::remove_file(&destination).unwrap();
        for action in actions(&rename(&destination)) {
            apply_monitor_action(&core, &roots, action).await;
        }
        assert!(core.shares().await.is_empty());
        core.drain_persistence().await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
