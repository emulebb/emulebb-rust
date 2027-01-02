use super::*;
use crate::persistence_owner::{
    MAX_BYTES,
    tests::{setup, usage},
};
use emulebb_metadata::NatHintTransport;
use std::{future::poll_fn, task::Poll, time::Duration};

const TCP: NatPortHint = NatPortHint {
    transport: NatHintTransport::Tcp,
    scope: [1; 32],
    external_port: 41001,
    verified_at_s: 100,
};
const UDP: NatPortHint = NatPortHint {
    transport: NatHintTransport::Udp,
    scope: [2; 32],
    external_port: 41002,
    ..TCP
};

#[tokio::test]
async fn nat_port_hints_replace_both_transports_and_reject_oversized_snapshots()
-> anyhow::Result<()> {
    let (store, _state, owner) = setup();
    owner.save_nat_port_hints(vec![UDP, TCP], false).await?;
    assert_eq!(store.load_nat_port_hints(100)?, [TCP, UDP]);
    for final_write in [false, true] {
        assert!(matches!(
            owner
                .save_nat_port_hints(vec![TCP, UDP, TCP], final_write)
                .await,
            Err(PersistenceError::TooLarge)
        ));
    }
    assert!(matches!(
        owner.save_nat_port_hints(vec![UDP, UDP], false).await,
        Err(PersistenceError::Storage(_))
    ));
    assert_eq!(store.load_nat_port_hints(100)?, [TCP, UDP]);
    owner.save_nat_port_hints(vec![UDP], false).await?;
    assert_eq!(store.load_nat_port_hints(100)?, [UDP]);
    owner.save_nat_port_hints(vec![], false).await?;
    assert!(store.load_nat_port_hints(100)?.is_empty());
    assert_eq!(usage(&owner), (0, 0));
    owner.close_and_drain().await?;
    Ok(())
}

#[tokio::test]
async fn nat_port_hints_wait_for_quota_only_during_final_capture() -> anyhow::Result<()> {
    let core = crate::EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory()?)?;
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)?;
    let admitted = core.persistence_diagnostics().background.admitted;
    let pressure = owner.reserve_category_page(MAX_BYTES)?;
    assert!(matches!(
        owner.save_nat_port_hints(vec![TCP], false).await,
        Err(PersistenceError::Busy)
    ));
    core.stop_persistence_admission()?;
    assert!(matches!(
        owner.save_nat_port_hints(vec![UDP], false).await,
        Err(PersistenceError::Closing)
    ));
    let mut save = std::pin::pin!(owner.save_nat_port_hints(vec![TCP, UDP], true));
    assert!(poll_fn(|cx| Poll::Ready(save.as_mut().poll(cx).is_pending())).await);
    assert_eq!(usage(&owner), (0, MAX_BYTES));
    drop(pressure);
    tokio::time::timeout(Duration::from_secs(5), save).await??;
    assert_eq!(usage(&owner), (0, 0));
    assert_eq!(
        core.persistence_diagnostics().background.admitted,
        admitted + 1
    );
    core.drain_persistence().await?;
    assert_eq!(core.metadata_store.load_nat_port_hints(100)?, [TCP, UDP]);
    assert!(matches!(
        owner.save_nat_port_hints(vec![], true).await,
        Err(PersistenceError::Closing)
    ));
    Ok(())
}
