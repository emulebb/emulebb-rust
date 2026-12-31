//! Reconcile a durable output without ever authorizing another materialization.
use super::{
    Context, DeliveredOutputIdentity, DeliveryPayloadIdentity, DirectDeliveryParent, JobToken,
    NativeFileFingerprint, Path, Result, classify_delivered_output_blocking,
    delivery_path_fingerprint,
};
use emulebb_metadata::NativeFileIdentity;

/// Evidence for completing history without promoting an output that no longer
/// exists. The SQL commit fences this exact recorded fingerprint and execution.
/// A durable delivery's path is immutable. This grants no file deletion rights.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplacedDelivery {
    pub(in crate::ed2k_transfer) token: JobToken,
    pub(in crate::ed2k_transfer) recorded: NativeFileFingerprint,
    pub(in crate::ed2k_transfer) registered_path: std::path::PathBuf,
}

fn same_volume(left: NativeFileIdentity, right: NativeFileIdentity) -> bool {
    use NativeFileIdentity::{Unix, WindowsHighResolution, WindowsLowResolution};
    match (left, right) {
        (Unix { device_id: a, .. }, Unix { device_id: b, .. }) => a == b,
        (
            WindowsLowResolution {
                volume_serial_number: a,
                ..
            },
            WindowsLowResolution {
                volume_serial_number: b,
                ..
            },
        ) => a == b,
        (
            WindowsHighResolution {
                volume_serial_number: a,
                ..
            },
            WindowsHighResolution {
                volume_serial_number: b,
                ..
            },
        ) => a == b,
        _ => false,
    }
}

pub(super) fn classify(
    path: &Path,
    recorded: Option<&NativeFileFingerprint>,
    expected: DeliveryPayloadIdentity,
) -> Result<DeliveredOutputIdentity> {
    // Keep a live parent handle across the inspection. An unavailable mount
    // can expose an empty path on a different filesystem at the same name.
    let parent = DirectDeliveryParent::for_target(path);
    let before = delivery_path_fingerprint(path);
    let result = classify_delivered_output_blocking(path, recorded, expected.size, expected.hash)?;
    if matches!(result, DeliveredOutputIdentity::Matching(_)) {
        return Ok(result);
    }

    let parent = parent.context("recorded delivery parent is unavailable")?;
    let original = recorded.context("recorded delivery lacks volume evidence")?;
    anyhow::ensure!(
        same_volume(parent.identity(), original.identity),
        "recorded delivery volume is unavailable"
    );
    match result {
        DeliveredOutputIdentity::Missing => {
            anyhow::ensure!(
                before.is_err_and(|error| error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound))
                    && parent.confirm_absent(path)?,
                "recorded delivery absence was not stable"
            );
        }
        DeliveredOutputIdentity::Foreign => {
            let before = before?;
            anyhow::ensure!(
                before != *original
                    && same_volume(parent.identity(), before.identity)
                    && delivery_path_fingerprint(path)? == before,
                "recorded delivery replacement was not stable"
            );
            parent.validate_binding(path)?;
        }
        DeliveredOutputIdentity::Matching(_) => unreachable!(),
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_delivery_rejects_different_volume_or_ambiguous_identity() {
        use NativeFileIdentity::{Unix, WindowsHighResolution, WindowsLowResolution};
        let inode = |device_id| Unix {
            device_id,
            inode_number: 7,
        };
        let low = |volume_serial_number| WindowsLowResolution {
            volume_serial_number,
            file_index: 7,
        };
        let high = |volume_serial_number| WindowsHighResolution {
            volume_serial_number,
            file_id: 7,
        };
        assert!(!same_volume(inode(7), inode(8)));
        assert!(!same_volume(low(7), low(8)));
        assert!(!same_volume(high(7), high(8)));
        assert!(!same_volume(low(7), high(7)));
        assert!(!same_volume(inode(7), high(7)));
    }
}
