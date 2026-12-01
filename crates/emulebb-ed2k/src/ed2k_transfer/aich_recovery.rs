//! Whole-file AICH recovery hash set (`CAICHRecoveryHashSet`) and the ICH
//! block-level salvage computation.
//!
//! Built on the block-level node tree in `aich_tree.rs`. Provides:
//!  - `build_from_data`: compute the full tree + master hash from file bytes
//!    (sharer side, to answer OP_AICHREQUEST),
//!  - `create_part_recovery_data` / `read_recovery_data`: emit/verify the
//!    OP_AICHANSWER recovery body for one part, and
//!  - `compute_part_recovery`: the per-180 KB-block good/corrupt verdict that
//!    drives ICH salvage (which blocks are kept vs re-downloaded).
//!
//! Arithmetic mirrors eMule `srchybrid/SHAHashSet.cpp` exactly.

use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};

use super::aich_tree::{AichHashTree, sha1_block};
use super::{ED2K_EMBLOCK_SIZE, ED2K_PART_SIZE};

const HASHSIZE: usize = 20;

/// AICH proofs address nonempty data parts; an exact-multiple ED2K EOF
/// status slice has no corresponding recovery proof.
fn checked_part_range(file_size: u64, part: u64) -> Result<Range<u64>> {
    let start = part
        .checked_mul(ED2K_PART_SIZE)
        .context("AICH part offset overflow")?;
    ensure!(start < file_size, "AICH recovery part is out of range");
    let size = (file_size - start).min(ED2K_PART_SIZE);
    Ok(start..start + size)
}

fn checked_payload_slice(data: &[u8], range: Range<u64>) -> Result<&[u8]> {
    let start = usize::try_from(range.start).context("AICH payload offset does not fit usize")?;
    let end = usize::try_from(range.end).context("AICH payload end does not fit usize")?;
    data.get(start..end)
        .context("AICH payload range is out of bounds")
}

/// A whole-file AICH recovery hash set, mirroring `CAICHRecoveryHashSet`.
/// `data_size` is the file size; the root node hash is the AICH master hash.
#[derive(Debug)]
pub(super) struct AichRecoveryHashSet {
    root: AichHashTree,
    file_size: u64,
}

impl AichRecoveryHashSet {
    /// New set sized for `file_size` with no hashes yet.
    /// Mirrors `CAICHRecoveryHashSet::SetFileSize`.
    pub(super) fn new(file_size: u64) -> Self {
        let base = if file_size <= ED2K_PART_SIZE {
            ED2K_EMBLOCK_SIZE
        } else {
            ED2K_PART_SIZE
        };
        AichRecoveryHashSet {
            root: AichHashTree::new(file_size, true, base),
            file_size,
        }
    }

    /// The AICH master (root) hash, valid only once the tree is built/verified.
    pub(super) fn master_hash(&self) -> [u8; 20] {
        self.root.hash
    }

    pub(super) fn master_hash_valid(&self) -> bool {
        self.root.hash_valid
    }

    /// Set a known trusted master hash (`SetMasterHash`).
    pub(super) fn set_master_hash(&mut self, hash: [u8; 20]) {
        self.root.hash = hash;
        self.root.hash_valid = true;
    }

    /// Load upper part roots and only the requested part's block leaves.
    /// All sibling proofs are metadata; no payload or full block tree is needed.
    pub(super) fn from_cached_part(
        file_size: u64,
        master: [u8; 20],
        roots: &[[u8; 20]],
        part: u16,
        packed: &[u8],
    ) -> Result<Self> {
        let part = checked_part_range(file_size, u64::from(part))?;
        let specs = super::hashset::aich_part_specs_for_size(file_size)?;
        ensure!(roots.len() == specs.len(), "invalid recovery part geometry");
        let mut set = Self::new(file_size);
        for (index, (spec, hash)) in specs.iter().zip(roots).enumerate() {
            let range = checked_part_range(file_size, u64::try_from(index)?)?;
            let mut level = 0;
            let node = set
                .root
                .find_hash_mut(range.start, spec.size, &mut level)
                .context("invalid AICH part node")?;
            node.hash = *hash;
            node.hash_valid = true;
        }
        let expected = (part.end - part.start).div_ceil(ED2K_EMBLOCK_SIZE);
        let (leaves, remainder) = packed.as_chunks::<HASHSIZE>();
        ensure!(
            leaves.len() == usize::try_from(expected)? && remainder.is_empty(),
            "invalid recovery leaves"
        );
        let mut start = part.start;
        for hash in leaves {
            let size = (part.end - start).min(ED2K_EMBLOCK_SIZE);
            set.root.set_block_hash(start, size, *hash)?;
            start += size;
        }
        anyhow::ensure!(
            set.root.recalculate_hash(false) && set.master_hash() == master,
            "cached recovery tree mismatch"
        );
        Ok(set)
    }

    /// Build the full block-level tree from `file_data` (entire file bytes) and
    /// compute the master hash. This is the data path used by a sharer to
    /// answer OP_AICHREQUEST. Mirrors `CKnownFile::CreateAICHHashSetOnly` +
    /// `CreateHash` feeding `SetBlockHash` then `ReCalculateHash`.
    pub(super) fn build_from_data(&mut self, file_data: &[u8]) -> Result<()> {
        if self.file_size == 0 {
            bail!("cannot build AICH tree for zero-sized file");
        }
        if file_data.len()
            != usize::try_from(self.file_size).context("AICH file size does not fit usize")?
        {
            bail!(
                "AICH build_from_data: data len {} != file size {}",
                file_data.len(),
                self.file_size
            );
        }
        for part in 0..self.file_size.div_ceil(ED2K_PART_SIZE) {
            let part = checked_part_range(self.file_size, part)?;
            let mut start = part.start;
            while start < part.end {
                let size = (part.end - start).min(ED2K_EMBLOCK_SIZE);
                let end = start + size;
                let hash = sha1_block(checked_payload_slice(file_data, start..end)?);
                self.root.set_block_hash(start, size, hash)?;
                start = end;
            }
        }
        if !self.root.recalculate_hash(false) {
            bail!("AICH build_from_data: ReCalculateHash failed");
        }
        Ok(())
    }

    /// Number of hashes a recovery packet for `part` must carry, mirroring
    /// `(nLevel - 1) + nPartSize/EMBLOCKSIZE + (nPartSize%EMBLOCKSIZE != 0)`.
    fn recovery_hash_count(&mut self, part: &Range<u64>) -> Result<u16> {
        let size = part.end - part.start;
        let mut level = 0u8;
        self.root
            .find_hash_mut(part.start, size, &mut level)
            .context("AICH recovery part is missing from the tree")?;
        let siblings = level
            .checked_sub(1)
            .context("invalid AICH part tree level")?;
        let count = u64::from(siblings) + size.div_ceil(ED2K_EMBLOCK_SIZE);
        u16::try_from(count).context("AICH recovery hash count overflow")
    }

    /// Build the OP_AICHANSWER recovery payload body (the part after the 16-byte
    /// file hash + 2-byte part + 20-byte master hash). Mirrors
    /// `CAICHRecoveryHashSet::CreatePartRecoveryData`.
    ///
    /// Through `u32::MAX` file bytes the 16-bit ident form is emitted:
    /// `<count1 u16> (ident u16, hash[20])[count1] <count2 u16 = 0>`.
    ///
    /// For large files (>`u32::MAX` bytes, `IsLargeFile()`) the 32-bit ident
    /// form is emitted, matching `bUse32BitIdentifier`:
    /// `<count1 u16 = 0> <count2 u16> (ident u32, hash[20])[count2]`
    /// (a leading zero 16-bit count, then the 32-bit-ident block; no trailing
    /// 16-bit-count word).
    pub(super) fn create_part_recovery_data(&mut self, part: u64) -> Result<Vec<u8>> {
        if self.root.data_size <= ED2K_EMBLOCK_SIZE {
            bail!("AICH CreatePartRecoveryData: file too small for recovery");
        }
        // Mirrors `bUse32BitIdentifier = m_pOwner->IsLargeFile()`.
        self.write_part_recovery_data(part, self.file_size > u64::from(u32::MAX))
    }

    fn write_part_recovery_data(&mut self, part: u64, use_32bit: bool) -> Result<Vec<u8>> {
        let part = checked_part_range(self.file_size, part)?;
        let hashes_to_write = self.recovery_hash_count(&part)?;
        let ident_size = if use_32bit { 4usize } else { 2usize };
        let mut out = Vec::new();
        if use_32bit {
            // No 16-bit hashes to write, then the 32-bit-hash count.
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&hashes_to_write.to_le_bytes());
        let body_start = out.len();
        self.root.create_part_recovery_data(
            part.start,
            part.end - part.start,
            &mut out,
            0,
            use_32bit,
        )?;
        let written = out.len() - body_start;
        if written != usize::from(hashes_to_write) * (HASHSIZE + ident_size) {
            bail!(
                "AICH recovery data wrong length: {written} != {}",
                usize::from(hashes_to_write) * (HASHSIZE + ident_size)
            );
        }
        if !use_32bit {
            // no 32-bit hashes
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        Ok(out)
    }

    /// Test-only: emit the recovery body for `part` in the large-file 32-bit
    /// identifier framing regardless of the file size, so the 32-bit writer path
    /// can be round-tripped against the (size-independent) 32-bit reader path on
    /// a small, in-memory-buildable tree. Mirrors the `bUse32BitIdentifier=true`
    /// branch of `CAICHRecoveryHashSet::CreatePartRecoveryData`:
    /// `<count1 u16 = 0> <count2 u16> (ident u32, hash[20])[count2]`.
    #[cfg(test)]
    pub(super) fn create_part_recovery_data_force_32bit(&mut self, part: u64) -> Result<Vec<u8>> {
        self.write_part_recovery_data(part, true)
    }

    /// Read a peer's recovery data body into the tree (requires a trusted master
    /// hash already set) and verify it. Mirrors
    /// `CAICHRecoveryHashSet::ReadRecoveryData`.
    pub(super) fn read_recovery_data(&mut self, part: u64, body: &[u8]) -> Result<()> {
        if !self.root.hash_valid {
            bail!("AICH ReadRecoveryData: no trusted master hash");
        }
        let part = checked_part_range(self.file_size, part)?;
        let hashes_to_read = self.recovery_hash_count(&part)?;

        let mut cur = Reader::new(body);
        let n16 = cur.read_u16()?;
        if n16 != 0 && n16 != hashes_to_read {
            bail!("AICH ReadRecoveryData: 16-bit hash count mismatch");
        }
        if n16 != 0 {
            if cur.remaining() < usize::from(n16) * (HASHSIZE + 2) {
                bail!("AICH ReadRecoveryData: short 16-bit hash data");
            }
            for _ in 0..n16 {
                let ident = u32::from(cur.read_u16()?);
                let hash = cur.read_hash()?;
                if ident == 1 {
                    bail!("AICH ReadRecoveryData: master hash overwrite rejected");
                }
                self.root.set_hash(&hash, ident, -1, false)?;
            }
        } else {
            // 32-bit ident form (large files)
            let n32 = cur.read_u16()?;
            if n32 != hashes_to_read {
                bail!("AICH ReadRecoveryData: 32-bit hash count mismatch");
            }
            if cur.remaining() < usize::from(n32) * (HASHSIZE + 4) {
                bail!("AICH ReadRecoveryData: short 32-bit hash data");
            }
            for _ in 0..n32 {
                let ident = cur.read_u32()?;
                let hash = cur.read_hash()?;
                if ident == 1 || ident > 0x40_0000 {
                    bail!("AICH ReadRecoveryData: invalid 32-bit ident");
                }
                self.root.set_hash(&hash, ident, -1, false)?;
            }
        }

        if !self.root.verify_hash_tree(true) {
            bail!("AICH ReadRecoveryData: hash tree verification failed");
        }
        // final check: all lowest-level block hashes for the part are present
        let mut start = part.start;
        while start < part.end {
            let size = (part.end - start).min(ED2K_EMBLOCK_SIZE);
            ensure!(
                self.root.existing(start, size).is_some(),
                "AICH ReadRecoveryData: missing lowest-level block hash"
            );
            start += size;
        }
        Ok(())
    }

    /// Return the trusted (verified) per-block hashes for `part`, left to right.
    /// Requires `read_recovery_data` (or `build_from_data`) to have populated
    /// the part's block hashes. Used to drive ICH salvage.
    pub(super) fn part_block_hashes(&self, part: u64) -> Result<Vec<[u8; 20]>> {
        let part = checked_part_range(self.file_size, part)?;
        let mut hashes = Vec::new();
        let mut start = part.start;
        while start < part.end {
            let size = (part.end - start).min(ED2K_EMBLOCK_SIZE);
            let node = self
                .root
                .existing(start, size)
                .context("AICH part_block_hashes: missing block hash")?;
            hashes.push(node.hash);
            start += size;
        }
        Ok(hashes)
    }
}

/// Verify a peer's OP_AICHANSWER recovery body for `part` against a trusted
/// AICH master hash and return the per-block trusted hashes for that part,
/// left to right.
///
/// Mirrors the receiver half of `CPartFile::AICHRecoveryDataAvailable`: the
/// recovery data is read into a fresh set seeded with the trusted master hash
/// (`SetMasterHash` + `ReadRecoveryData`), verified against it, and the part's
/// lowest-level block hashes are extracted to compare against the local part.
pub(super) fn trusted_part_block_hashes_from_recovery(
    file_size: u64,
    master_hash: [u8; 20],
    part: u64,
    recovery_body: &[u8],
) -> Result<Vec<[u8; 20]>> {
    let mut set = AichRecoveryHashSet::new(file_size);
    set.set_master_hash(master_hash);
    set.read_recovery_data(part, recovery_body)?;
    set.part_block_hashes(part)
}

/// Result of an ICH recovery pass over one corrupt part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AichRecoveryOutcome {
    /// Byte ranges (relative to file start) of blocks that verified OK and can
    /// be salvaged (kept), one per recovered block.
    pub(super) recovered_ranges: Vec<(u64, u64)>,
    /// Byte ranges (relative to file start) of blocks that failed verification
    /// and must be re-downloaded.
    pub(super) corrupt_ranges: Vec<(u64, u64)>,
}

impl AichRecoveryOutcome {
    pub(super) fn recovered_bytes(&self) -> u64 {
        self.recovered_ranges.iter().map(|(s, e)| e - s).sum()
    }
}

/// Compute which 180 KB blocks of `part` are good vs corrupt by comparing the
/// freshly hashed local part bytes against the trusted block hashes. Mirrors
/// the comparison loop of `CPartFile::AICHRecoveryDataAvailable`.
///
/// `part_data` is the current (possibly corrupt) bytes of the part as stored
/// locally; `trusted_block_hashes` come from `part_block_hashes` after the
/// peer recovery data was verified against the master hash.
pub(super) fn compute_part_recovery(
    file_size: u64,
    part: u64,
    part_data: &[u8],
    trusted_block_hashes: &[[u8; 20]],
) -> Result<AichRecoveryOutcome> {
    let part = checked_part_range(file_size, part)?;
    let p_size = part.end - part.start;
    if part_data.len() != usize::try_from(p_size).context("AICH part size does not fit usize")? {
        bail!(
            "AICH compute_part_recovery: data len {} != part size {p_size}",
            part_data.len()
        );
    }
    let mut recovered_ranges = Vec::new();
    let mut corrupt_ranges = Vec::new();
    let mut pos = 0u64;
    let mut idx = 0usize;
    while pos < p_size {
        let block = (p_size - pos).min(ED2K_EMBLOCK_SIZE);
        let our = sha1_block(checked_payload_slice(part_data, pos..pos + block)?);
        let trusted = trusted_block_hashes
            .get(idx)
            .ok_or_else(|| anyhow::anyhow!("AICH compute_part_recovery: missing trusted hash"))?;
        let abs = (part.start + pos, part.start + pos + block);
        if &our == trusted {
            recovered_ranges.push(abs);
        } else {
            corrupt_ranges.push(abs);
        }
        pos += block;
        idx += 1;
    }
    Ok(AichRecoveryOutcome {
        recovered_ranges,
        corrupt_ranges,
    })
}

/// Minimal little-endian reader over a recovery-data body.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn read_u16(&mut self) -> Result<u16> {
        if self.remaining() < 2 {
            bail!("AICH reader: short u16");
        }
        let v = u16::from_le_bytes(self.buf[self.pos..self.pos + 2].try_into().unwrap());
        self.pos += 2;
        Ok(v)
    }
    fn read_u32(&mut self) -> Result<u32> {
        if self.remaining() < 4 {
            bail!("AICH reader: short u32");
        }
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }
    fn read_hash(&mut self) -> Result<[u8; 20]> {
        if self.remaining() < HASHSIZE {
            bail!("AICH reader: short hash");
        }
        let mut h = [0u8; 20];
        h.copy_from_slice(&self.buf[self.pos..self.pos + HASHSIZE]);
        self.pos += HASHSIZE;
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_rejects_non_data_parts_before_tree_or_payload_access() {
        let mut set = AichRecoveryHashSet::new(ED2K_PART_SIZE);
        set.set_master_hash([0x59; HASHSIZE]);
        for part in [1, u64::MAX] {
            assert!(set.create_part_recovery_data(part).is_err());
            assert!(set.read_recovery_data(part, &[]).is_err());
            assert!(set.part_block_hashes(part).is_err());
            assert!(compute_part_recovery(ED2K_PART_SIZE, part, &[], &[]).is_err());
        }
    }

    #[test]
    fn payload_slice_rejects_offset_at_32bit_width_without_wrapping() {
        let start = u64::from(u32::MAX);
        assert_eq!(checked_payload_slice(b"ab", 1..2).unwrap(), b"b");
        assert!(checked_payload_slice(b"ab", start..start + 1).is_err());
        assert!(checked_payload_slice(b"ab", start + 1..start + 2).is_err());
    }
}
