use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::ED2K_MAX_FILE_SIZE;

use crate::ed2k_transfer::{ED2K_PART_SIZE, Ed2kAichHashset, expected_md4_hash_count};

use super::super::{
    Ed2kFileIdentifier, Ed2kHashsetAnswer2, Ed2kHashsetRequestOptions, Ed2kMd4HashsetDecode,
    OP_EDONKEYPROT, OP_EMULEPROT, OP_HASHSETANSWER, OP_HASHSETANSWER2, OP_HASHSETREQUEST,
    OP_HASHSETREQUEST2,
};
use super::encode_packet;

// Stock MD4 includes a terminal hash at exact multiples. AICH counts
// only data parts. Bound the wire lists even for a size-less identifier.
const MAX_MD4_ENTRIES: u64 = ED2K_MAX_FILE_SIZE / ED2K_PART_SIZE + 1;
const MAX_AICH_ENTRIES: u64 = ED2K_MAX_FILE_SIZE.div_ceil(ED2K_PART_SIZE);

fn bounded_count(count: u16, maximum: u64) -> Result<usize> {
    anyhow::ensure!(
        u64::from(count) <= maximum,
        "hashset entry count {count} exceeds the eD2K maximum {maximum}"
    );
    Ok(usize::from(count))
}

pub(in crate::ed2k_tcp) fn encode_hashset_request(file_hash: &Ed2kHash) -> Vec<u8> {
    encode_packet(OP_EDONKEYPROT, OP_HASHSETREQUEST, &file_hash.0)
}

pub(in crate::ed2k_tcp) fn encode_hashset_request2(
    file_identifier: &Ed2kFileIdentifier,
    request_options: Ed2kHashsetRequestOptions,
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        request_options.has_known_request(),
        "OP_HASHSETREQUEST2 expects at least one known hashset request"
    );
    let mut payload = Vec::with_capacity(46);
    file_identifier.encode_into(&mut payload);
    payload.push(request_options.encode());
    Ok(encode_packet(OP_EMULEPROT, OP_HASHSETREQUEST2, &payload))
}

pub(in crate::ed2k_tcp) fn encode_hashset_answer(
    file_hash: &Ed2kHash,
    md4_hashset: &[[u8; 16]],
) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    encode_md4_hashset_body(file_hash, md4_hashset, &mut payload)?;
    Ok(encode_packet(OP_EDONKEYPROT, OP_HASHSETANSWER, &payload))
}

pub(in crate::ed2k_tcp) fn encode_hashset_answer2(
    file_identifier: &Ed2kFileIdentifier,
    md4_hashset: Option<&[[u8; 16]]>,
    aich_hashset: Option<&Ed2kAichHashset>,
) -> Result<Vec<u8>> {
    let expected_md4 = file_identifier
        .file_size
        .map(expected_md4_hash_count)
        .transpose()?;
    let mut payload = Vec::with_capacity(48);
    file_identifier.encode_into(&mut payload);

    // WHY: stock sets the MD4 flag only for a complete, nonempty set. The
    // serving view reports availability independently of the identifier's size.
    let md4_hashset = md4_hashset.filter(|hashset| {
        !hashset.is_empty() && expected_md4.is_some_and(|count| usize::from(count) == hashset.len())
    });
    // A one-part file may have a verified AICH root in its identifier
    // without a separate part list (stock FileIdentifier.cpp, WriteHashSets).
    let aich_hashset = aich_hashset.filter(|set| !set.part_hashes.is_empty());
    payload.push(
        Ed2kHashsetRequestOptions {
            request_md4: md4_hashset.is_some(),
            request_aich: aich_hashset.is_some(),
        }
        .encode(),
    );
    if let Some(hashset) = md4_hashset {
        encode_md4_hashset_body(&file_identifier.file_hash, hashset, &mut payload)?;
    }
    if let Some(hashset) = aich_hashset {
        encode_aich_hashset_body(hashset, &mut payload)?;
    }

    Ok(encode_packet(OP_EMULEPROT, OP_HASHSETANSWER2, &payload))
}

fn encode_md4_hashset_body(
    file_hash: &Ed2kHash,
    md4_hashset: &[[u8; 16]],
    payload: &mut Vec<u8>,
) -> Result<()> {
    let count = u16::try_from(md4_hashset.len()).context("MD4 hashset entry count exceeds u16")?;
    payload.reserve(18 + 16 * bounded_count(count, MAX_MD4_ENTRIES)?);
    payload.extend_from_slice(&file_hash.0);
    payload.extend_from_slice(&count.to_le_bytes());
    for part_hash in md4_hashset {
        payload.extend_from_slice(part_hash);
    }
    Ok(())
}

fn encode_aich_hashset_body(hashset: &Ed2kAichHashset, payload: &mut Vec<u8>) -> Result<()> {
    let count =
        u16::try_from(hashset.part_hashes.len()).context("AICH hashset entry count exceeds u16")?;
    payload.reserve(22 + 20 * bounded_count(count, MAX_AICH_ENTRIES)?);
    payload.extend_from_slice(&hashset.master_hash);
    payload.extend_from_slice(&count.to_le_bytes());
    for part_hash in &hashset.part_hashes {
        payload.extend_from_slice(part_hash);
    }
    Ok(())
}

pub(in crate::ed2k_tcp) fn decode_hashset_request2(
    payload: &[u8],
) -> Result<(Ed2kFileIdentifier, Ed2kHashsetRequestOptions)> {
    let (file_identifier, remaining) = Ed2kFileIdentifier::decode(payload)?;
    let Some((&options, _)) = remaining.split_first() else {
        anyhow::bail!("short OP_HASHSETREQUEST2 payload");
    };
    Ok((file_identifier, Ed2kHashsetRequestOptions::decode(options)))
}

pub(in crate::ed2k_tcp) fn decode_hashset_answer(
    payload: &[u8],
) -> Result<(Ed2kHash, Vec<[u8; 16]>)> {
    let (file_hash, hashset, _) = decode_md4_hashset_body(payload)?;
    Ok((file_hash, hashset))
}

pub(in crate::ed2k_tcp) fn decode_hashset_answer2(
    payload: &[u8],
    requested_aich: bool,
) -> Result<Ed2kHashsetAnswer2> {
    let (file_identifier, remaining) = Ed2kFileIdentifier::decode(payload)?;
    if let Some(size) = file_identifier.file_size {
        expected_md4_hash_count(size)?;
    }
    let Some((&options, mut remaining)) = remaining.split_first() else {
        anyhow::bail!("short OP_HASHSETANSWER2 payload");
    };
    let options = Ed2kHashsetRequestOptions::decode(options);
    let md4_hashset = if options.request_md4 {
        let (returned_hash, hashset, rest) = decode_md4_hashset_body(remaining)?;
        if returned_hash != file_identifier.file_hash {
            anyhow::bail!(
                "OP_HASHSETANSWER2 MD4 section was for {} instead of {}",
                returned_hash,
                file_identifier.file_hash
            );
        }
        remaining = rest;
        Some(hashset)
    } else {
        None
    };
    // AICH is last. Stock ReadHashSets skips an unsolicited tree so it
    // cannot invalidate a useful MD4 reply or drive allocation.
    let aich_hashset = if options.request_aich && requested_aich {
        let (hashset, _) = decode_aich_hashset_body(remaining)?;
        if let Some(expected_root) = file_identifier.aich_root
            && hashset.master_hash != expected_root
        {
            anyhow::bail!(
                "OP_HASHSETANSWER2 AICH section root mismatch for {}",
                file_identifier.file_hash
            );
        }
        Some(hashset)
    } else {
        None
    };
    Ok(Ed2kHashsetAnswer2 {
        file_identifier,
        md4_hashset,
        aich_hashset,
    })
}

fn decode_md4_hashset_body(payload: &[u8]) -> Result<Ed2kMd4HashsetDecode<'_>> {
    if payload.len() < 18 {
        anyhow::bail!("short OP_HASHSETANSWER payload {}", payload.len());
    }
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&payload[..16]);
    let count = bounded_count(
        u16::from_le_bytes([payload[16], payload[17]]),
        MAX_MD4_ENTRIES,
    )?;
    let expected = 18 + (count * 16);
    if payload.len() < expected {
        anyhow::bail!(
            "short OP_HASHSETANSWER payload length {} expected at least {}",
            payload.len(),
            expected
        );
    }
    let mut hashset = Vec::with_capacity(count);
    let mut cursor = 18usize;
    for _ in 0..count {
        let mut part_hash = [0u8; 16];
        part_hash.copy_from_slice(&payload[cursor..cursor + 16]);
        hashset.push(part_hash);
        cursor += 16;
    }
    Ok((Ed2kHash::from_bytes(hash), hashset, &payload[cursor..]))
}

fn decode_aich_hashset_body(payload: &[u8]) -> Result<(Ed2kAichHashset, &[u8])> {
    if payload.len() < 22 {
        anyhow::bail!("short AICH hashset body {}", payload.len());
    }
    let mut master_hash = [0u8; 20];
    master_hash.copy_from_slice(&payload[..20]);
    let count = bounded_count(
        u16::from_le_bytes([payload[20], payload[21]]),
        MAX_AICH_ENTRIES,
    )?;
    let expected = 22 + (count * 20);
    if payload.len() < expected {
        anyhow::bail!(
            "short AICH hashset body {} expected at least {}",
            payload.len(),
            expected
        );
    }
    let mut part_hashes = Vec::with_capacity(count);
    let mut cursor = 22usize;
    for _ in 0..count {
        let mut part_hash = [0u8; 20];
        part_hash.copy_from_slice(&payload[cursor..cursor + 20]);
        part_hashes.push(part_hash);
        cursor += 20;
    }
    Ok((
        Ed2kAichHashset {
            master_hash,
            part_hashes,
        },
        &payload[cursor..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identifier(size: u64) -> Ed2kFileIdentifier {
        Ed2kFileIdentifier {
            file_hash: Ed2kHash([0x44; 16]),
            file_size: Some(size),
            aich_root: Some([0x7D; 20]),
        }
    }

    #[test]
    fn hashset_geometry_accepts_last_supported_file_with_both_lists() {
        let id = identifier(emulebb_metadata::ED2K_MAX_FILE_SIZE);
        let last = 28_257;
        let md4 = vec![[0x11; 16]; last];
        let aich = Ed2kAichHashset {
            master_hash: [0x7D; 20],
            part_hashes: vec![[0x22; 20]; last],
        };
        let legacy = encode_hashset_answer(&id.file_hash, &md4).unwrap();
        assert_eq!(decode_hashset_answer(&legacy[6..]).unwrap().1.len(), last);
        let modern = encode_hashset_answer2(&id, Some(&md4), Some(&aich)).unwrap();
        let answer = decode_hashset_answer2(&modern[6..], true).unwrap();
        assert_eq!(answer.md4_hashset.unwrap().len(), last);
        assert_eq!(answer.aich_hashset.unwrap().part_hashes.len(), last);
    }

    #[test]
    fn hashset_geometry_rejects_a_count_that_cannot_describe_a_supported_file() {
        for count in [28_258u16, u16::MAX] {
            let mut body = vec![0; 16];
            body.extend_from_slice(&count.to_le_bytes());
            body.resize(18 + usize::from(count) * 16, 0);
            assert!(decode_hashset_answer(&body).is_err());

            let mut body = vec![0; 20];
            body.extend_from_slice(&count.to_le_bytes());
            body.resize(22 + usize::from(count) * 20, 0);
            assert!(decode_aich_hashset_body(&body).is_err());
        }
    }

    #[test]
    fn hashset_geometry_does_not_append_an_impossible_section() {
        let id = identifier(emulebb_metadata::ED2K_MAX_FILE_SIZE);
        let mut body = Vec::new();
        let md4 = vec![[0x11; 16]; 28_258];
        assert!(encode_md4_hashset_body(&id.file_hash, &md4, &mut body).is_err());
        assert_eq!(body.capacity(), 0);
        let aich = Ed2kAichHashset {
            master_hash: [0x7D; 20],
            part_hashes: vec![[0x22; 20]; 28_258],
        };
        assert!(encode_aich_hashset_body(&aich, &mut body).is_err());
        assert_eq!(body.capacity(), 0);
    }

    #[test]
    fn hashset_geometry_rejects_oversize_answers_even_without_sections() {
        let id = identifier(emulebb_metadata::ED2K_MAX_FILE_SIZE + 1);
        let mut payload = Vec::new();
        id.encode_into(&mut payload);
        payload.push(0);
        assert!(decode_hashset_answer2(&payload, true).is_err());
        assert!(encode_hashset_answer2(&id, None, None).is_err());
    }

    #[test]
    fn hashset_geometry_skips_only_the_unrequested_aich_tail() {
        let id = identifier(crate::ed2k_transfer::ED2K_PART_SIZE + 1);
        let md4 = [[0x11; 16], [0x22; 16]];
        let unrequested = Ed2kAichHashset {
            master_hash: [0x33; 20],
            part_hashes: vec![[0x44; 20], [0x55; 20]],
        };
        let packet = encode_hashset_answer2(&id, Some(&md4), Some(&unrequested)).unwrap();
        let answer = decode_hashset_answer2(&packet[6..], false).unwrap();
        assert_eq!(answer.md4_hashset.unwrap(), md4);
        assert!(answer.aich_hashset.is_none());
        assert!(decode_hashset_answer2(&packet[6..], true).is_err());
    }
}
