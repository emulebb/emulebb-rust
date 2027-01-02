//! Hashset requests use the same fixture on accepted and reused connections.
use super::*;
use crate::ed2k_tcp::{OP_HASHSETANSWER, OP_HASHSETREQUEST};

pub(super) struct HashsetCase {
    id: Ed2kFileIdentifier,
    legacy_count: Option<usize>,
    modern_bits: u8,
}

pub(super) async fn seed_hashset_cases(runtime: &Ed2kTransferRuntime) -> Vec<HashsetCase> {
    let mut cases = Vec::new();
    for (name, size, acquired, complete, bits) in [
        ("short.bin", 1024, true, true, 0),
        ("exact.bin", ED2K_PART_SIZE, true, true, 1),
        ("multi.bin", ED2K_PART_SIZE + 1024, true, true, 3),
        ("partial.bin", ED2K_PART_SIZE + 1024, true, false, 1),
        ("awaiting.bin", ED2K_PART_SIZE + 1024, false, false, 0),
    ] {
        let payload = vec![0xb1 + bits + u8::from(complete) * 5; size as usize];
        let mut parts = Vec::<[u8; 16]>::new();
        let file_hash = if size < ED2K_PART_SIZE {
            Ed2kHash(Md4::digest(&payload).into())
        } else {
            let (first, tail) = payload.split_at(ED2K_PART_SIZE as usize);
            parts.push(Md4::digest(first).into());
            parts.push(Md4::digest(tail).into());
            Ed2kHash(Md4::digest(parts.concat()).into())
        };
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            runtime,
            file_hash,
            name.into(),
            size,
        );
        runtime.ensure_job(&job).await.unwrap();
        let legacy_count = acquired.then_some(parts.len());
        if acquired {
            runtime.store_md4_hashset(job.token, parts).await.unwrap();
            for (index, piece) in payload.chunks(ED2K_PART_SIZE as usize).enumerate() {
                runtime
                    .store_piece_data(job.token, index as u32, piece)
                    .await
                    .unwrap();
                if !complete {
                    break;
                }
            }
        }
        let manifest = runtime.manifest(job.token).await.unwrap();
        assert_eq!(manifest.completed, complete);
        assert_eq!(manifest.md4_hashset_acquired, acquired);
        let id = Ed2kFileIdentifier::from_manifest(&manifest).unwrap();
        if complete {
            assert!(id.aich_root.is_some());
        }
        cases.push(HashsetCase {
            id,
            legacy_count,
            modern_bits: bits,
        });
    }
    cases
}

fn modern_request(id: &Ed2kFileIdentifier, bits: u8) -> Vec<u8> {
    let mut packet = encode_hashset_request2(
        id,
        Ed2kHashsetRequestOptions {
            request_md4: bits & 1 != 0,
            request_aich: bits & 2 != 0,
        },
    )
    .unwrap();
    *packet.last_mut().unwrap() = bits;
    packet
}

pub(super) async fn check_hashset_cases(stream: &mut TcpStream, cases: &[HashsetCase]) {
    for case in cases {
        if let Some(count) = case.legacy_count {
            stream
                .write_all(&encode_packet(
                    OP_EDONKEYPROT,
                    OP_HASHSETREQUEST,
                    &case.id.file_hash.0,
                ))
                .await
                .unwrap();
            let reply = read_packet(stream).await;
            assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_HASHSETANSWER));
            let (hash, parts) = decode_hashset_answer(&reply[6..]).unwrap();
            assert_eq!((hash, parts.len()), (case.id.file_hash, count));
        }
        for requested in [1, 2, 3, 0x83] {
            stream
                .write_all(&modern_request(&case.id, requested))
                .await
                .unwrap();
            let reply = read_packet(stream).await;
            assert_eq!((reply[0], reply[5]), (OP_EMULEPROT, OP_HASHSETANSWER2));
            let expected = requested & case.modern_bits;
            let (id, remaining) = Ed2kFileIdentifier::decode(&reply[6..]).unwrap();
            assert_eq!(id, case.id);
            assert_eq!(remaining[0], expected, "request {requested} for {id:?}");
            let decoded = decode_hashset_answer2(&reply[6..], true).unwrap();
            assert_eq!(
                decoded.md4_hashset.map(|v| v.len()),
                (expected & 1 != 0).then_some(2)
            );
            assert_eq!(
                decoded.aich_hashset.map(|v| v.part_hashes.len()),
                (expected & 2 != 0).then_some(2)
            );
        }
    }
}

pub(super) async fn check_unavailable_hashsets(
    runtime: &Ed2kTransferRuntime,
    stream: &mut TcpStream,
    cases: &[HashsetCase],
) {
    let visible = &cases[1].id;
    let withdrawn = &cases[0].id;
    let unavailable = &cases.last().unwrap().id;

    stream
        .write_all(&encode_packet(
            OP_EDONKEYPROT,
            OP_SETREQFILEID,
            &withdrawn.file_hash.0,
        ))
        .await
        .unwrap();
    let status = read_packet(stream).await;
    assert_eq!((status[0], status[5]), (OP_EDONKEYPROT, OP_FILESTATUS));
    assert_eq!(&status[6..22], &withdrawn.file_hash.0);
    assert_eq!(
        runtime
            .set_library_sharing_enabled(withdrawn.file_hash, false)
            .await
            .unwrap(),
        Some(true)
    );

    let missing = Ed2kFileIdentifier {
        file_hash: Ed2kHash([0x30; 16]),
        file_size: Some(9999),
        aich_root: None,
    };
    let wrong_size = Ed2kFileIdentifier {
        file_size: Some(222),
        ..visible.clone()
    };
    let wrong_root = Ed2kFileIdentifier {
        aich_root: Some([0x11; 20]),
        ..visible.clone()
    };
    let classic =
        |id: &Ed2kFileIdentifier| encode_packet(OP_EDONKEYPROT, OP_HASHSETREQUEST, &id.file_hash.0);
    for request in [
        classic(withdrawn),
        modern_request(withdrawn, 3),
        classic(&missing),
        modern_request(&missing, 3),
        modern_request(&wrong_size, 3),
        modern_request(&wrong_root, 3),
        classic(unavailable),
    ] {
        stream.write_all(&request).await.unwrap();
        // An unsolicited refusal would precede the valid answer on this socket.
        // A withdrawn file must disclose no identifier or hashset.
        stream.write_all(&classic(visible)).await.unwrap();
        let reply = read_packet(stream).await;
        assert_eq!((reply[0], reply[5]), (OP_EDONKEYPROT, OP_HASHSETANSWER));
        assert_eq!(
            decode_hashset_answer(&reply[6..]).unwrap().0,
            visible.file_hash
        );
    }
    assert_eq!(
        runtime
            .set_library_sharing_enabled(withdrawn.file_hash, true)
            .await
            .unwrap(),
        Some(true)
    );
    let mut unknown_options = modern_request(visible, 1);
    *unknown_options.last_mut().unwrap() = 0x80;
    stream.write_all(&unknown_options).await.unwrap();
    stream.write_all(&modern_request(visible, 1)).await.unwrap();
    let reply = read_packet(stream).await;
    assert_eq!((reply[0], reply[5]), (OP_EMULEPROT, OP_HASHSETANSWER2));
    let decoded = decode_hashset_answer2(&reply[6..], true).unwrap();
    assert_eq!(decoded.file_identifier, *visible);
    assert!(decoded.md4_hashset.is_some());
}
