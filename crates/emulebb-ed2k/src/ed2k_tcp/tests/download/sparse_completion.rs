use super::*;

const FILE_SIZE: u64 = (1u64 << 32) + 16_384;
const TAIL_START: u64 = 441 * ED2K_PART_SIZE + 26 * ED2K_EMBLOCK_SIZE;
const NAME: &str = "sparse-offset.bin";
// Independent SHA-1 vector for the zero prefix and 0x5a tail, using the
// CAICHHashTree split rule in stock SHAHashSet.cpp and aMule 9ac1c705.
// The left subtree takes the odd extra part (or block) only on a left branch.
const AICH: &str = "e97afd8d69a29836251de71920e69f081f63758d";

fn expected_hashset() -> Vec<[u8; 16]> {
    let full = FILE_SIZE / ED2K_PART_SIZE;
    let mut part = vec![0u8; ED2K_PART_SIZE as usize];
    let mut hashes = vec![Md4::digest(&part).into(); full as usize];
    part.truncate((FILE_SIZE % ED2K_PART_SIZE) as usize);
    part[(TAIL_START % ED2K_PART_SIZE) as usize..].fill(0x5a);
    hashes.push(Md4::digest(&part).into());
    hashes
}

async fn serve_tail(listener: TcpListener, hash: Ed2kHash) {
    let peer_addr = listener.local_addr().unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    start_plain_download_session(&mut stream, peer_addr, &test_peer_secure_ident()).await;
    let packet = read_packet(&mut stream).await;
    assert_startup_multipacket_ext2(packet[0], packet[5], &packet[6..], &hash, FILE_SIZE, true);
    stream
        .write_all(&encode_startup_multipacket_ext2_answer(
            &hash, FILE_SIZE, NAME, true,
        ))
        .await
        .unwrap();
    let (requested, ranges) = accept_upload_and_read_parts_request(&mut stream, true).await;
    assert_eq!(requested, hash);
    assert_eq!(ranges, [(TAIL_START, FILE_SIZE)]);
    let bytes = vec![0x5a; (FILE_SIZE - TAIL_START) as usize];
    stream
        .write_all(&encode_sending_part(&hash, TAIL_START, FILE_SIZE, &bytes, true).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "opt-in boundary transfer rereads a sparse 4 GiB file for MD4 and AICH"]
async fn negotiated_i64_crosses_four_gib_and_completes_a_sparse_download() {
    let root = unique_test_dir("ed2k-sparse-i64");
    let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
    let hashes = expected_hashset();
    let hash = Ed2kHash::from_bytes(Md4::digest(hashes.concat()).into());
    let job = crate::ed2k_transfer::test_support::admit_download_job(
        &runtime,
        hash,
        NAME.into(),
        FILE_SIZE,
    );
    runtime.ensure_job(&job).await.unwrap();
    runtime
        .store_md4_hashset(job.token, hashes.clone())
        .await
        .unwrap();
    runtime.seed_sparse_prefix(job.token, TAIL_START).await;

    let listener = TcpListener::bind((test_bind_ip(), 0)).await.unwrap();
    let peer = test_download_source(hash, listener.local_addr().unwrap().port());
    let server = tokio::spawn(serve_tail(listener, hash));
    let outcome = download_file_from_peer_test!(
        test_bind_ip(),
        &peer,
        test_download_identity(),
        &test_peer_secure_ident(),
        &runtime,
        NAME.to_owned(),
        FILE_SIZE,
        Duration::from_secs(30),
    )
    .await;
    server.await.unwrap();
    assert_eq!(outcome.unwrap(), Ed2kPeerDownloadOutcome::Completed);
    assert!(runtime.requested_download_parts(job.token).is_empty());
    assert_eq!(runtime.session_downloaded_bytes(), FILE_SIZE - TAIL_START);
    let manifest = runtime.manifest(job.token).await.unwrap();
    assert!(manifest.completed);
    assert_eq!(manifest.aich_root.as_deref(), Some(AICH));
    assert_eq!(
        manifest.aich_root_origin,
        Some(crate::ed2k_transfer::Ed2kAichRootOrigin::LocalComputed)
    );
    assert_eq!(manifest.aich_hashset.len(), hashes.len());
    assert_eq!(runtime.md4_hashset(&hash).await.unwrap().unwrap(), hashes);
    eprintln!("OP_REQUESTPARTS_I64 [{TAIL_START}, {FILE_SIZE}) verified MD4={hash} AICH={AICH}");
}
