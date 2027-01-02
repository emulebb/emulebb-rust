//! A clear eD2K peer reaches the child only through the IGD's assigned socket.
use super::{EmulebbCore, LOCAL};
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
};

// The 80-byte RFC 1320 vector gives the peer a known, independent eD2K
// digest for this single-part file before the daemon scans it.
const NAME: &str = "translated.bin";
const PAYLOAD: &[u8] =
    b"12345678901234567890123456789012345678901234567890123456789012345678901234567890";
const HASH: &str = "e33b4ddc9c38f2199c3e7b164fcc0536";

pub(super) async fn share(core: &EmulebbCore, root: &Path) {
    let directory = root.join("translated-share");
    fs::create_dir(&directory).unwrap();
    fs::write(directory.join(NAME), PAYLOAD).unwrap();
    core.create_library_root(directory.to_str().unwrap(), false)
        .await
        .unwrap()
        .expect("register a new shared directory");
    let files = core.reload_shared_directories().await.unwrap();
    let shared = files
        .iter()
        .find(|file| file.name == NAME)
        .expect("daemon indexed the file");
    assert_eq!(shared.size_bytes, PAYLOAD.len() as u64);
    assert!(shared.hash.eq_ignore_ascii_case(HASH));
}

pub(super) fn transfer(listener: &TcpListener, internal: u16) {
    let endpoint = listener.local_addr().unwrap();
    assert!(endpoint.ip().is_loopback());
    assert_ne!(endpoint.port(), internal);
    let socket = listener.try_clone().unwrap();
    socket.set_nonblocking(true).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = tokio::net::TcpListener::from_std(socket).unwrap();
            let relay = async {
                let (mut incoming, client) = listener.accept().await.unwrap();
                assert!(client.ip().is_loopback());
                let mut daemon = TcpStream::connect((LOCAL, internal)).await.unwrap();
                copy_bidirectional(&mut incoming, &mut daemon).await
            };
            tokio::time::timeout(Duration::from_secs(12), async {
                tokio::select! {
                    biased;
                    () = read_block(endpoint) => {},
                    result = relay => panic!("IGD relay ended before verification: {result:?}"),
                }
            })
            .await
            .expect("translated peer did not receive the block");
        });
}

const ED2K: u8 = 0xe3;

async fn send(peer: &mut TcpStream, opcode: u8, body: &[u8]) {
    let mut packet = vec![ED2K];
    packet.extend((body.len() as u32 + 1).to_le_bytes());
    packet.push(opcode);
    packet.extend(body);
    peer.write_all(&packet).await.unwrap();
}

async fn receive(peer: &mut TcpStream, expected: u8) -> Vec<u8> {
    for _ in 0..8 {
        let protocol = peer.read_u8().await.unwrap();
        let size = peer.read_u32_le().await.unwrap();
        assert!((1..=65_536).contains(&size));
        let opcode = peer.read_u8().await.unwrap();
        let mut body = vec![0; size as usize - 1];
        peer.read_exact(&mut body).await.unwrap();
        match (protocol, opcode) {
            (ED2K, opcode) if opcode == expected => return body,
            (0xc5, 0x01) | (0xc5, 0x60) | (ED2K, 0x5c) => continue, // mule info or queue rank
            _ => panic!("unexpected eD2K response {protocol:#x}/{opcode:#x}"),
        }
    }
    panic!("no eD2K response for opcode {expected:#x}")
}

async fn read_block(endpoint: SocketAddr) {
    let mut peer = TcpStream::connect(endpoint).await.unwrap();
    let hash = hex::decode(HASH).unwrap();
    let mut hello = vec![16];
    hello.extend(b"loopback-reader!");
    hello.extend(LOCAL.octets());
    hello.extend(peer.local_addr().unwrap().port().to_le_bytes());
    hello.extend(1_u32.to_le_bytes());
    hello.extend([2, 1, 0, 1, 8, 0]); // CT_NAME, no compression or extensions
    hello.extend(b"loopback");
    hello.extend([0; 6]);
    send(&mut peer, 0x01, &hello).await;
    let answer = receive(&mut peer, 0x4c).await;
    assert!(answer.len() >= 22, "short HELLOANSWER");
    assert_eq!(
        &answer[20..22],
        &endpoint.port().to_le_bytes(),
        "HELLOANSWER must advertise the assigned port"
    );

    send(&mut peer, 0x54, &hash).await; // OP_STARTUPLOADREQ
    assert!(receive(&mut peer, 0x55).await.is_empty()); // OP_ACCEPTUPLOADREQ
    let mut ranges = hash.clone();
    for offset in [0, 0, 0, PAYLOAD.len() as u32, 0, 0] {
        ranges.extend(offset.to_le_bytes());
    }
    send(&mut peer, 0x47, &ranges).await; // OP_REQUESTPARTS
    let block = receive(&mut peer, 0x46).await; // OP_SENDINGPART
    assert_eq!(block.len(), 24 + PAYLOAD.len());
    assert_eq!(&block[..16], hash.as_slice());
    assert_eq!(&block[16..20], &0_u32.to_le_bytes());
    assert_eq!(&block[20..24], &(PAYLOAD.len() as u32).to_le_bytes());
    assert_eq!(&block[24..], PAYLOAD);
    send(&mut peer, 0x56, &[]).await; // OP_CANCELTRANSFER
}
