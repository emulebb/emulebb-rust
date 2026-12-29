//! Peer transport and identity checks for the managed server login witness.

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{net::Ipv4Addr, time::Duration};
use tokio::net::TcpListener;

use super::{
    EMULE_CRYPT_REQUIRES, Ed2kHelloIdentity, Ed2kTransport, OP_HELLO, OP_HELLOANSWER,
    decode_hello_answer_profile, decode_hello_profile, encode_hello_answer, encode_hello_request,
    should_enable_outgoing_obfuscation,
};
use crate::networking::{EgressBinding, EgressRoute};

pub(crate) struct Witness {
    pub(crate) address: Ipv4Addr,
    pub(crate) listener: TcpListener,
    pub(crate) identity: Ed2kHelloIdentity,
}

impl Witness {
    pub(crate) async fn bind(address: Ipv4Addr, user_hash: [u8; 16], options: u8) -> Result<Self> {
        let listener = TcpListener::bind((address, 0)).await?;
        let identity = Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash,
            client_id: 0,
            tcp_port: listener.local_addr()?.port(),
            udp_port: 0,
            server_ip: 0,
            server_port: 0,
            connect_options: options,
            direct_udp_callback: false,
        };
        Ok(Self {
            address,
            listener,
            identity,
        })
    }

    pub(crate) fn binding(&self) -> EgressBinding {
        EgressBinding::new(self.address, EgressRoute::DirectSystemRoute)
    }

    /// Use the options from the actual server reply and both live peer identities.
    pub(crate) async fn dial(
        &self,
        target: &Self,
        peer_hash: Option<[u8; 16]>,
        peer_options: Option<u8>,
    ) -> Result<Value> {
        ensure!(
            peer_hash == Some(target.identity.user_hash),
            "unattributed peer"
        );
        let local = self.identity.connect_options;
        let selected = should_enable_outgoing_obfuscation(local, peer_hash, peer_options)?;
        // WHY: the support-only control can hide the destination's requirement.
        // Record the attempted policy choice without sending a clear HELLO.
        if !selected && target.identity.connect_options & EMULE_CRYPT_REQUIRES != 0 {
            return Ok(json!({"mode":"clear-suppressed-by-fixture"}));
        }
        let outgoing = Ed2kTransport::connect_outgoing(
            "managed_login_proof",
            self.binding(),
            target.listener.local_addr()?,
            local,
            peer_hash,
            peer_options,
            Duration::from_secs(5),
        );
        let incoming = async {
            let (stream, address) = target.listener.accept().await?;
            ensure!(address.ip() == self.address, "unexpected HELLO peer");
            Ed2kTransport::accept(stream, Some(target.identity.user_hash)).await
        };
        let send = async {
            let mut dial = outgoing.await?;
            dial.write_all(&encode_hello_request(&self.identity))
                .await?;
            let reply = dial.read_packet().await?.context("missing HELLOANSWER")?;
            ensure!(reply.opcode == OP_HELLOANSWER, "expected HELLOANSWER");
            let peer = decode_hello_answer_profile(&reply.payload)?.identity;
            ensure!(
                peer.user_hash == target.identity.user_hash
                    && peer.client_id == target.identity.client_id
                    && peer.tcp_port == target.identity.tcp_port,
                "wrong HELLOANSWER identity"
            );
            Ok::<_, anyhow::Error>((dial.mode, reply.payload))
        };
        let receive = async {
            let mut accepted = incoming.await?;
            let request = accepted.read_packet().await?.context("missing HELLO")?;
            ensure!(request.opcode == OP_HELLO, "expected HELLO");
            let peer = decode_hello_profile(&request.payload)?.identity;
            ensure!(
                peer.user_hash == self.identity.user_hash
                    && peer.client_id == self.identity.client_id
                    && peer.tcp_port == self.identity.tcp_port,
                "wrong HELLO identity"
            );
            accepted
                .write_all(&encode_hello_answer(&target.identity))
                .await?;
            Ok::<_, anyhow::Error>((accepted.mode, request.payload))
        };
        let ((out_mode, answer), (in_mode, hello)) = tokio::try_join!(send, receive)?;
        ensure!(out_mode == in_mode, "HELLO transport mismatch");
        Ok(
            json!({"mode":out_mode.as_str(), "hello":hex::encode(hello), "answer":hex::encode(answer)}),
        )
    }
}

#[tokio::test]
async fn support_only_initiator_observes_the_server_options() -> Result<()> {
    let mut subject = Witness::bind(crate::test_bind_ip(), [0x51; 16], 3).await?;
    let observer = Witness::bind(crate::test_bind_ip(), [0x52; 16], 1).await?;
    for (local, options, mode) in [
        (3, 0x81, "plaintext"),
        (3, 0x83, "obfuscated"),
        (7, 0x81, "clear-suppressed-by-fixture"),
        (7, 0x87, "obfuscated"),
    ] {
        subject.identity.connect_options = local;
        let hash = Some(subject.identity.user_hash);
        let observed = tokio::time::timeout(
            Duration::from_secs(5),
            observer.dial(&subject, hash, Some(options)),
        )
        .await??;
        assert_eq!(observed["mode"], mode);
    }
    Ok(())
}
