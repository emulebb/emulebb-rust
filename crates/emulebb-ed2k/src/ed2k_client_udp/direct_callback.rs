//! Direct UDP callback transmission over the shared Kad/client-UDP socket.
//!
//! `OP_DIRECTCALLBACKREQ` is a LowID connection route, not a periodic source
//! reask optimization. Its sender therefore owns no reask state and remains a
//! separate capability even when source reasking is disabled.

use std::net::SocketAddr;
use std::time::Instant;

use anyhow::{Result, bail};
use emulebb_kad_dht::DhtNode;
use tokio_util::sync::CancellationToken;
use tracing::trace;

use crate::ed2k_tcp::{EMULE_CRYPT_REQUIRES, should_obfuscate_client_udp};
use crate::reachability::CallbackEndpoint;

use super::transport::{ClientUdpSendRole, send_client_udp_datagram};

/// Inputs for [`DirectCallbackSender::dispatch`]: everything needed to encode
/// and address one `OP_DIRECTCALLBACKREQ`.
#[derive(Debug, Clone)]
pub struct DirectCallbackArgs {
    /// The source's Kad UDP endpoint (its eD2k IP + advertised `FT_SOURCEUPORT`).
    pub dest: SocketAddr,
    /// Our eD2k user hash (identifies the connect-back to the source).
    pub our_user_hash: [u8; 16],
    /// Our connect options (`GetMyConnectOptions(true, false)`).
    pub connect_options: u8,
    /// The source's user hash — obfuscation key material.
    pub dest_user_hash: Option<[u8; 16]>,
    /// The remote peer's advertised connect options.
    pub peer_connect_options: u8,
}

/// Whether the client-UDP transport proved that a direct callback did or did
/// not reach the local datagram socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectCallbackDispatchOutcome {
    Sent,
    NotSent { reason: String },
}

/// Direct-callback-only sender over the shared Kad/client-UDP socket.
#[derive(Clone)]
pub struct DirectCallbackSender {
    dht: DhtNode,
    endpoint: CallbackEndpoint,
}

impl DirectCallbackSender {
    /// Select the UDP mode, or return None when a requirement blocks this route.
    pub(crate) fn obfuscation_mode(
        local_options: u8,
        peer_options: u8,
        dest_user_hash: Option<[u8; 16]>,
        public_ip_known: bool,
    ) -> Option<bool> {
        let required = (local_options | peer_options) & EMULE_CRYPT_REQUIRES != 0;
        let obfuscate = should_obfuscate_client_udp(local_options, peer_options)
            && public_ip_known
            && dest_user_hash.is_some_and(|hash| hash != [0; 16]);
        (!required || obfuscate).then_some(obfuscate)
    }

    pub fn new(dht: DhtNode, endpoint: CallbackEndpoint) -> Self {
        Self { dht, endpoint }
    }

    /// A different user hash can still lead to our own UDP socket. Skip only
    /// the exact bound or advertised route so another port behind the same
    /// public address remains usable. Check again at dispatch after any wait.
    #[must_use]
    pub fn can_target(&self, dest: SocketAddr) -> bool {
        let (Ok(SocketAddr::V4(bound)), SocketAddr::V4(peer)) = (self.dht.bind_addr(), dest) else {
            return false;
        };
        bound != peer
            && self.endpoint.current_snapshot().is_some_and(|snapshot| {
                snapshot.public_ip() != Some(*peer.ip())
                    || snapshot.advertised_udp_port(bound.port()) != peer.port()
            })
    }

    /// Send one callback request under the callback ticket's absolute deadline.
    ///
    /// A pre-send cancellation, expired deadline, unavailable obfuscation key,
    /// or explicit socket error is proven [`DirectCallbackDispatchOutcome::NotSent`].
    /// Cancellation or deadline expiry while the socket write is in flight is
    /// delivery-ambiguous and therefore returns an error; callers must retain
    /// callback admission authority in that case.
    pub async fn dispatch(
        &self,
        args: DirectCallbackArgs,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<DirectCallbackDispatchOutcome> {
        if cancel.is_cancelled() {
            return Ok(DirectCallbackDispatchOutcome::NotSent {
                reason: "direct callback cancelled before UDP send".to_string(),
            });
        }
        if Instant::now() >= deadline {
            return Ok(DirectCallbackDispatchOutcome::NotSent {
                reason: "direct callback deadline elapsed before UDP send".to_string(),
            });
        }
        if !self.can_target(args.dest) {
            return Ok(DirectCallbackDispatchOutcome::NotSent {
                reason:
                    "direct callback endpoint changed or points to our own socket before UDP send"
                        .into(),
            });
        }
        let public_ip = self.endpoint.public_ip();
        let Some(obfuscate) = Self::obfuscation_mode(
            args.connect_options,
            args.peer_connect_options,
            args.dest_user_hash,
            public_ip.is_some(),
        ) else {
            return Ok(DirectCallbackDispatchOutcome::NotSent {
                reason: "direct callback requires usable UDP obfuscation".to_string(),
            });
        };

        let send = send_direct_callback_req(
            &self.dht,
            public_ip.map_or([0; 4], |ip| ip.octets()),
            self.endpoint.tcp_port(),
            args,
            obfuscate,
        );
        tokio::pin!(send);
        tokio::select! {
            biased;
            () = self.endpoint.changed() => {
                bail!("direct callback endpoint changed during UDP send; delivery unknown")
            }
            outcome = &mut send => Ok(outcome),
            () = cancel.cancelled() => {
                bail!("direct callback cancelled during UDP send; delivery unknown")
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                bail!("direct callback deadline elapsed during UDP send; delivery unknown")
            }
        }
    }
}

/// Originate one `OP_DIRECTCALLBACKREQ` over the shared client-UDP socket (we
/// are a downloader asking a firewalled type-6 source to connect back). Mirrors
/// the oracle `CCS_DIRECTCALLBACK` send: our TCP port + userhash + connect
/// options, obfuscated toward the source when its crypt key is known.
async fn send_direct_callback_req(
    dht: &DhtNode,
    our_public_ip: [u8; 4],
    tcp_port: u16,
    args: DirectCallbackArgs,
    obfuscate: bool,
) -> DirectCallbackDispatchOutcome {
    let target = super::outbound::OutboundReaskTarget {
        dest_user_hash: args.dest_user_hash.unwrap_or([0u8; 16]),
        our_public_ip,
        obfuscate,
    };
    let datagram = super::outbound::build_direct_callback_req_datagram(
        tcp_port,
        &args.our_user_hash,
        args.connect_options,
        &target,
    );
    match send_client_udp_datagram(
        dht,
        args.dest,
        ClientUdpSendRole::DirectCallbackRequest,
        &datagram,
    )
    .await
    {
        Ok(()) => {
            trace!("ed2k udp: sent OP_DIRECTCALLBACKREQ to {}", args.dest);
            DirectCallbackDispatchOutcome::Sent
        }
        Err(error) => {
            trace!(
                "ed2k udp: OP_DIRECTCALLBACKREQ to {} failed: {error}",
                args.dest
            );
            DirectCallbackDispatchOutcome::NotSent {
                reason: error.to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::reachability::{ExternalReachability, ReachabilityRuntimeAuthority};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use emulebb_kad_dht::{DhtConfig, DhtNode};
    use emulebb_kad_proto::NodeId;
    use tokio::net::UdpSocket;

    use super::*;

    fn args(dest: SocketAddr, peer_options: u8) -> DirectCallbackArgs {
        DirectCallbackArgs {
            dest,
            our_user_hash: [0x11; 16],
            connect_options: 0x03,
            dest_user_hash: Some([0x22; 16]),
            peer_connect_options: peer_options,
        }
    }

    async fn sender(reachability: ExternalReachability) -> DirectCallbackSender {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            node_id: NodeId::from_bytes([0x33; 16]),
            udp_key: 0x4455_6677,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        DirectCallbackSender::new(dht, reachability.callback_endpoint(4662))
    }

    #[tokio::test]
    async fn reflected_callback_checks_the_bound_socket_and_live_udp_assignment() {
        let authority = ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let route = lease.writer();
        route.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
        let sender = sender(authority.reader()).await;
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = peer.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let send = |dest| {
            sender.dispatch(
                args(dest, 0x08),
                Instant::now() + Duration::from_secs(5),
                &cancel,
            )
        };
        let local = sender.dht.bind_addr().unwrap();
        route.set_peer_confirmed_udp_port(endpoint.port());
        for dest in [local, endpoint] {
            assert!(matches!(
                send(dest).await.unwrap(),
                DirectCallbackDispatchOutcome::NotSent { .. }
            ));
        }
        assert!(peer.try_recv_from(&mut [0; 64]).is_err());
        // The TCP assignment has not changed. Only the UDP mapping moved.
        route.set_peer_confirmed_udp_port(local.port());
        assert_eq!(
            send(endpoint).await.unwrap(),
            DirectCallbackDispatchOutcome::Sent
        );
        let mut buf = [0; 64];
        let (_, from) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, local);
        assert_eq!(&buf[..2], &[0xc5, 0x95]);
    }

    #[tokio::test]
    async fn sender_emits_plaintext_callback_without_reask_runtime() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dest = receiver.local_addr().unwrap();
        let sender = sender(ReachabilityRuntimeAuthority::new().reader()).await;

        assert_eq!(
            sender
                .dispatch(
                    args(dest, 0x03),
                    Instant::now() + Duration::from_secs(5),
                    &CancellationToken::new(),
                )
                .await
                .unwrap(),
            DirectCallbackDispatchOutcome::Sent
        );

        let mut received = [0_u8; 64];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(5), receiver.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        let expected = super::super::outbound::build_direct_callback_req_datagram(
            4662,
            &[0x11; 16],
            0x03,
            &super::super::outbound::OutboundReaskTarget {
                dest_user_hash: [0x22; 16],
                our_public_ip: [0; 4],
                obfuscate: false,
            },
        );
        assert_eq!(&received[..len], expected.bytes.as_slice());
    }

    #[tokio::test]
    async fn sender_fails_closed_when_required_obfuscation_public_ip_is_unknown() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = sender(ReachabilityRuntimeAuthority::new().reader()).await;

        let outcome = sender
            .dispatch(
                args(receiver.local_addr().unwrap(), 0x07),
                Instant::now() + Duration::from_secs(5),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            DirectCallbackDispatchOutcome::NotSent { reason }
                if reason.contains("requires usable UDP obfuscation")
        ));
        assert!(receiver.try_recv_from(&mut [0; 64]).is_err());
    }

    #[tokio::test]
    async fn direct_callback_sender_respects_both_peers_crypt_preferences() {
        use super::super::dispatch::{InboundReaskMessage, parse_inbound_reask_datagram};
        use crate::ed2k_wire::OP_EMULEPROT;

        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dest = receiver.local_addr().unwrap();
        let authority = ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let public_ip = Ipv4Addr::new(192, 0, 2, 31);
        lease.writer().set_fallback_public_ip(public_ip);
        let sender = sender(authority.reader()).await;
        let cancel = CancellationToken::new();

        for (local, peer, encrypted) in [
            (0, 0x03, false),
            (0x01, 0x01, false),
            (0x03, 0x01, true),
            (0x01, 0x07, true),
        ] {
            let mut request = args(dest, peer);
            request.connect_options = local;
            assert_eq!(
                sender
                    .dispatch(request, Instant::now() + Duration::from_secs(5), &cancel)
                    .await
                    .unwrap(),
                DirectCallbackDispatchOutcome::Sent
            );
            let mut received = [0; 64];
            let (length, _) =
                tokio::time::timeout(Duration::from_secs(5), receiver.recv_from(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(received[0] != OP_EMULEPROT, encrypted);
            let parsed = parse_inbound_reask_datagram(
                &received[..length],
                public_ip.octets(),
                &[0x22; 16],
                4,
            );
            assert!(matches!(
                parsed,
                Some(InboundReaskMessage::DirectCallbackReq(req)) if req.tcp_port == 4662
            ));
        }
    }

    #[tokio::test]
    async fn sender_classifies_pre_send_stops_as_known_not_sent() {
        let sender = sender(ReachabilityRuntimeAuthority::new().reader()).await;
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            sender
                .dispatch(
                    args(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)), 0),
                    Instant::now() + Duration::from_secs(5),
                    &cancel,
                )
                .await
                .unwrap(),
            DirectCallbackDispatchOutcome::NotSent { reason }
                if reason.contains("cancelled before UDP send")
        ));

        assert!(matches!(
            sender
                .dispatch(
                    args(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)), 0),
                    Instant::now()
                        .checked_sub(Duration::from_secs(1))
                        .expect("representable past instant"),
                    &CancellationToken::new(),
                )
                .await
                .unwrap(),
            DirectCallbackDispatchOutcome::NotSent { reason }
                if reason.contains("deadline elapsed before UDP send")
        ));
    }
}
