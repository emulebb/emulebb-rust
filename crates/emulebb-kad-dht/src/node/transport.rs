use super::DhtNode;
use crate::error::DhtError;
use emulebb_kad_net::{KadReplyTarget, RpcWorkClass};
use emulebb_kad_proto::KadPacket;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;
use std::time::Duration;

impl DhtNode {
    /// Capture a TCP firewall probe's one-shot reply key under the current public IPv4 binding.
    pub async fn firewall_udp_reply_target(&self, addr: SocketAddr, key: u32) -> KadReplyTarget {
        let Some(key) = NonZeroU32::new(key) else {
            return KadReplyTarget::plaintext(addr);
        };
        let _binding = self.inner.key_binding_gate.lock().await;
        if self.public_ip_for_udp_keys().is_some()
            && !self.inner.persistence_sealed.load(Ordering::Acquire)
        {
            self.inner.rpc.reply_target_with_receiver_key(addr, key)
        } else {
            KadReplyTarget::plaintext(addr)
        }
    }

    /// Reply using the target's transport evidence.
    pub async fn send_reply(
        &self,
        target: KadReplyTarget,
        packet: &KadPacket,
    ) -> Result<(), DhtError> {
        self.inner
            .rpc
            .send_reply(target, packet, RpcWorkClass::Interactive)
            .await?;
        Ok(())
    }

    /// Gate an interactive reply on an association still being current at dispatch.
    pub async fn send_reply_when(
        &self,
        target: KadReplyTarget,
        packet: &KadPacket,
        may_dispatch: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<(), DhtError> {
        self.inner
            .rpc
            .send_reply_when(target, packet, RpcWorkClass::Interactive, may_dispatch)
            .await?;
        Ok(())
    }

    /// Send a packet without waiting for a response.
    pub async fn send_packet(&self, addr: SocketAddr, packet: &KadPacket) -> Result<(), DhtError> {
        self.send_packet_with_class(addr, packet, RpcWorkClass::Interactive)
            .await
    }

    /// Send a packet without waiting for a response under an explicit work class.
    pub async fn send_packet_with_class(
        &self,
        addr: SocketAddr,
        packet: &KadPacket,
        work_class: RpcWorkClass,
    ) -> Result<(), DhtError> {
        self.inner
            .rpc
            .send_with_class(addr, packet, work_class)
            .await?;
        Ok(())
    }

    /// Send a firewall probe while its captured Kad lifecycle and IP binding are current.
    pub async fn send_packet_for_probe_binding(
        &self,
        addr: SocketAddr,
        packet: &KadPacket,
        binding: (Option<Ipv4Addr>, u64),
    ) -> Result<(), DhtError> {
        let current = || self.is_running() && self.udp_probe_binding() == binding;
        self.inner
            .rpc
            .send_with_class_when(addr, packet, RpcWorkClass::Interactive, &current)
            .await?;
        Ok(())
    }

    /// Recent correlated traffic can defer an idle probe, never prove a public port.
    #[must_use]
    pub fn matched_response_count(&self) -> u64 {
        self.inner.rpc.matched_response_count()
    }

    /// Ask one selected reporter how it saw our UDP source port. Some legacy
    /// RPCs allow IP-only replies, but a port observation needs the exact peer.
    pub async fn observe_udp_port(
        &self,
        reporter: SocketAddr,
        timeout: Duration,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> Option<u16> {
        let SocketAddr::V4(endpoint) = reporter else {
            return None;
        };
        let binding = self.udp_probe_binding();
        let permitted = || {
            current()
                && self.is_running()
                && self.udp_probe_binding() == binding
                && !self
                    .ip_filter()
                    .is_some_and(|filter| filter(*endpoint.ip()))
        };
        if !permitted() {
            return None;
        }
        // Include the outbound budget wait. A busy node should skip this
        // sample instead of blocking the serial firewall requester.
        let request = self.inner.rpc.request_with_class_and_metadata_when(
            reporter,
            &KadPacket::Ping,
            emulebb_kad_proto::opcode::PONG,
            timeout,
            RpcWorkClass::Maintenance,
            &permitted,
        );
        let reply = tokio::time::timeout(timeout, request).await.ok()?.ok()?;
        if !self
            .inner
            .rpc
            .datagram_key_epoch_matches(reply.reply_target())
        {
            return None;
        }
        match reply.packet {
            KadPacket::Pong(pong)
                if reply.from == reporter && pong.udp_port != 0 && permitted() =>
            {
                Some(pong.udp_port)
            }
            _ => None,
        }
    }

    /// Send one Kad request and wait for the exact response opcode.
    ///
    /// This is the transport-level escape hatch for protocol families such as
    /// HELLO-adjacent firewall checks where the caller needs the typed response
    /// packet rather than the higher-level traversal/search abstractions.
    pub async fn request_packet(
        &self,
        addr: SocketAddr,
        packet: &KadPacket,
        expected_opcode: u8,
        timeout: Duration,
    ) -> Result<KadPacket, DhtError> {
        self.request_packet_with_class(
            addr,
            packet,
            expected_opcode,
            timeout,
            RpcWorkClass::Interactive,
        )
        .await
    }

    /// Send one Kad request and wait for the exact response opcode under an explicit work class.
    pub async fn request_packet_with_class(
        &self,
        addr: SocketAddr,
        packet: &KadPacket,
        expected_opcode: u8,
        timeout: Duration,
        work_class: RpcWorkClass,
    ) -> Result<KadPacket, DhtError> {
        Ok(self
            .inner
            .rpc
            .request_with_class(addr, packet, expected_opcode, timeout, work_class)
            .await?)
    }

    /// Register a peer's announced receiver verify key for obfuscated replies.
    pub fn register_peer_key(&self, addr: SocketAddr, udp_key: u32) {
        self.inner.rpc.register_peer_key(addr, udp_key);
    }
}
