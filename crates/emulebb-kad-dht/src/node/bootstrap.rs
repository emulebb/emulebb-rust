use super::{
    DhtNode,
    contact_helpers::{add_referred_contact, addr_from_contact, bootstrap_ready_with_contacts},
};
use crate::bootstrap::{BootstrapContact, BootstrapOnlyNodes, parse_nodes_text};
use crate::error::DhtError;
use crate::traversal::contact_endpoint_allowed;
use emulebb_kad_net::{NetError, ReceivedKadPacket, RpcWorkClass};
use emulebb_kad_proto::{KadPacket, KadUdpKey, NodeId, opcode};
use emulebb_kad_routing::Contact;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

const BOOTSTRAP_ATTEMPTS_PER_ROUND: usize = 10;

#[derive(Default)]
pub(super) struct BootstrapSweep {
    generation: CancellationToken,
    pending: VecDeque<SocketAddrV4>,
    attempted: HashSet<SocketAddrV4>,
    imported_nodes: BootstrapOnlyNodes,
}

impl BootstrapSweep {
    pub(super) fn restart(&mut self) {
        self.generation.cancel();
        *self = Self {
            imported_nodes: std::mem::take(&mut self.imported_nodes),
            ..Self::default()
        };
    }

    fn plan_round(&mut self, contacts: Vec<BootstrapContact>) -> Vec<BootstrapContact> {
        let mut current = HashMap::with_capacity(contacts.len());
        let mut ordered = Vec::with_capacity(contacts.len());
        for contact in contacts {
            let endpoint = endpoint_of(&contact);
            if let std::collections::hash_map::Entry::Vacant(entry) = current.entry(endpoint) {
                entry.insert(contact);
                ordered.push(endpoint);
            }
        }
        self.pending
            .retain(|endpoint| current.contains_key(endpoint));
        self.attempted
            .retain(|endpoint| current.contains_key(endpoint));
        let queued: HashSet<_> = self.pending.iter().copied().collect();
        for endpoint in ordered {
            if !self.attempted.contains(&endpoint) && !queued.contains(&endpoint) {
                self.pending.push_back(endpoint);
            }
        }
        self.pending
            .iter()
            .take(BOOTSTRAP_ATTEMPTS_PER_ROUND)
            .map(|endpoint| current.remove(endpoint).expect("retained current endpoint"))
            .collect()
    }

    fn claim(&mut self, endpoint: SocketAddrV4) -> bool {
        let Some(position) = self
            .pending
            .iter()
            .position(|candidate| *candidate == endpoint)
        else {
            return false;
        };
        self.pending.remove(position);
        self.attempted.insert(endpoint)
    }
}

fn endpoint_of(contact: &BootstrapContact) -> SocketAddrV4 {
    SocketAddrV4::new(contact.ip, contact.udp_port)
}

fn bootstrap_contact_from_endpoint(endpoint: SocketAddrV4) -> BootstrapContact {
    BootstrapContact {
        node_id: NodeId::ZERO,
        ip: *endpoint.ip(),
        udp_port: endpoint.port(),
        tcp_port: 0,
        version: 0,
        udp_key: KadUdpKey::ZERO,
        udp_key_ip: None,
        verified: false,
    }
}

impl DhtNode {
    pub(super) fn bootstrap_sweep(&self) -> std::sync::MutexGuard<'_, BootstrapSweep> {
        self.inner
            .bootstrap_sweep
            .lock()
            .expect("bootstrap sweep lock poisoned")
    }

    /// Replace the process-local endpoint hints and cancel an obsolete sweep.
    pub fn set_bootstrap_only_nodes(&self, nodes: BootstrapOnlyNodes) {
        let mut sweep = self.bootstrap_sweep();
        if sweep.imported_nodes != nodes {
            sweep.generation.cancel();
            sweep.generation = CancellationToken::new();
            sweep.imported_nodes = nodes;
        }
    }

    fn bootstrap_generation(&self) -> Result<CancellationToken, DhtError> {
        let sweep = self.bootstrap_sweep();
        self.check_bootstrap_generation(&sweep.generation)?;
        Ok(sweep.generation.clone())
    }

    fn check_bootstrap_generation(&self, generation: &CancellationToken) -> Result<(), DhtError> {
        if generation.is_cancelled() || !self.is_running() {
            return Err(NetError::KadStopped.into());
        }
        Ok(())
    }

    /// Join through the operator's chosen UDP endpoint, without substituting
    /// configured or hardcoded seeds. Learn its contacts and perform a self lookup.
    pub async fn bootstrap_from_endpoint(&self, endpoint: SocketAddrV4) -> Result<(), DhtError> {
        let generation = self.bootstrap_generation()?;
        let contact = bootstrap_contact_from_endpoint(endpoint);
        if !self
            .bootstrap_contact(&contact, RpcWorkClass::Interactive, &generation)
            .await
        {
            self.check_bootstrap_generation(&generation)?;
            return Err(DhtError::BootstrapFailed);
        }
        self.finish_bootstrap(RpcWorkClass::Interactive, &generation)
            .await
    }

    /// Bootstrap from configured sources. Populates the routing table.
    pub async fn bootstrap(&self) -> Result<(), DhtError> {
        self.bootstrap_with_class(RpcWorkClass::Maintenance).await
    }

    /// Bootstrap from configured sources. Populates the routing table.
    pub async fn bootstrap_with_class(&self, work_class: RpcWorkClass) -> Result<(), DhtError> {
        let generation = self.bootstrap_generation()?;
        let mut contacts = self.load_bootstrap_contacts();

        // eMule `CRoutingZone::Bootstrap` seeds the bootstrap self-lookup from the
        // routing table itself, not only from a separate configured node list. A
        // node restored from `nodes.dat` (contacts already in the table, no
        // configured `nodes_text`) must therefore still bootstrap: fold the live
        // routing-table contacts in as seeds so the self-lookup has live peers to
        // probe. Configured seeds are tried first, table contacts after.
        contacts.extend(self.routing_table_bootstrap_contacts().await);

        let filter = self.ip_filter();
        let (had_candidates, round) = {
            let mut sweep = self.bootstrap_sweep();
            self.check_bootstrap_generation(&generation)?;
            contacts.extend(
                sweep
                    .imported_nodes
                    .endpoints()
                    .iter()
                    .copied()
                    .filter(|endpoint| {
                        !filter.as_ref().is_some_and(|filter| filter(*endpoint.ip()))
                    })
                    .map(bootstrap_contact_from_endpoint),
            );
            (!contacts.is_empty(), sweep.plan_round(contacts))
        };
        if !had_candidates {
            return Err(DhtError::NoBootstrapNodes);
        }
        if round.is_empty() {
            return Err(DhtError::BootstrapSweepExhausted);
        }
        info!(
            "bootstrapping from {} candidates in this round",
            round.len()
        );
        let mut responded = 0usize;
        for contact in &round {
            let claimed = {
                let mut sweep = self.bootstrap_sweep();
                self.check_bootstrap_generation(&generation)?;
                sweep.claim(endpoint_of(contact))
            };
            if claimed
                && self
                    .bootstrap_contact(contact, work_class, &generation)
                    .await
            {
                responded += 1;
            }
        }

        self.check_bootstrap_generation(&generation)?;
        if responded == 0 {
            return Err(DhtError::BootstrapFailed);
        }
        self.finish_bootstrap(work_class, &generation).await
    }

    async fn finish_bootstrap(
        &self,
        work_class: RpcWorkClass,
        generation: &CancellationToken,
    ) -> Result<(), DhtError> {
        tokio::select! {
            biased;
            _ = generation.cancelled() => return Err(NetError::KadStopped.into()),
            result = self.lookup_nodes_with_class(&self.inner.own_id, work_class) => { result?; }
        }
        let table = self.inner.routing_table.lock().await;
        let _sweep = self.bootstrap_sweep();
        self.check_bootstrap_generation(generation)?;
        let size = table.len();
        info!("bootstrap complete - routing table has {} contacts", size);

        if bootstrap_ready_with_contacts(self.inner.config.bootstrap_min_routing_contacts, size) {
            self.inner
                .bootstrapped
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }

        Ok(())
    }

    fn load_bootstrap_contacts(&self) -> Vec<BootstrapContact> {
        let mut contacts = Vec::new();

        // Explicitly configured endpoints remain distinct from saved contacts.
        if let Some(ref text) = self.inner.config.nodes_text {
            contacts.extend(parse_nodes_text(text));
        }

        contacts
    }

    /// Bootstrap seeds taken from the live routing table (oracle
    /// `CRoutingZone::Bootstrap`, which walks the tree for bootstrap candidates).
    /// These are the contacts restored from `nodes.dat` or learned at runtime;
    /// folding them into the bootstrap seed set lets a node with a populated table
    /// but no configured `nodes_text` still run the bootstrap self-lookup.
    pub(crate) async fn routing_table_bootstrap_contacts(&self) -> Vec<BootstrapContact> {
        self.inner
            .routing_table
            .lock()
            .await
            .all_contacts()
            .into_iter()
            .filter(|c| c.udp_port != 0)
            .map(|c| BootstrapContact {
                node_id: c.id,
                ip: c.ip,
                udp_port: c.udp_port,
                tcp_port: c.tcp_port,
                version: c.kad_version,
                udp_key: c.udp_key,
                udp_key_ip: c.udp_key_ip,
                verified: c.verified,
            })
            .collect()
    }

    async fn bootstrap_contact(
        &self,
        bc: &BootstrapContact,
        work_class: RpcWorkClass,
        generation: &CancellationToken,
    ) -> bool {
        let addr = SocketAddr::new(IpAddr::V4(bc.ip), bc.udp_port);
        let binding = {
            let _binding = self.inner.key_binding_gate.lock().await;
            let _sweep = self.bootstrap_sweep();
            if self.check_bootstrap_generation(generation).is_err() {
                return false;
            }
            self.register_bootstrap_contact(addr, bc);
            self.udp_probe_binding()
        };
        debug!("bootstrap attempt to {}", addr);

        let may_dispatch = || !generation.is_cancelled();
        let response = tokio::select! {
            biased;
            _ = generation.cancelled() => return false,
            response = self.inner.rpc.request_with_class_and_metadata_when(
                addr,
                &KadPacket::BootstrapReq,
                opcode::BOOTSTRAP_RES,
                Duration::from_secs(5),
                work_class,
                &may_dispatch,
            )
            => response,
        };
        match response {
            Ok(response) => {
                self.add_bootstrap_response_contacts(bc, response, generation, binding)
                    .await
            }
            Err(e) => {
                debug!("bootstrap contact {} failed: {}", addr, e);
                false
            }
        }
    }

    fn register_bootstrap_contact(&self, addr: SocketAddr, bc: &BootstrapContact) {
        if bc.node_id != NodeId::ZERO {
            self.inner
                .rpc
                .register_peer_identity_if_absent(addr, bc.node_id);
        }
        if bc.version != 0 {
            self.inner
                .rpc
                .register_peer_version_if_higher(addr, bc.version);
        }
        if self.udp_key_matches_public_ip(bc.udp_key, bc.udp_key_ip) {
            self.inner
                .rpc
                .register_peer_key_if_absent(addr, bc.udp_key.value());
        }
    }

    async fn add_bootstrap_response_contacts(
        &self,
        bc: &BootstrapContact,
        response: ReceivedKadPacket,
        generation: &CancellationToken,
        binding: (Option<std::net::Ipv4Addr>, u64),
    ) -> bool {
        let KadPacket::BootstrapRes(res) = response.packet else {
            return false;
        };
        let addr = response.from;
        let filter = self.ip_filter();
        if addr != SocketAddr::V4(endpoint_of(bc))
            || res.sender_id == NodeId::ZERO
            || res.sender_id == self.inner.own_id
            || (bc.node_id != NodeId::ZERO && res.sender_id != bc.node_id)
            || !contact_endpoint_allowed(bc.ip, bc.udp_port, res.sender_version, filter.as_ref())
        {
            return false;
        }
        let _binding = self.inner.key_binding_gate.lock().await;
        let mut rt = self.inner.routing_table.lock().await;
        let _sweep = self.bootstrap_sweep();
        if self.check_bootstrap_generation(generation).is_err()
            || self.udp_probe_binding() != binding
        {
            return false;
        }
        let existing = rt.get(&res.sender_id);
        if existing.is_some_and(|contact| {
            contact.ip != bc.ip
                || contact.udp_port != bc.udp_port
                || contact.kad_version > res.sender_version
        }) {
            return false;
        }
        let mut sender_contact = Contact::new(
            res.sender_id,
            bc.ip,
            bc.udp_port,
            res.sender_tcp_port,
            res.sender_version,
        );
        // This is the bootstrap node that answered our BootstrapReq (reachable),
        // so flag it for the oracle +10 bootstrap quality bonus
        // (Contact.cpp:293-294). The contacts it returns below are ordinary
        // learned peers, not bootstrap nodes, and stay unflagged.
        sender_contact.bootstrap = true;
        sender_contact.verified = response.receiver_verify_key_valid;
        if let (Some(key), Some(ip)) = (
            response.sender_verify_key.filter(|key| *key != 0),
            binding.0,
        ) {
            sender_contact.udp_key = KadUdpKey::new(key);
            sender_contact.udp_key_ip = Some(ip);
        }
        if existing.is_none() || response.receiver_verify_key_valid {
            if existing.is_some_and(|contact| {
                contact.udp_key != KadUdpKey::ZERO
                    && (sender_contact.udp_key == KadUdpKey::ZERO
                        || (contact.udp_key_ip == sender_contact.udp_key_ip
                            && contact.udp_key != sender_contact.udp_key))
            }) {
                return false;
            }
            let sender_key = sender_contact.udp_key;
            if rt.add_contact(sender_contact).is_err() {
                return false;
            }
            if response.receiver_verify_key_valid {
                rt.verify_contact(&res.sender_id, bc.ip);
            }
            self.inner.rpc.register_peer_identity(addr, res.sender_id);
            self.inner
                .rpc
                .register_peer_version_if_higher(addr, res.sender_version);
            if sender_key != KadUdpKey::ZERO {
                self.inner.rpc.register_peer_key(addr, sender_key.value());
            }
            emulebb_kad_net::diag_event::kad_event_bootstrap_contact_added(addr);
        }
        for entry in res.contacts {
            if !contact_endpoint_allowed(
                entry.ip_addr(),
                entry.udp_port,
                entry.version,
                filter.as_ref(),
            ) {
                continue;
            }
            let contact = Contact::new(
                entry.node_id,
                entry.ip_addr(),
                entry.udp_port,
                entry.tcp_port,
                entry.version,
            );
            let contact_addr = addr_from_contact(&contact);
            if add_referred_contact(&mut rt, &self.inner.rpc, contact) {
                // kad_event bootstrap milestone bootstrap_contact_added (§3.3).
                emulebb_kad_net::diag_event::kad_event_bootstrap_contact_added(contact_addr);
            }
        }
        debug!(
            "bootstrap response from {} - routing table now {} contacts",
            addr,
            rt.len()
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::{DhtConfig, DhtError, DhtNode};
    use emulebb_kad_net::{ObfuscationLayer, RpcWorkClass};
    use emulebb_kad_proto::{
        KadPacket, NodeId,
        constants::KADEMLIA_FIND_NODE,
        opcode,
        packet::{BootstrapRes, ContactEntry, Res as KadRes},
    };
    use emulebb_kad_routing::Contact;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn bootstrap_preserves_direct_receiver_key_proof_and_admits_only_valid_referrals() {
        let bind = (crate::test_bind_ip(), 0);
        let responder = UdpSocket::bind(bind).await.unwrap();
        let SocketAddr::V4(endpoint) = responder.local_addr().unwrap() else {
            unreachable!("Kad test uses IPv4");
        };
        let node = DhtNode::new(DhtConfig {
            bind_addr: Some(bind.into()),
            obfuscation_enabled: true,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        node.set_public_ip_for_udp_keys(Some("198.51.100.10".parse().unwrap()))
            .await;
        assert!(node.set_ip_filter(std::sync::Arc::new(|ip| ip.octets()[3] == 3)));
        let receive_loop = node.start();
        let responder_id = NodeId::from_bytes([0x33; 16]);
        let kept_id = NodeId::from_bytes([0x44; 16]);
        let referral = |id: u8, host: u8, port, version| ContactEntry {
            node_id: NodeId::from_bytes([id; 16]),
            ip: u32::from_be_bytes([192, 0, 2, host]),
            udp_port: port,
            tcp_port: 4662,
            version,
        };
        let mut existing = Contact::new(kept_id, "192.0.2.11".parse().unwrap(), 4672, 4662, 10);
        existing.verified = true;
        existing.mark_alive();
        node.add_contact(existing.clone()).await.unwrap();
        let generation = node.bootstrap_generation().unwrap();
        let seed = super::bootstrap_contact_from_endpoint(endpoint);
        let bootstrap = node.bootstrap_contact(&seed, RpcWorkClass::Interactive, &generation);
        let reply = async {
            let (request, target) = receive_kad_packet(&responder).await;
            assert!(matches!(request, KadPacket::BootstrapReq));
            let crypto = ObfuscationLayer::new(responder_id, 0x1020_3040, true);
            crypto.register_peer_key(target, node.verify_key_for_ip(*endpoint.ip()));
            let response = KadPacket::BootstrapRes(BootstrapRes {
                sender_id: responder_id,
                sender_tcp_port: 4662,
                sender_version: 10,
                contacts: vec![
                    referral(0x44, 12, 4680, 9),
                    referral(0x55, 5, 4672, 10),
                    referral(0x66, 3, 4672, 10),
                    referral(0x77, 7, 53, 5),
                    referral(0x88, 8, 4672, 1),
                ],
            })
            .encode()
            .unwrap();
            let encrypted = crypto.encrypt(target, opcode::BOOTSTRAP_RES, &response);
            assert_ne!(encrypted, response);
            responder.send_to(&encrypted, target).await.unwrap();
        };
        assert!(tokio::join!(bootstrap, reply).0);
        let contacts = node.routing_contacts().await;
        assert_eq!(contacts.len(), 3);
        let sender = contacts.iter().find(|c| c.id == responder_id).unwrap();
        assert!(sender.verified);
        assert_ne!(sender.udp_key, emulebb_kad_proto::KadUdpKey::ZERO);
        assert_eq!(sender.udp_key_ip, node.public_ip_for_udp_keys());
        let kept = contacts.iter().find(|c| c.id == kept_id).unwrap();
        assert_eq!(kept.ip, existing.ip);
        assert_eq!(kept.udp_port, existing.udp_port);
        assert_eq!(kept.last_seen, existing.last_seen);
        assert!(kept.verified);
        let learned = contacts.iter().find(|c| c.ip.octets()[3] == 5).unwrap();
        assert!(!learned.verified);
        receive_loop.abort();
    }

    #[tokio::test]
    async fn bootstrap_rejects_a_different_identity_for_a_known_seed() {
        let bind = (crate::test_bind_ip(), 0);
        let responder = UdpSocket::bind(bind).await.unwrap();
        let SocketAddr::V4(endpoint) = responder.local_addr().unwrap() else {
            unreachable!("Kad test uses IPv4");
        };
        let node = DhtNode::new(DhtConfig {
            bind_addr: Some(bind.into()),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let receive_loop = node.start();
        let mut seed = super::bootstrap_contact_from_endpoint(endpoint);
        seed.node_id = NodeId::from_bytes([0x11; 16]);
        let generation = node.bootstrap_generation().unwrap();
        let bootstrap = node.bootstrap_contact(&seed, RpcWorkClass::Interactive, &generation);
        let reply = async {
            let (_, target) = receive_kad_packet(&responder).await;
            let response = KadPacket::BootstrapRes(BootstrapRes {
                sender_id: NodeId::from_bytes([0x22; 16]),
                sender_tcp_port: 4662,
                sender_version: 10,
                contacts: Vec::new(),
            });
            responder
                .send_to(&response.encode().unwrap(), target)
                .await
                .unwrap();
        };
        assert!(!tokio::join!(bootstrap, reply).0);
        assert!(node.routing_contacts().await.is_empty());
        receive_loop.abort();
    }

    #[tokio::test]
    async fn bootstrap_rejects_older_or_moved_responders_for_a_warm_route() {
        let bind = (crate::test_bind_ip(), 0);
        let responder = UdpSocket::bind(bind).await.unwrap();
        let other_socket = UdpSocket::bind(bind).await.unwrap();
        let SocketAddr::V4(endpoint) = responder.local_addr().unwrap() else {
            unreachable!("Kad test uses IPv4");
        };
        let node = DhtNode::new(DhtConfig {
            bind_addr: Some(bind.into()),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let responder_id = NodeId::from_bytes([0x33; 16]);
        let existing = Contact::new(responder_id, *endpoint.ip(), endpoint.port(), 4662, 10);
        node.add_contact(existing.clone()).await.unwrap();
        let receive_loop = node.start();
        let generation = node.bootstrap_generation().unwrap();

        for (socket, version) in [(&responder, 9), (&other_socket, 10)] {
            let SocketAddr::V4(candidate) = socket.local_addr().unwrap() else {
                unreachable!("Kad test uses IPv4");
            };
            let seed = super::bootstrap_contact_from_endpoint(candidate);
            let bootstrap = node.bootstrap_contact(&seed, RpcWorkClass::Interactive, &generation);
            let reply = async {
                let (_, target) = receive_kad_packet(socket).await;
                let response = KadPacket::BootstrapRes(BootstrapRes {
                    sender_id: responder_id,
                    sender_tcp_port: 4690,
                    sender_version: version,
                    contacts: Vec::new(),
                });
                socket
                    .send_to(&response.encode().unwrap(), target)
                    .await
                    .unwrap();
            };
            assert!(!tokio::join!(bootstrap, reply).0);
        }
        let contacts = node.routing_contacts().await;
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].udp_port, existing.udp_port);
        assert_eq!(contacts[0].tcp_port, existing.tcp_port);
        assert_eq!(contacts[0].kad_version, existing.kad_version);
        assert_eq!(contacts[0].last_seen, existing.last_seen);
        receive_loop.abort();
    }

    #[test]
    fn bootstrap_sweep_keeps_pending_endpoints_across_reorder_and_replacement() {
        let mut sweep = super::BootstrapSweep::default();
        let mut round_ports = |ports: Vec<u16>| {
            let endpoints = ports
                .iter()
                .map(|port| format!("192.0.2.20:{port}"))
                .collect::<Vec<_>>()
                .join("\n");
            let round = sweep.plan_round(super::parse_nodes_text(&endpoints));
            for contact in &round {
                assert!(sweep.claim(super::endpoint_of(contact)));
            }
            round
                .iter()
                .map(|contact| contact.udp_port)
                .collect::<Vec<_>>()
        };
        let original: Vec<_> = (4600..4621).collect();
        assert_eq!(round_ports(original), (4600..4610).collect::<Vec<_>>());
        // Move 4610 before the old cursor and replace 4611 at the same count.
        let mut changed: Vec<_> = (4600..4621).filter(|port| *port != 4611).collect();
        changed.swap(0, 10);
        changed.insert(1, 4621);
        let expected: Vec<_> = (4610..4621).filter(|port| *port != 4611).collect();
        assert_eq!(round_ports(changed.clone()), expected);
        assert_eq!(round_ports(changed.clone()), vec![4621]);
        assert!(round_ports(changed.clone()).is_empty());
        changed.reverse();
        assert!(round_ports(changed.clone()).is_empty());
        changed.push(4622);
        assert_eq!(round_ports(changed), vec![4622]);
        assert!(round_ports(Vec::new()).is_empty());
        assert_eq!(round_ports(vec![4621]), vec![4621]);
    }

    async fn receive_kad_packet(socket: &UdpSocket) -> (KadPacket, SocketAddr) {
        let mut buffer = [0; 512];
        let (length, sender) =
            tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
                .await
                .expect("expected a Kad packet")
                .unwrap();
        (KadPacket::decode(&buffer[..length]).unwrap(), sender)
    }

    async fn answer_bootstrap_and_self_lookup(
        responder: &UdpSocket,
        responder_id: NodeId,
        local_id: NodeId,
    ) {
        let (packet, dht_addr) = receive_kad_packet(responder).await;
        assert!(matches!(packet, KadPacket::BootstrapReq));
        let response = KadPacket::BootstrapRes(BootstrapRes {
            sender_id: responder_id,
            sender_tcp_port: 4662,
            sender_version: 9,
            contacts: Vec::new(),
        });
        responder
            .send_to(&response.encode().unwrap(), dht_addr)
            .await
            .unwrap();

        let (packet, sender) = receive_kad_packet(responder).await;
        assert_eq!(sender, dht_addr);
        let KadPacket::Req(request) = packet else {
            panic!("bootstrap response must be followed by a node lookup");
        };
        assert_eq!(request.count, KADEMLIA_FIND_NODE);
        assert_eq!(request.target, local_id);
        assert_eq!(request.recipient_id, responder_id);
        let response = KadPacket::Res(KadRes {
            target: request.target,
            contacts: Vec::new(),
        });
        responder
            .send_to(&response.encode().unwrap(), dht_addr)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bootstrap_only_nodes_dat_learns_the_responder_after_a_wire_exchange() {
        let bind_addr = (crate::test_bind_ip(), 0);
        let responder = UdpSocket::bind(bind_addr).await.unwrap();
        let SocketAddr::V4(endpoint) = responder.local_addr().unwrap() else {
            unreachable!("Kad test uses IPv4");
        };
        let node_id = NodeId::from_bytes([0x11; 16]);
        let responder_id = NodeId::from_bytes([0x33; 16]);
        let node = DhtNode::new(DhtConfig {
            bind_addr: Some(bind_addr.into()),
            node_id,
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let receive_loop = node.start();

        let mut data = Vec::new();
        for word in [0u32, 3, 1, 1] {
            data.extend_from_slice(&word.to_le_bytes());
        }
        data.extend_from_slice(&[0x22; 16]);
        data.extend_from_slice(&u32::from(*endpoint.ip()).to_le_bytes());
        data.extend_from_slice(&endpoint.port().to_le_bytes());
        data.extend_from_slice(&4662u16.to_le_bytes());
        data.push(9);

        assert_eq!(node.import_nodes_dat(&data).await.unwrap(), 1);
        assert!(node.routing_contacts().await.is_empty());
        node.set_running(false);
        node.set_running(true);
        let round = node.bootstrap();
        let reply = answer_bootstrap_and_self_lookup(&responder, responder_id, node_id);
        let (result, ()) = tokio::join!(round, reply);
        result.unwrap();
        let contacts = node.routing_contacts().await;
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].id, responder_id);
        receive_loop.abort();
    }

    #[tokio::test]
    async fn pausing_bootstrap_discards_the_inflight_round_and_rearms_on_resume() {
        let bind_addr = (crate::test_bind_ip(), 0);
        let first = UdpSocket::bind(bind_addr).await.unwrap();
        let second = UdpSocket::bind(bind_addr).await.unwrap();
        let nodes_text = format!(
            "{}\n{}",
            first.local_addr().unwrap(),
            second.local_addr().unwrap()
        );
        let node = DhtNode::new(DhtConfig {
            bind_addr: Some(bind_addr.into()),
            nodes_text: Some(nodes_text),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let receive_loop = node.start();
        let round = tokio::spawn({
            let node = node.clone();
            async move { node.bootstrap().await }
        });
        assert!(matches!(
            receive_kad_packet(&first).await.0,
            KadPacket::BootstrapReq
        ));
        node.set_running(false);
        assert!(matches!(
            node.bootstrap().await,
            Err(DhtError::Net(emulebb_kad_net::NetError::KadStopped))
        ));
        node.set_running(true);
        assert!(matches!(
            round.await.unwrap(),
            Err(DhtError::Net(emulebb_kad_net::NetError::KadStopped))
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), second.readable())
                .await
                .is_err()
        );

        let resumed = tokio::spawn({
            let node = node.clone();
            async move { node.bootstrap().await }
        });
        assert!(matches!(
            receive_kad_packet(&first).await.0,
            KadPacket::BootstrapReq
        ));
        node.set_running(false);
        assert!(matches!(
            resumed.await.unwrap(),
            Err(DhtError::Net(emulebb_kad_net::NetError::KadStopped))
        ));
        receive_loop.abort();
    }

    #[tokio::test]
    async fn bootstrap_reaches_eleventh_candidate_and_looks_up_own_id() {
        let bind_addr = (crate::test_bind_ip(), 0);
        let mut silent = Vec::new();
        for _ in 0..10 {
            silent.push(UdpSocket::bind(bind_addr).await.unwrap());
        }
        let responder = UdpSocket::bind(bind_addr).await.unwrap();
        let nodes_text = silent
            .iter()
            .chain(std::iter::once(&responder))
            .map(|peer| peer.local_addr().unwrap().to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(bind_addr.into()),
            nodes_text: Some(nodes_text),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let receive_loop = dht.start();

        // Silent peers require only outbound datagrams and timeouts. Use real
        // time again before the round that depends on inbound socket readiness.
        tokio::time::pause();
        let first_round = dht.bootstrap().await;
        tokio::time::resume();
        assert!(matches!(first_round, Err(DhtError::BootstrapFailed)));
        for peer in &silent {
            let (packet, _) = receive_kad_packet(peer).await;
            assert!(matches!(packet, KadPacket::BootstrapReq));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), responder.readable())
                .await
                .is_err(),
            "the eleventh candidate must be reserved for the next round"
        );

        let responder_id = NodeId::from_bytes([0x42; 16]);
        let (second_round, ()) = tokio::join!(
            dht.bootstrap(),
            answer_bootstrap_and_self_lookup(&responder, responder_id, dht.own_id())
        );
        second_round.unwrap();
        assert!(matches!(
            dht.bootstrap().await,
            Err(DhtError::BootstrapSweepExhausted)
        ));
        receive_loop.abort();
    }

    #[tokio::test]
    async fn bootstrap_readiness_rearms_after_the_final_contact_expires() {
        let bind_addr = (crate::test_bind_ip(), 0);
        let responder = UdpSocket::bind(bind_addr).await.unwrap();
        let endpoint = responder.local_addr().unwrap();
        let SocketAddr::V4(endpoint) = endpoint else {
            panic!("test responder must be IPv4");
        };
        let node = DhtNode::new(DhtConfig {
            bind_addr: Some(bind_addr.into()),
            nodes_text: Some(endpoint.to_string()),
            bootstrap_min_routing_contacts: 1,
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let receiver = node.start();
        let peer_id = NodeId::from_bytes([0x42; 16]);
        let (first, ()) = tokio::join!(
            node.bootstrap(),
            answer_bootstrap_and_self_lookup(&responder, peer_id, node.own_id())
        );
        first.unwrap();
        assert!(node.is_bootstrapped());
        assert!(matches!(
            node.bootstrap().await,
            Err(DhtError::BootstrapSweepExhausted)
        ));

        {
            let mut table = node.inner.routing_table.lock().await;
            assert_eq!(node.routing_table_size(), 0);
            assert!(
                node.is_bootstrapped(),
                "lock contention is not loss of routes"
            );
            assert!(table.remove(&peer_id));
            let mut expired = Contact::new(peer_id, *endpoint.ip(), endpoint.port(), 4662, 9);
            expired.probe_type = 4;
            expired.expires_at = Some(std::time::SystemTime::UNIX_EPOCH);
            table.add_contact(expired).unwrap();
        }
        assert!(node.routing_small_timer_maintenance().await.is_empty());
        assert_eq!(node.routing_table_size(), 0);
        assert!(!node.is_bootstrapped());

        let (recovered, ()) = tokio::join!(
            node.bootstrap(),
            answer_bootstrap_and_self_lookup(&responder, peer_id, node.own_id())
        );
        recovered.unwrap();
        assert!(node.is_bootstrapped());
        receiver.abort();
    }

    async fn empty_node() -> DhtNode {
        DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn empty_table_has_no_hidden_seeds_but_explicit_endpoints_remain() {
        let empty = empty_node().await;
        assert!(empty.load_bootstrap_contacts().is_empty());
        let configured = DhtNode::new(DhtConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            nodes_text: Some("192.0.2.20:4672".into()),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let seeds = configured.load_bootstrap_contacts();
        assert_eq!(seeds.len(), 1);
        assert_eq!(
            seeds[0].ip,
            "192.0.2.20".parse::<std::net::Ipv4Addr>().unwrap()
        );
    }

    /// A node restored from `nodes.dat` (contacts already in the routing table,
    /// no configured `nodes_text`) must surface those contacts as bootstrap
    /// seeds, so the bootstrap self-lookup has live peers to probe. Regression
    /// guard for the dormant-bootstrap bug where a nodes.dat-only node never
    /// bootstrapped because seeds were only drawn from the configured list.
    #[tokio::test]
    async fn routing_table_contacts_are_offered_as_bootstrap_seeds() {
        let dht = empty_node().await;
        assert!(dht.routing_table_bootstrap_contacts().await.is_empty());

        let contact = Contact::new(
            NodeId::from_bytes([0x33; 16]),
            "203.0.113.10".parse().unwrap(),
            4672,
            4662,
            10,
        );
        dht.add_contact(contact).await.unwrap();

        let seeds = dht.routing_table_bootstrap_contacts().await;
        assert_eq!(seeds.len(), 1);
        assert_eq!(
            seeds[0].ip,
            "203.0.113.10".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(seeds[0].udp_port, 4672);
        assert_eq!(seeds[0].tcp_port, 4662);
        assert_eq!(seeds[0].version, 10);
    }
}
