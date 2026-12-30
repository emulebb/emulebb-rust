use super::{DhtNode, contact_helpers::addr_from_contact};
use crate::error::DhtError;
use crate::types::{FirewallCheckHelper, HelloPeerMetadata, parse_hello_peer_metadata};
use emulebb_kad_net::{KadReplyTarget, RpcWorkClass};
use emulebb_kad_proto::{HelloReq, KadPacket, KadUdpKey, NodeId, Tag};
use emulebb_kad_routing::{
    Contact, RoutingError, RoutingSplitDeniedReason, RoutingSubnetLimitScope,
};
use std::net::{IpAddr, SocketAddr};
use tracing::{debug, warn};

pub(super) mod watch;

/// Process-local evidence from the current Kad routing maintenance owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoutingProbeHealth {
    /// True only while grading of dispatched probes is suspended.
    pub paused: bool,
    /// Expired contacts still awaiting bounded revalidation.
    pub held_contacts: usize,
    /// Number of broad-silence transitions since startup of this DHT.
    pub pauses: u64,
    /// Recovery datagrams actually sent while grading was paused.
    pub probes_while_paused: u64,
}

/// Routing-table mutation produced while processing a Kad HELLO packet.
#[derive(Debug)]
pub enum HelloRoutingMutation {
    /// A previously unknown node ID was admitted to the routing table.
    Inserted,
    /// An existing node ID was refreshed with the HELLO contact data.
    Updated,
    /// The HELLO was valid but current routing policy intentionally made no change.
    Unchanged(HelloRoutingUnchangedReason),
    /// Routing admission rejected the contact.
    Rejected(RoutingError),
}

impl HelloRoutingMutation {
    /// Whether stock HELLO handling should treat this as added-or-updated.
    #[must_use]
    pub const fn added_or_updated(&self) -> bool {
        matches!(self, Self::Inserted | Self::Updated)
    }
}

/// Why valid HELLO metadata did not mutate the routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloRoutingUnchangedReason {
    /// Kad routing remains IPv4-only.
    NonIpv4Source,
    /// Stock excludes UDP-firewalled peers from routing admission.
    UdpFirewalled,
    /// The UDP key binding changed while this packet was queued.
    StaleKeyBinding,
}

/// Parsed HELLO metadata and its independent routing-table outcome.
#[derive(Debug)]
pub struct HelloRoutingOutcome {
    pub metadata: HelloPeerMetadata,
    pub mutation: HelloRoutingMutation,
    pub contact_verified: bool,
}

impl HelloRoutingOutcome {
    /// Whether the HELLO inserted or refreshed a routing contact.
    #[must_use]
    pub const fn added_or_updated(&self) -> bool {
        self.mutation.added_or_updated()
    }
}

impl DhtNode {
    /// Snapshot currently known contacts.
    pub async fn routing_contacts(&self) -> Vec<Contact> {
        self.inner.routing_table.lock().await.all_contacts()
    }

    /// Parse a `nodes.dat` payload and upsert its contacts into the routing
    /// table, or replace the transient edition-1 bootstrap hints.
    pub async fn import_nodes_dat(&self, data: &[u8]) -> Result<usize, DhtError> {
        if let Some(nodes) =
            crate::bootstrap::parse_bootstrap_only_nodes_dat(data, self.inner.own_id)?
        {
            let accepted = nodes.endpoints().len();
            if accepted != 0 {
                self.set_bootstrap_only_nodes(nodes);
            }
            return Ok(accepted);
        }
        let contacts = crate::bootstrap::parse_nodes_dat(data)?;
        let mut added = 0usize;
        for bc in contacts {
            let mut contact = Contact::new(bc.node_id, bc.ip, bc.udp_port, bc.tcp_port, bc.version);
            contact.udp_key = bc.udp_key;
            contact.udp_key_ip = bc.udp_key_ip;
            contact.verified = bc.verified;
            if self.add_contact(contact).await.is_ok() {
                added += 1;
            }
        }
        Ok(added)
    }

    /// Encode the stock shutdown routing sample (`nodes.dat` v2, at most 200
    /// keyspace-spread contacts). Receiver keys learned after a contact's last
    /// routing-table refresh are folded in and bound to our current public IP.
    pub async fn encode_nodes_dat_snapshot(&self) -> Result<Vec<u8>, DhtError> {
        const STOCK_SHUTDOWN_CONTACT_LIMIT: usize = 200;

        let public_ip = self.public_ip_for_udp_keys();
        let contacts = self
            .bootstrap_contacts(STOCK_SHUTDOWN_CONTACT_LIMIT)
            .await
            .into_iter()
            .map(|contact| {
                let addr = addr_from_contact(&contact);
                let learned_key = public_ip.and_then(|binding| {
                    self.known_peer_key(addr)
                        .map(|udp_key| (udp_key, Some(binding)))
                });
                let (udp_key, udp_key_ip) =
                    learned_key.unwrap_or((contact.udp_key, contact.udp_key_ip));
                crate::bootstrap::BootstrapContact {
                    node_id: contact.id,
                    ip: contact.ip,
                    udp_port: contact.udp_port,
                    tcp_port: contact.tcp_port,
                    version: contact.kad_version,
                    udp_key,
                    udp_key_ip,
                    verified: contact.verified,
                }
            })
            .collect::<Vec<_>>();
        crate::bootstrap::encode_nodes_dat(&contacts)
    }

    async fn add_contact_with_mutation(
        &self,
        contact: Contact,
        observed_hello_addr: Option<SocketAddr>,
    ) -> Result<(HelloRoutingMutation, bool), RoutingError> {
        let mut contact = contact;
        let addr = addr_from_contact(&contact);
        // A stale seed can refer to our actual socket under a different ID.
        // A sibling behind the same NAT can legitimately share just the IP.
        if contact.id == self.own_id() || self.inner.rpc.bound_endpoint() == Some(addr) {
            return Err(RoutingError::SelfContact);
        }
        if observed_hello_addr.is_none()
            && contact.udp_key == KadUdpKey::ZERO
            && let Some(known_udp_key) = self.known_peer_key(addr)
            && let Some(public_ip) = self.public_ip_for_udp_keys()
        {
            contact.udp_key = known_udp_key;
            contact.udp_key_ip = Some(public_ip);
        }
        let contact_id = contact.id;
        let contact_ip = contact.ip;
        let contact_udp_port = contact.udp_port;
        let mut routing_table = self.inner.routing_table.lock().await;
        let existing = routing_table.get(&contact_id);
        if observed_hello_addr.is_some()
            && existing.is_some_and(|stored| {
                self.udp_key_matches_public_ip(stored.udp_key, stored.udp_key_ip)
                    && stored.udp_key != contact.udp_key
            })
        {
            return Err(RoutingError::SenderKeyMismatch);
        }
        let contact_existed = existing.is_some();
        match routing_table.add_contact(contact) {
            Ok(()) => {
                let mutation = if contact_existed {
                    HelloRoutingMutation::Updated
                } else {
                    HelloRoutingMutation::Inserted
                };
                let admitted = routing_table.get(&contact_id).expect("contact admitted");
                for addr in
                    std::iter::once(addr).chain(observed_hello_addr.filter(|&peer| peer != addr))
                {
                    self.inner.rpc.register_peer_identity(addr, admitted.id);
                    self.inner
                        .rpc
                        .register_peer_version(addr, admitted.kad_version);
                }
                if self.udp_key_matches_public_ip(admitted.udp_key, admitted.udp_key_ip) {
                    self.inner
                        .rpc
                        .register_peer_key(addr, admitted.udp_key.value());
                }
                Ok((mutation, admitted.verified))
            }
            Err(error) => {
                log_routing_rejection(&error, contact_id, contact_ip, contact_udp_port);
                Err(error)
            }
        }
    }

    /// Upsert a single contact into the routing table.
    pub async fn add_contact(&self, contact: Contact) -> Result<(), DhtError> {
        self.add_contact_with_mutation(contact, None)
            .await
            .map(|_| ())
            .map_err(DhtError::from)
    }

    /// Copy bounded counters without reading the routing table or waiting for I/O.
    #[must_use]
    pub fn routing_probe_health(&self) -> RoutingProbeHealth {
        self.probe_watch().health()
    }

    // When both locks are needed take the routing table first. Never hold
    // the watch over I/O or acquire the table from its snapshot path.
    fn probe_watch(&self) -> std::sync::MutexGuard<'_, watch::ProbeWatch> {
        self.inner
            .probe_watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Run one oracle small-timer routing-maintenance sweep over the table:
    /// seed expiry windows, drop dead+expired contacts, and return the per-leaf
    /// lowest-quality expired contacts to HELLO-probe (oracle
    /// `CRoutingZone::OnSmallTimer`). Removals are applied inside the lock.
    pub async fn routing_small_timer_maintenance(
        &self,
    ) -> Vec<emulebb_kad_routing::ProbeCandidate> {
        let mut table = self.inner.routing_table.lock().await;
        if self
            .inner
            .persistence_sealed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Vec::new();
        }
        let probes = self.probe_watch().sweep(
            &mut table,
            self.inner.rpc.udp_probe_epoch(),
            self.inner.rpc.last_matched_reply(),
            tokio::time::Instant::now(),
            std::time::SystemTime::now(),
        );
        // Check under the routing lock. The nonblocking size accessor also
        // reports zero during contention and cannot establish a lost route.
        if table.is_empty()
            && self
                .inner
                .bootstrapped
                .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.bootstrap_sweep().restart();
        }
        probes
    }

    /// Take the next due big-timer random `FindNode` target: the first leaf
    /// zone passing the oracle fill gate (`CRoutingZone::OnBigTimer` ->
    /// `RandomLookup`) whose per-zone hourly big timer has elapsed; that leaf
    /// is re-armed. Used by the maintenance loop to keep buckets populated
    /// without hammering one zone or starving the others.
    pub async fn routing_take_due_random_lookup_target(&self) -> Option<NodeId> {
        use rand::RngExt;
        let mut table = self.inner.routing_table.lock().await;
        // Create the (non-Send) RNG only after the await so it is never held
        // across a suspension point.
        let mut rng = rand::rng();
        let mut next = || rng.random::<u8>();
        table.take_due_random_lookup_target(std::time::SystemTime::now(), &mut next)
    }

    /// Merge sparse sibling leaf zones back into their parent (oracle
    /// `CRoutingZone::Consolidate`, run on the 45-minute consolidate timer) so
    /// the routing tree stays compact as contacts churn out. Returns the number
    /// of zones merged.
    pub async fn routing_consolidate(&self) -> u32 {
        self.inner.routing_table.lock().await.consolidate()
    }

    /// Revalidate a queued ID against the current small-timer expiry window.
    pub async fn routing_probe_contact(&self, id: &NodeId) -> Option<Contact> {
        let table = self.inner.routing_table.lock().await;
        let contact = table.get(id)?;
        if self
            .inner
            .persistence_sealed
            .load(std::sync::atomic::Ordering::Acquire)
            || !self
                .probe_watch()
                .eligible(contact, self.inner.rpc.udp_probe_epoch())
            || !contact.is_expired_at(std::time::SystemTime::now())
        {
            return None;
        }
        Some(contact.clone())
    }

    fn probe_still_due(&self, probe: &Contact, epoch: u64) -> bool {
        // WHY: A HELLO or port change can invalidate the target during pacing.
        // A busy table defers this probe without grading it or blocking UDP.
        let Ok(table) = self.inner.routing_table.try_lock() else {
            return false;
        };
        table.get(&probe.id).is_some_and(|current| {
            watch::Stamp::from(current) == watch::Stamp::from(probe)
                && current.is_expired_at(std::time::SystemTime::now())
                && self.probe_watch().eligible(current, epoch)
        })
    }

    /// Send the maintenance HELLO for a freshly revalidated contact. Only a
    /// dispatched probe can start the two-minute wait for a reply.
    pub async fn send_routing_probe(
        &self,
        probe: &Contact,
        hello: HelloReq,
    ) -> Result<(), DhtError> {
        // WHY: Local rejection or cancellation tells us nothing about the peer.
        // Keep the routing lock out of pacing and UDP I/O, then let a racing
        // HELLO refresh or endpoint replacement win over this older probe.
        let epoch = self.inner.rpc.udp_probe_epoch();
        // Revalidate at dispatch, after both the class and destination pacers.
        let current = || {
            self.is_running()
                && self.inner.rpc.udp_probe_epoch() == epoch
                && !self
                    .inner
                    .persistence_sealed
                    .load(std::sync::atomic::Ordering::Acquire)
                && crate::traversal::contact_endpoint_allowed(
                    probe.ip,
                    probe.udp_port,
                    probe.kad_version,
                    self.ip_filter().as_ref(),
                )
                && self.probe_still_due(probe, epoch)
        };
        self.inner
            .rpc
            .send_with_class_when(
                addr_from_contact(probe),
                &KadPacket::HelloReq(hello),
                RpcWorkClass::Maintenance,
                &current,
            )
            .await?;
        self.record_sent_probe(probe, epoch, tokio::time::Instant::now())
            .await;
        Ok(())
    }

    async fn record_sent_probe(&self, probe: &Contact, epoch: u64, sent: tokio::time::Instant) {
        let mut table = self.inner.routing_table.lock().await;
        if self.inner.rpc.kad_enabled()
            && epoch == self.inner.rpc.udp_probe_epoch()
            && let Some(current) = table.get(&probe.id)
            && watch::Stamp::from(current) == watch::Stamp::from(probe)
            && current.is_expired_at(std::time::SystemTime::now())
        {
            self.probe_watch().sent(&mut table, probe, epoch, sent);
        }
    }

    /// Advance a contact's `CheckingType` staleness counter after a maintenance
    /// HELLO probe was sent to it (oracle `CContact::CheckingType`). Returns the
    /// new counter value, or `None` if the contact is gone.
    pub async fn routing_advance_checking_type(&self, id: &NodeId) -> Option<u8> {
        self.inner.routing_table.lock().await.checking_type(id)
    }

    /// Mark a routing contact as IP-verified (three-way handshake / legacy
    /// challenge completed). Mirrors `CRoutingZone::VerifyContact`: the contact
    /// must exist with a matching IP. Returns whether a contact was verified.
    pub async fn verify_contact(&self, id: &NodeId, ip: std::net::Ipv4Addr) -> bool {
        self.inner.routing_table.lock().await.verify_contact(id, ip)
    }

    /// Return the closest known contacts to the target.
    pub async fn closest_contacts(&self, target: &NodeId, limit: usize) -> Vec<Contact> {
        self.inner
            .routing_table
            .lock()
            .await
            .closest_non_dead(target, limit)
    }

    /// Keyspace-spread contact sample for the `KADEMLIA2_BOOTSTRAP_RES`
    /// responder, capped at `limit` (oracle `GetBootstrapContacts(20)`). Unlike
    /// [`closest_contacts`](Self::closest_contacts), this spans the top of the
    /// routing tree so a bootstrapping node receives a keyspace spread rather
    /// than a cluster near our own ID.
    pub async fn bootstrap_contacts(&self, limit: usize) -> Vec<Contact> {
        use rand::RngExt;
        let table = self.inner.routing_table.lock().await;
        // Create the (non-Send) RNG only after the await so it is never held
        // across a suspension point.
        let mut rng = rand::rng();
        let mut next_bit = || rng.random::<bool>();
        table.bootstrap_contacts(limit, &mut next_bit)
    }

    /// Return the closest IP-verified contacts whose maintained probe grade is
    /// at most `max_type` (oracle `GetClosestTo(uMaxType, ...)`). Used by the
    /// `KADEMLIA2_REQ` responder.
    pub async fn closest_contacts_max_type(
        &self,
        target: &NodeId,
        limit: usize,
        max_type: u8,
    ) -> Vec<Contact> {
        self.inner
            .routing_table
            .lock()
            .await
            .get_closest_max_type(target, limit, max_type)
    }

    /// Select up to `limit` contacts suitable as Kad UDP firewall-check helpers.
    ///
    /// Mirrors `CUDPFirewallTester::QueryNextClient`: only contacts that support
    /// the UDP firewall check (Kad version > 5, i.e. `>= 6`) and are not
    /// themselves UDP firewalled qualify, and we never test ourselves. We also
    /// require a usable UDP and eD2k TCP port. Returned newest-first so a fresh
    /// lookup's contacts are preferred, matching the oracle's `AddHead` ordering.
    pub async fn firewall_check_helpers(&self, limit: usize) -> Vec<FirewallCheckHelper> {
        self.firewall_check_helpers_matching(limit, |contact| contact.kad_version >= 6)
            .await
    }

    /// Select modern helpers with a live receiver key for the current address.
    pub async fn tcp_firewall_check_helpers(&self, limit: usize) -> Vec<FirewallCheckHelper> {
        if !self.inner.config.obfuscation_enabled || self.public_ip_for_udp_keys().is_none() {
            return Vec::new();
        }
        // WHY: after a public IP change the contacts survive their receiver
        // keys. Filter before the cap so newer unkeyed peers cannot hide a
        // usable helper or turn a silently discarded probe into a closed vote.
        self.firewall_check_helpers_matching(limit, |contact| {
            contact.kad_version >= 7
                && self
                    .known_peer_key(addr_from_contact(contact))
                    .is_some_and(|key| key != KadUdpKey::ZERO)
        })
        .await
    }

    async fn firewall_check_helpers_matching(
        &self,
        limit: usize,
        eligible: impl Fn(&Contact) -> bool,
    ) -> Vec<FirewallCheckHelper> {
        if limit == 0 {
            return Vec::new();
        }
        let own_id = self.own_id();
        // The Kad socket is IPv4-only; capture the bound IPv4 to skip ourselves.
        let local_ip = self
            .bind_addr()
            .ok()
            .and_then(|addr| addr.ip().to_string().parse::<std::net::Ipv4Addr>().ok());
        let mut contacts = self.inner.routing_table.lock().await.all_contacts();
        // Newest contacts first (oracle prepends fresh candidates).
        contacts.sort_by_key(|contact| std::cmp::Reverse(contact.created_at));
        contacts
            .into_iter()
            .filter(|contact| {
                !contact.is_dead()
                    && !contact.udp_firewalled
                    && contact.udp_port != 0
                    && contact.tcp_port != 0
                    && contact.id != own_id
                    && local_ip != Some(contact.ip)
                    && eligible(contact)
            })
            .take(limit)
            .map(|contact| FirewallCheckHelper {
                id: contact.id,
                ip: contact.ip,
                udp_port: contact.udp_port,
                tcp_port: contact.tcp_port,
                kad_version: contact.kad_version,
            })
            .collect()
    }

    /// Parse HELLO metadata and report its routing-table mutation independently.
    pub async fn add_contact_from_hello(
        &self,
        datagram: KadReplyTarget,
        node_id: NodeId,
        tcp_port: u16,
        version: u8,
        tags: &[Tag],
        receiver_verify_key_valid: bool,
    ) -> HelloRoutingOutcome {
        let from = datagram.addr();
        let mut metadata = parse_hello_peer_metadata(tags);
        if version < 8 {
            metadata.requests_hello_res_ack = false;
        }

        let IpAddr::V4(ip) = from.ip() else {
            return HelloRoutingOutcome {
                metadata,
                contact_verified: false,
                mutation: HelloRoutingMutation::Unchanged(
                    HelloRoutingUnchangedReason::NonIpv4Source,
                ),
            };
        };

        // Oracle AddContact_KADEMLIA2 (KademliaUDPListener.cpp:510-511): do not
        // add (or update) UDP-firewalled sources to the routing table — they
        // cannot serve as reachable Kad contacts. Still return the parsed
        // metadata so the caller's handshake logic can run.
        if metadata.udp_firewalled {
            debug!(
                target: "kad_routing",
                %node_id,
                contact_ip = %ip,
                "skipping UDP-firewalled Kad contact from HELLO"
            );
            return HelloRoutingOutcome {
                metadata,
                contact_verified: false,
                mutation: HelloRoutingMutation::Unchanged(
                    HelloRoutingUnchangedReason::UdpFirewalled,
                ),
            };
        }
        let mut contact = Contact::new(
            node_id,
            ip,
            metadata.hello_source_udp_port.unwrap_or(from.port()),
            tcp_port,
            version,
        );
        contact.hello_source_udp_port = metadata.hello_source_udp_port;
        contact.udp_firewalled = metadata.udp_firewalled;
        contact.tcp_firewalled = metadata.tcp_firewalled;
        contact.requests_hello_res_ack = metadata.requests_hello_res_ack;
        contact.received_hello_packet = true;
        // Keep the packet epoch, public address, routing update and key publication
        // on the same binding, even when the HELLO waited for the routing lock.
        let _binding = self.inner.key_binding_gate.lock().await;
        if !self.inner.rpc.datagram_key_epoch_matches(datagram) {
            return HelloRoutingOutcome {
                metadata,
                contact_verified: false,
                mutation: HelloRoutingMutation::Unchanged(
                    HelloRoutingUnchangedReason::StaleKeyBinding,
                ),
            };
        }
        contact.verified = receiver_verify_key_valid;
        if let Some(public_ip) = self.public_ip_for_udp_keys()
            && let Some(key) = datagram.receiver_key()
        {
            contact.udp_key = KadUdpKey::new(key);
            contact.udp_key_ip = Some(public_ip);
        }

        let (mutation, contact_verified) =
            match self.add_contact_with_mutation(contact, Some(from)).await {
                Ok(outcome) => outcome,
                Err(error) => (HelloRoutingMutation::Rejected(error), false),
            };
        HelloRoutingOutcome {
            metadata,
            mutation,
            contact_verified,
        }
    }
}

fn log_routing_rejection(
    error: &RoutingError,
    contact_id: NodeId,
    contact_ip: std::net::Ipv4Addr,
    contact_udp_port: u16,
) {
    match error {
        RoutingError::Sealed
        | RoutingError::SelfContact
        | RoutingError::SenderKeyMismatch
        | RoutingError::HelloVersionRegression
        | RoutingError::LegacyHelloChanged => {}
        RoutingError::SubnetLimitExceeded { prefix, scope } => {
            log_subnet_limit_rejection(contact_id, contact_ip, contact_udp_port, *prefix, scope);
        }
        RoutingError::SplitDenied { reason } => {
            log_split_denied_rejection(contact_id, contact_ip, contact_udp_port, reason);
        }
        RoutingError::IpLimitExceeded { .. } => {
            log_ip_limit_rejection(contact_id, contact_ip, contact_udp_port);
        }
        RoutingError::TableFull { max } => {
            log_table_full_rejection(contact_id, contact_ip, contact_udp_port, *max);
        }
    }
}

fn log_subnet_limit_rejection(
    contact_id: NodeId,
    contact_ip: std::net::Ipv4Addr,
    contact_udp_port: u16,
    prefix: u8,
    scope: &RoutingSubnetLimitScope,
) {
    warn!(
        target: "kad_routing",
        contact_id = %contact_id,
        contact_ip = %contact_ip,
        contact_udp_port,
        prefix,
        scope = routing_subnet_scope_label(scope),
        "routing contact rejected by subnet limit"
    );
}

fn log_split_denied_rejection(
    contact_id: NodeId,
    contact_ip: std::net::Ipv4Addr,
    contact_udp_port: u16,
    reason: &RoutingSplitDeniedReason,
) {
    warn!(
        target: "kad_routing",
        contact_id = %contact_id,
        contact_ip = %contact_ip,
        contact_udp_port,
        reason = routing_split_denied_reason_label(reason),
        "routing leaf split denied while inserting contact"
    );
}

fn log_ip_limit_rejection(
    contact_id: NodeId,
    contact_ip: std::net::Ipv4Addr,
    contact_udp_port: u16,
) {
    debug!(
        target: "kad_routing",
        contact_id = %contact_id,
        contact_ip = %contact_ip,
        contact_udp_port,
        "routing contact rejected by duplicate IP limit"
    );
}

fn log_table_full_rejection(
    contact_id: NodeId,
    contact_ip: std::net::Ipv4Addr,
    contact_udp_port: u16,
    max: usize,
) {
    warn!(
        target: "kad_routing",
        contact_id = %contact_id,
        contact_ip = %contact_ip,
        contact_udp_port,
        max,
        "routing table rejected contact because the destination bin is full"
    );
}

fn routing_subnet_scope_label(scope: &RoutingSubnetLimitScope) -> &'static str {
    match scope {
        RoutingSubnetLimitScope::Global => "global",
        RoutingSubnetLimitScope::BinLocal => "bin_local",
    }
}

fn routing_split_denied_reason_label(reason: &RoutingSplitDeniedReason) -> &'static str {
    match reason {
        RoutingSplitDeniedReason::DepthLimit => "depth_limit",
        RoutingSplitDeniedReason::MaxTableSize => "max_table_size",
        RoutingSplitDeniedReason::ZoneIndexCap => "zone_index_cap",
    }
}

#[cfg(test)]
mod probe_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DhtConfig;
    use crate::bootstrap::{BootstrapContact, encode_nodes_dat};
    use emulebb_kad_proto::{Tag, TagValue, tag_name};

    #[tokio::test]
    async fn hello_contact_uses_advertised_source_udp_port_and_metadata() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let node_id = NodeId::from_bytes([0x42; 16]);

        let outcome = dht
            .add_contact_from_hello(
                KadReplyTarget::plaintext("198.51.100.22:41002".parse().unwrap()),
                node_id,
                41001,
                10,
                &[
                    Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(42002)),
                    Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x06)),
                ],
                true,
            )
            .await;

        assert!(matches!(outcome.mutation, HelloRoutingMutation::Inserted));
        assert!(outcome.added_or_updated());
        assert!(outcome.contact_verified);
        assert_eq!(outcome.metadata.hello_source_udp_port, Some(42002));
        assert!(!outcome.metadata.udp_firewalled);
        assert!(outcome.metadata.tcp_firewalled);
        assert!(outcome.metadata.requests_hello_res_ack);
        let contact = dht.routing_contacts().await.pop().unwrap();
        assert_eq!(contact.id, node_id);
        assert_eq!(contact.udp_port, 42002);
        assert_eq!(contact.tcp_port, 41001);
        assert_eq!(contact.hello_source_udp_port, Some(42002));
        assert!(contact.received_hello_packet);
        assert!(!contact.udp_firewalled);
        assert!(contact.tcp_firewalled);
        assert!(contact.requests_hello_res_ack);
        assert!(contact.verified);
    }

    #[tokio::test]
    async fn hello_skips_udp_firewalled_contact_but_returns_metadata() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();

        // KADMISCOPTIONS bit0 set => UDP firewalled.
        let outcome = dht
            .add_contact_from_hello(
                KadReplyTarget::plaintext("198.51.100.30:42030".parse().unwrap()),
                NodeId::from_bytes([0x55; 16]),
                42031,
                8,
                &[Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x01))],
                true,
            )
            .await;

        assert!(outcome.metadata.udp_firewalled);
        assert!(matches!(
            outcome.mutation,
            HelloRoutingMutation::Unchanged(HelloRoutingUnchangedReason::UdpFirewalled)
        ));
        assert!(!outcome.added_or_updated());
        // The firewalled peer must NOT be added to the routing table.
        assert!(dht.routing_contacts().await.is_empty());
    }

    #[tokio::test]
    async fn hello_existing_contact_reports_updated() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let node_id = NodeId::from_bytes([0x56; 16]);
        let from = KadReplyTarget::plaintext("198.51.100.31:42031".parse().unwrap());

        let inserted = dht
            .add_contact_from_hello(from, node_id, 42032, 8, &[], true)
            .await;
        assert!(matches!(inserted.mutation, HelloRoutingMutation::Inserted));
        assert_eq!(dht.routing_advance_checking_type(&node_id).await, Some(3));

        let updated = dht
            .add_contact_from_hello(from, node_id, 43032, 9, &[], false)
            .await;
        assert!(matches!(updated.mutation, HelloRoutingMutation::Updated));
        assert!(updated.added_or_updated());
        assert!(updated.contact_verified);
        let contact = dht.routing_contacts().await.pop().unwrap();
        assert_eq!(contact.tcp_port, 43032);
        assert_eq!(contact.kad_version, 9);
        assert_eq!(contact.probe_type, 2);
        assert!(contact.verified);
    }

    #[tokio::test]
    async fn hello_routing_rejection_is_typed() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let from = KadReplyTarget::plaintext("198.51.100.32:42032".parse().unwrap());
        dht.add_contact_from_hello(from, NodeId::from_bytes([0x57; 16]), 42033, 8, &[], false)
            .await;

        let rejected = dht
            .add_contact_from_hello(from, NodeId::from_bytes([0x58; 16]), 42034, 8, &[], true)
            .await;
        assert!(matches!(
            rejected.mutation,
            HelloRoutingMutation::Rejected(RoutingError::IpLimitExceeded { .. })
        ));
        assert!(!rejected.added_or_updated());
        assert!(!rejected.contact_verified);
    }

    #[tokio::test]
    async fn hello_admission_uses_current_datagram_key_and_preserves_rejected_state() {
        use emulebb_kad_net::ObfuscationLayer;
        use emulebb_kad_proto::{HelloReq, KadPacket, constants::opcode};
        use std::time::Duration;
        use tokio::net::UdpSocket;

        let bind = SocketAddr::from((crate::test_bind_ip(), 0));
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(bind),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        dht.set_public_ip_for_udp_keys(Some(crate::test_bind_ip()))
            .await;
        let peer = UdpSocket::bind(bind).await.unwrap();
        let from = peer.local_addr().unwrap();
        let target = dht.bind_addr().unwrap();
        let id = NodeId::from_bytes([0x91; 16]);
        let accepted = ObfuscationLayer::new(id, 0x1234_5678, true);
        let mismatched = ObfuscationLayer::new(id, 0x8765_4321, true);
        for crypto in [&accepted, &mismatched] {
            crypto.register_peer_key(target, dht.verify_key_for_ip(crate::test_bind_ip()));
        }
        let mut packets = dht.subscribe_packets();
        let receive_loop = dht.start();
        let accepted_key = accepted.verify_key_for_ip(crate::test_bind_ip());

        for (version, return_port, crypto, rejected_key) in [
            (9, 4665, Some(&accepted), false),
            (10, 4666, None, true),
            (10, 4666, Some(&mismatched), true),
            (8, 4666, Some(&accepted), false),
            (10, 4666, Some(&accepted), false),
        ] {
            let plain = KadPacket::HelloReq(HelloReq {
                node_id: id,
                tcp_port: 4662,
                version,
                tags: vec![Tag::new_short(
                    tag_name::SOURCEUPORT,
                    TagValue::U16(return_port),
                )],
            })
            .encode()
            .unwrap();
            let bytes = match crypto {
                Some(crypto) => crypto.encrypt(target, opcode::HELLO_REQ, &plain),
                None => plain,
            };
            peer.send_to(&bytes, target).await.unwrap();
            let received = tokio::time::timeout(Duration::from_secs(2), packets.recv())
                .await
                .unwrap()
                .unwrap();
            let KadPacket::HelloReq(hello) = &received.packet else {
                panic!("expected HELLO_REQ");
            };
            let result = dht
                .add_contact_from_hello(
                    received.reply_target(),
                    hello.node_id,
                    hello.tcp_port,
                    hello.version,
                    &hello.tags,
                    received.receiver_verify_key_valid,
                )
                .await;
            if rejected_key {
                assert!(matches!(
                    result.mutation,
                    HelloRoutingMutation::Rejected(RoutingError::SenderKeyMismatch)
                ));
            } else if version == 8 {
                assert!(matches!(
                    result.mutation,
                    HelloRoutingMutation::Rejected(RoutingError::HelloVersionRegression)
                ));
            } else {
                assert!(result.added_or_updated());
            }
            let contact = dht.routing_contacts().await.pop().unwrap();
            let updated = version == 10 && !rejected_key;
            assert_eq!(contact.udp_port, if updated { 4666 } else { 4665 });
            assert_eq!(contact.kad_version, if updated { 10 } else { 9 });
            assert_eq!(dht.known_peer_key(from), Some(KadUdpKey::new(accepted_key)));
        }
        receive_loop.abort();
    }

    #[tokio::test]
    async fn hello_non_ipv4_source_is_unchanged() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();

        let outcome = dht
            .add_contact_from_hello(
                KadReplyTarget::plaintext("[2001:db8::1]:42035".parse().unwrap()),
                NodeId::from_bytes([0x59; 16]),
                42036,
                8,
                &[],
                false,
            )
            .await;
        assert!(matches!(
            outcome.mutation,
            HelloRoutingMutation::Unchanged(HelloRoutingUnchangedReason::NonIpv4Source)
        ));
        assert!(!outcome.added_or_updated());
        assert!(dht.routing_contacts().await.is_empty());
    }

    #[tokio::test]
    async fn verify_contact_flips_verified_only_on_matching_ip() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let node_id = NodeId::from_bytes([0x77; 16]);
        let contact = Contact::new(node_id, "203.0.113.7".parse().unwrap(), 42007, 42008, 8);
        dht.add_contact(contact).await.unwrap();

        // Mismatched IP (spoofed) must not verify.
        assert!(
            !dht.verify_contact(&node_id, "198.51.100.9".parse().unwrap())
                .await
        );
        assert!(!dht.routing_contacts().await[0].verified);

        // Matching IP completes the handshake.
        assert!(
            dht.verify_contact(&node_id, "203.0.113.7".parse().unwrap())
                .await
        );
        assert!(dht.routing_contacts().await[0].verified);
    }

    #[tokio::test]
    async fn firewall_check_helpers_filter_to_supported_open_contacts() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();

        // Eligible: kad v6, open, real ports.
        let mut good = Contact::new(
            NodeId::from_bytes([0x11; 16]),
            "198.51.100.10".parse().unwrap(),
            42010,
            42011,
            6,
        );
        good.udp_firewalled = false;
        dht.add_contact(good).await.unwrap();

        // Ineligible: kad version too low.
        let old = Contact::new(
            NodeId::from_bytes([0x22; 16]),
            "203.0.113.11".parse().unwrap(),
            42020,
            42021,
            5,
        );
        dht.add_contact(old).await.unwrap();

        // Ineligible: peer is itself UDP firewalled.
        let mut fw = Contact::new(
            NodeId::from_bytes([0x33; 16]),
            "192.0.2.12".parse().unwrap(),
            42030,
            42031,
            8,
        );
        fw.udp_firewalled = true;
        dht.add_contact(fw).await.unwrap();

        // Ineligible: no eD2k TCP port advertised.
        let no_tcp = Contact::new(
            NodeId::from_bytes([0x44; 16]),
            "198.18.0.13".parse().unwrap(),
            42040,
            0,
            8,
        );
        dht.add_contact(no_tcp).await.unwrap();

        let helpers = dht.firewall_check_helpers(8).await;
        assert_eq!(helpers.len(), 1);
        assert_eq!(
            helpers[0].ip,
            "198.51.100.10".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(helpers[0].tcp_port, 42011);

        assert!(dht.firewall_check_helpers(0).await.is_empty());
        assert!(dht.tcp_firewall_check_helpers(1).await.is_empty());
        let mut modern = Contact::new(
            NodeId::from_bytes([0x45; 16]),
            "192.0.2.15".parse().unwrap(),
            42050,
            42051,
            7,
        );
        // Newer unkeyed v7 and legacy v6 contacts must not consume the TCP cap.
        modern.created_at -= std::time::Duration::from_secs(60);
        let addr = addr_from_contact(&modern);
        dht.add_contact(modern).await.unwrap();
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x46; 16]),
            "203.0.113.16".parse().unwrap(),
            42060,
            42061,
            7,
        ))
        .await
        .unwrap();
        dht.set_public_ip_for_udp_keys(Some(crate::test_bind_ip()))
            .await;
        assert!(dht.tcp_firewall_check_helpers(1).await.is_empty());
        dht.register_peer_key(addr, 123);
        let tcp_helpers = dht.tcp_firewall_check_helpers(1).await;
        assert_eq!(tcp_helpers.len(), 1);
        assert_eq!(tcp_helpers[0].kad_version, 7);
        assert_eq!(tcp_helpers[0].udp_port, addr.port());
        dht.set_public_ip_for_udp_keys(Some("192.0.2.99".parse().unwrap()))
            .await;
        assert!(dht.tcp_firewall_check_helpers(1).await.is_empty());
        assert_eq!(dht.firewall_check_helpers(8).await.len(), 3);
        dht.register_peer_key(addr, 456);
        assert_eq!(dht.tcp_firewall_check_helpers(1).await.len(), 1);
    }

    #[tokio::test]
    async fn firewall_probe_binding_rejects_dispatch_after_kad_restarts() {
        let bind = SocketAddr::from((crate::test_bind_ip(), 0));
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(bind),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        // Use a distinct listener so the self-send guard cannot hide a stale binding.
        let peer = tokio::net::UdpSocket::bind(bind).await.unwrap();
        let endpoint = peer.local_addr().unwrap();
        let previous = dht.udp_probe_binding();
        dht.set_running(false);
        dht.set_running(true);
        assert!(matches!(
            dht.send_packet_for_probe_binding(
                endpoint,
                &emulebb_kad_proto::KadPacket::FirewalledAckRes,
                previous
            )
            .await,
            Err(DhtError::Net(emulebb_kad_net::NetError::RequestCancelled)),
        ));
        let mut buf = [0u8; 64];
        assert_eq!(
            peer.try_recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        dht.send_packet_for_probe_binding(
            endpoint,
            &emulebb_kad_proto::KadPacket::FirewalledAckRes,
            dht.udp_probe_binding(),
        )
        .await
        .unwrap();
        let (_, from) =
            tokio::time::timeout(std::time::Duration::from_secs(1), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(from, dht.bind_addr().unwrap());
    }

    #[tokio::test]
    async fn persisted_udp_key_is_exposed_only_for_its_bound_public_ip() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let peer_ip = "203.0.113.40".parse().unwrap();
        let bound_ip = "198.51.100.90".parse().unwrap();
        let saved = BootstrapContact {
            node_id: NodeId::from_bytes([0x90; 16]),
            ip: peer_ip,
            udp_port: 44040,
            tcp_port: 44041,
            version: 10,
            udp_key: KadUdpKey::new(0x1122_3344),
            udp_key_ip: Some(bound_ip),
            verified: true,
        };
        let data = encode_nodes_dat(&[saved]).unwrap();
        assert_eq!(dht.import_nodes_dat(&data).await.unwrap(), 1);
        let peer = "203.0.113.40:44040".parse().unwrap();

        assert_eq!(dht.known_peer_key(peer), None);
        dht.set_public_ip_for_udp_keys(Some("198.51.100.91".parse().unwrap()))
            .await;
        assert_eq!(dht.known_peer_key(peer), None);
        dht.set_public_ip_for_udp_keys(Some(bound_ip)).await;
        assert_eq!(dht.known_peer_key(peer), Some(KadUdpKey::new(0x1122_3344)));
        dht.set_public_ip_for_udp_keys(None).await;
        assert_eq!(dht.known_peer_key(peer), None);

        let restored = dht.routing_contacts().await.pop().unwrap();
        assert_eq!(restored.udp_key_ip, Some(bound_ip));
        assert!(restored.verified);
    }

    #[tokio::test]
    async fn learned_udp_key_rebinds_after_public_ip_change() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(crate::test_bind_ip()),
                0,
            )),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let peer: SocketAddr = "203.0.113.41:44041".parse().unwrap();
        dht.register_peer_key(peer, 0x9999_9999);
        assert_eq!(dht.known_peer_key(peer), None);
        let first_public_ip = "198.51.100.100".parse().unwrap();
        dht.set_public_ip_for_udp_keys(Some(first_public_ip)).await;
        dht.register_peer_key(peer, 0xAAAA_BBBB);
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x91; 16]),
            "203.0.113.41".parse().unwrap(),
            44041,
            44042,
            10,
        ))
        .await
        .unwrap();
        let first = dht.routing_contacts().await.pop().unwrap();
        assert_eq!(first.udp_key, KadUdpKey::new(0xAAAA_BBBB));
        assert_eq!(first.udp_key_ip, Some(first_public_ip));

        let second_public_ip = "198.51.100.101".parse().unwrap();
        dht.set_public_ip_for_udp_keys(Some(second_public_ip)).await;
        assert_eq!(dht.known_peer_key(peer), None);
        dht.register_peer_key(peer, 0xCCCC_DDDD);
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x91; 16]),
            "203.0.113.41".parse().unwrap(),
            44041,
            44042,
            10,
        ))
        .await
        .unwrap();
        let rebound = dht.routing_contacts().await.pop().unwrap();
        assert_eq!(rebound.udp_key, KadUdpKey::new(0xCCCC_DDDD));
        assert_eq!(rebound.udp_key_ip, Some(second_public_ip));
    }
}
