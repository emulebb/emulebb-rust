//! Controlled A/B for CT_SERVER_FLAGS. Run only through the managed upstream campaign.

use super::*;
use crate::ed2k_server::{
    OP_CALLBACK_FAIL, OP_CALLBACKREQUEST, OP_CALLBACKREQUESTED, OP_FOUNDSOURCES_OBFU, is_low_id,
    session::OneShotLoginOutcome,
};
use crate::ed2k_tcp::login_preferences::Witness;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddrV4, time::Instant};
use tokio::time::timeout;

const BUDGET: Duration = Duration::from_secs(12);
const OBSERVER_FILE: u8 = 0x71;
const SIZE: u64 = 12345;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    server: SocketAddrV4,
    subject: Ipv4Addr,
    observer: Ipv4Addr,
    bridge: Ipv4Addr,
}

impl Network {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.server.ip().is_private()
                && self.bridge.is_private()
                && self.server.ip() != &self.bridge
                && (20_000..44_000).contains(&self.server.port()),
            "expected the private Windows/WSL fixture"
        );
        ensure!(
            self.subject != self.observer,
            "the two HighIDs must be distinct"
        );
        for alias in [self.subject, self.observer] {
            ensure!(
                matches!(alias.octets(), [192, 0, 2, 241..=250]),
                "expected an owned TEST-NET alias"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Entry {
    Known,
    EndpointOnly,
    PriorProbe,
}

impl Entry {
    fn name(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::EndpointOnly => "endpoint-only",
            Self::PriorProbe => "plaintext-control",
        }
    }
}

async fn login(
    server: SocketAddrV4,
    peer: &mut Witness,
    entry: Entry,
    mask: bool,
) -> Result<(ServerSession, Value)> {
    let mut directory = match entry {
        Entry::Known => test_server(server.port(), SERVER_UDP_FLAG_TCPOBFUSCATION),
        Entry::EndpointOnly | Entry::PriorProbe => test_server(0, 0),
    };
    directory.ip = *server.ip();
    directory.entry.host = server.ip().to_string();
    directory.entry.port = server.port();
    directory.entry.tried_tcp_obfuscation = matches!(entry, Entry::PriorProbe);
    let plan = server_transport_attempts(peer.identity.connect_options, &directory);
    // Use exactly the first transport. A failure must not change the A/B comparison.
    let mode = plan[0];
    let obfuscated = mode.is_obfuscated();
    ensure!(
        obfuscated != matches!(entry, Entry::PriorProbe),
        "unexpected transport"
    );
    if peer.identity.connect_options & crate::ed2k_tcp::EMULE_CRYPT_REQUIRES != 0 {
        ensure!(
            plan == [ServerTransportMode::Obfuscated],
            "required transport allowed fallback"
        );
    }
    let endpoint = directory.transport_endpoint(obfuscated);
    ensure!(endpoint == SocketAddr::V4(server), "unexpected listener");
    let mut session = ServerSession::connect_until(
        peer.binding(),
        endpoint,
        Arc::default(),
        "managed_login_proof",
        mode.label(),
        Instant::now() + BUDGET,
    )
    .await?;
    let mut identity = peer.identity.clone();
    identity.client_id = 0;
    let role = ServerSessionRole::Publishing {
        offer_files_v1_enabled: false,
    };
    let production = encode_login_request(&identity, "Sample Login", role);
    if mask {
        // Historical support-only advertisement, retained for the paired wire comparison.
        identity.connect_options &= crate::ed2k_tcp::EMULE_CRYPT_SUPPORTS;
    }
    let payload = encode_login_request(&identity, "Sample Login", role);
    let matches_production = payload == production;
    let result = session
        .finish_one_shot_login(&payload, obfuscated, &CancellationToken::new())
        .await?;
    ensure!(
        matches!(result, OneShotLoginOutcome::Accepted),
        "server refused the selected login"
    );
    let assigned = session.assigned_client_id.context("missing assigned ID")?;
    if peer.address.is_private() {
        ensure!(
            assigned != 0 && is_low_id(assigned),
            "callback target did not receive LowID"
        );
    } else {
        ensure!(
            assigned == u32::from_le_bytes(peer.address.octets()),
            "server could not reach the selected HighID"
        );
        // Consume the managed server's bare reachability probe before the first peer HELLO.
        let (_probe, from) = peer.listener.accept().await?;
        ensure!(from.ip() == *server.ip(), "wrong HighID verifier");
    }
    peer.identity.client_id = assigned;
    peer.identity.server_ip = u32::from_le_bytes(server.ip().octets());
    peer.identity.server_port = server.port();
    Ok((
        session,
        json!({
            "login":hex::encode(payload), "assignedId":assigned, "server":endpoint, "transport":mode.label(),
            "matchesProduction":matches_production,
        }),
    ))
}

async fn offer(session: &mut ServerSession, owner: &Witness, file: u8) -> Result<()> {
    let shared = Ed2kSharedEntry {
        file_hash: hex::encode([file; 16]),
        display_name: format!("Sample Title {file}.bin"),
        file_size: SIZE,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts: Vec::new(),
        publish: Default::default(),
    };
    let payload = encode_offer_files_payload(
        &[shared],
        session.assigned_client_id,
        owner.address,
        owner.identity.tcp_port,
        session.server_flags,
    );
    session.send_packet(OP_OFFERFILES, &payload).await
}

async fn receive(session: &mut ServerSession, opcode: u8) -> Result<Vec<u8>> {
    while let Some(packet) = session.read_packet().await? {
        if packet.opcode == opcode {
            return Ok(packet.payload);
        }
        ensure!(
            !matches!(
                packet.opcode,
                OP_REJECT | OP_CALLBACK_FAIL | OP_IDCHANGE | OP_FOUNDSOURCES
            ),
            "unexpected reply while waiting for opcode {opcode:#x}"
        );
    }
    anyhow::bail!("connection closed while waiting for opcode {opcode:#x}")
}

async fn sources(session: &mut ServerSession, file: u8) -> Result<(Vec<u8>, Vec<Ed2kFoundSource>)> {
    let hash = Ed2kHash::from_bytes([file; 16]);
    session
        .send_packet(OP_GETSOURCES_OBFU, &encode_source_request(hash, SIZE))
        .await?;
    let payload = receive(session, OP_FOUNDSOURCES_OBFU).await?;
    let decoded = decode_found_sources(&payload, true)?;
    ensure!(
        decoded.file_hash == hash && decoded.trailing_len == 0,
        "unexpected source envelope"
    );
    Ok((payload, decoded.sources))
}

async fn from_source(
    session: &mut ServerSession,
    file: u8,
    from: &Witness,
    target: &Witness,
) -> Result<Value> {
    // Separate TCP streams can race publication. Retry only an empty response
    // within the enclosing trial deadline. A wrong source fails immediately.
    let (payload, rows) = loop {
        let reply = sources(session, file).await?;
        if !reply.1.is_empty() {
            break reply;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let [source] = rows.as_slice() else {
        anyhow::bail!("expected one source for file {file}")
    };
    ensure!(
        !source.low_id
            && source.ip == target.address
            && source.tcp_port == target.identity.tcp_port,
        "source does not belong to the expected HighID"
    );
    let hello = from
        .dial(target, source.user_hash, source.obfuscation_options)
        .await?;
    Ok(json!({"reply":hex::encode(payload),"peer":hello}))
}

struct Controls {
    observer: Witness,
    observer_session: ServerSession,
    callback: Witness,
    callback_session: ServerSession,
}

impl Controls {
    async fn start(network: &Network) -> Result<Self> {
        let mut observer = Witness::bind(network.observer, [0x52; 16], 1).await?;
        let mut callback = Witness::bind(network.bridge, [0x53; 16], 3).await?;
        let (mut observer_session, source) =
            login(network.server, &mut observer, Entry::Known, false).await?;
        let (callback_session, target) =
            login(network.server, &mut callback, Entry::Known, false).await?;
        offer(&mut observer_session, &observer, OBSERVER_FILE).await?;
        println!(
            "LOGIN_CONTROLS={}",
            json!({"observer":source,"callback":target})
        );
        Ok(Self {
            observer,
            observer_session,
            callback,
            callback_session,
        })
    }

    async fn trial(
        &mut self,
        server: SocketAddrV4,
        subject: &mut Witness,
        entry: Entry,
        mask: bool,
        file: u8,
    ) -> Result<()> {
        let (mut session, login) = login(server, subject, entry, mask).await?;
        // A different file after each login keeps cached OBFU metadata from a
        // previous session out of this trial. Login bytes stay otherwise equal.
        offer(&mut session, subject, file).await?;
        let outgoing = from_source(&mut session, OBSERVER_FILE, subject, &self.observer).await?;
        let incoming =
            from_source(&mut self.observer_session, file, &self.observer, subject).await?;

        let low_id = self.callback.identity.client_id;
        session
            .send_packet(OP_CALLBACKREQUEST, &low_id.to_le_bytes())
            .await?;
        let payload = receive(&mut self.callback_session, OP_CALLBACKREQUESTED).await?;
        let callback = decode_callback_request(&payload)?.context("missing callback")?;
        ensure!(
            callback.peer_addr == subject.listener.local_addr()? && payload.len() == 23,
            "expected exact extended callback for the selected HighID"
        );
        let callback_peer = self
            .callback
            .dial(subject, callback.user_hash, callback.connect_options)
            .await?;
        drop(session);
        // A clean withdrawal on the independent observer fences identity reuse.
        while !sources(&mut self.observer_session, file)
            .await?
            .1
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        println!(
            "LOGIN_TRIAL={}",
            json!({
                "entry":entry.name(), "options":subject.identity.connect_options, "masked":mask,
                "subject":login, "outgoing":outgoing, "incoming":incoming,
                "callback":{"lowId":low_id,"reply":hex::encode(payload),"peer":callback_peer},
            })
        );
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires local-ed2k-server-state-campaign.py --login-preferences"]
async fn managed_peer_login_preferences() -> Result<()> {
    let input = std::env::var("EMULEBB_TEST_LOGIN_WITNESS")?;
    let network: Network = serde_json::from_str(&input)?;
    network.validate()?;
    println!("LOGIN_TEST_EXE={}", std::env::current_exe()?.display());
    let mut subject = Witness::bind(network.subject, [0x51; 16], 3).await?;
    let mut controls = timeout(BUDGET, Controls::start(&network)).await??;
    let mut file = 0x31;
    for options in [3, 7] {
        subject.identity.connect_options = options;
        for entry in [Entry::Known, Entry::EndpointOnly, Entry::PriorProbe] {
            if options == 7 && matches!(entry, Entry::PriorProbe) {
                continue;
            }
            for mask in [true, false] {
                timeout(
                    BUDGET,
                    controls.trial(network.server, &mut subject, entry, mask, file),
                )
                .await??;
                file += 1;
            }
        }
    }
    Ok(())
}
