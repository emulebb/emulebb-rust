use super::*;

const SERVERS: [StunServer; 3] = [
    ("first.invalid", 3478),
    ("second.invalid", 3478),
    ("third.invalid", 3478),
];
const PREVIOUS: ProbeOrder<'static> = ProbeOrder::Race(Some("second.invalid:3478"));
const BUDGET: Duration = Duration::from_secs(6);
const ENDPOINT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 12345);

#[tokio::test(start_paused = true)]
async fn guard_stun_only_contacts_a_prompt_previous_winner() {
    let mut attempts = Vec::new();
    let result = race_servers(&SERVERS, PREVIOUS, BUDGET, |server| {
        attempts.push(server);
        async {
            tokio::time::sleep(GUARD_SERVER_LEAD / 2).await;
            Ok(ENDPOINT)
        }
    })
    .await;
    assert_eq!(result.unwrap(), (SERVERS[1], ENDPOINT));
    assert_eq!(attempts, [SERVERS[1]]);
}

#[tokio::test(start_paused = true)]
async fn guard_stun_races_all_servers_immediately_without_a_known_winner() {
    for label in [
        None,
        Some("second.invalid:9999"),
        Some("other.invalid:3478"),
    ] {
        let start = Instant::now();
        let mut attempts = Vec::new();
        let result = race_servers(&SERVERS, ProbeOrder::Race(label), BUDGET, |server| {
            attempts.push(server);
            std::future::ready(Err(anyhow!("unavailable")))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, SERVERS);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

#[tokio::test(start_paused = true)]
async fn guard_stun_early_failure_releases_every_alternative_immediately() {
    let start = Instant::now();
    let mut attempts = Vec::new();
    let result = race_servers(&SERVERS, PREVIOUS, BUDGET, |server| {
        attempts.push((server, start.elapsed()));
        async move {
            if server == SERVERS[1] {
                bail!("unavailable");
            }
            if server == SERVERS[2] {
                return Ok(ENDPOINT);
            }
            std::future::pending().await
        }
    })
    .await;
    assert_eq!(result.unwrap(), (SERVERS[2], ENDPOINT));
    assert_eq!(
        attempts,
        [SERVERS[1], SERVERS[0], SERVERS[2]].map(|s| (s, Duration::ZERO))
    );
}

#[tokio::test(start_paused = true)]
async fn guard_stun_slow_winner_and_every_alternative_remain_eligible() {
    for winner in SERVERS {
        let start = Instant::now();
        let mut attempts = Vec::new();
        let result = race_servers(&SERVERS, PREVIOUS, BUDGET, |server| {
            attempts.push((server, start.elapsed()));
            async move {
                if server == winner {
                    tokio::time::sleep_until(start + BUDGET - Duration::from_millis(10)).await;
                    return Ok(ENDPOINT);
                }
                std::future::pending().await
            }
        })
        .await;
        assert_eq!(result.unwrap(), (winner, ENDPOINT));
        assert_eq!(
            attempts,
            [
                (SERVERS[1], Duration::ZERO),
                (SERVERS[0], GUARD_SERVER_LEAD),
                (SERVERS[2], GUARD_SERVER_LEAD),
            ]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn guard_stun_timeout_preserves_the_original_deadline_and_all_errors() {
    let start = Instant::now();
    let error = race_servers(&SERVERS, PREVIOUS, BUDGET, |_| std::future::pending())
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(start.elapsed(), BUDGET);
    for (host, port) in SERVERS {
        assert!(
            error.contains(&format!("{host}:{port}: timed out")),
            "{error}"
        );
    }
}
