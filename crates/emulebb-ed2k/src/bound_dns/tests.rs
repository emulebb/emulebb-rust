use super::*;

use hickory_resolver::proto::{
    op::{Message, OpCode},
    rr::{Record, rdata::A},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use crate::networking::EgressRoute;

const FIXTURE_TIMEOUT: Duration = Duration::from_secs(3);
const HOST: &str = "resolver-fixture.emulebb.org.";
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 25);
const ALTERNATE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 26);

fn binding() -> EgressBinding {
    EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::StrictInterface)
}

fn answer(request: &[u8], truncated: bool) -> Vec<u8> {
    let request = Message::from_vec(request).unwrap();
    let query = request.queries.first().unwrap();
    assert_eq!(query.name().to_ascii().to_ascii_lowercase(), HOST);
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_desired = true;
    response.metadata.recursion_available = true;
    response.metadata.truncation = truncated;
    response.add_query(query.clone());
    if !truncated {
        for address in [ANSWER, ALTERNATE] {
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                30,
                RData::A(A(address)),
            ));
        }
    }
    response.to_vec().unwrap()
}

async fn bind_dns_fixture() -> (UdpSocket, TcpListener, SocketAddrV4) {
    let mut last_error = None;
    // The Windows UDP allocator can return consecutive ports in a TCP-excluded
    // range. Fall back to explicit loopback candidates after trying the OS allocator.
    for port in [0; 8].into_iter().chain(30_000..30_032) {
        let pair = async {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await?;
            let SocketAddr::V4(server) = udp.local_addr()? else {
                unreachable!("IPv4 fixture");
            };
            let tcp = TcpListener::bind(server).await?;
            Ok::<_, io::Error>((udp, tcp, server))
        }
        .await;
        match pair {
            Ok(sockets) => return sockets,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) =>
            {
                last_error = Some(error);
            }
            Err(error) => panic!("could not bind DNS fixture: {error}"),
        }
    }
    panic!("could not reserve matching UDP and TCP ports: {last_error:?}");
}

#[tokio::test]
async fn uses_the_explicit_server_for_udp_and_truncated_tcp_retry() {
    let (udp, tcp, server) = bind_dns_fixture().await;
    let cancel = CancellationToken::new();
    let resolver = BoundDnsResolver::build(binding(), &[server], &cancel).unwrap();
    let serve = async {
        let mut bytes = [0; 512];
        let (count, client) = udp.recv_from(&mut bytes).await.unwrap();
        assert_eq!(client.ip(), Ipv4Addr::LOCALHOST);
        udp.send_to(&answer(&bytes[..count], true), client)
            .await
            .unwrap();
        let (mut stream, client) = tcp.accept().await.unwrap();
        assert_eq!(client.ip(), Ipv4Addr::LOCALHOST);
        let count = stream.read_u16().await.unwrap().into();
        stream.read_exact(&mut bytes[..count]).await.unwrap();
        let response = answer(&bytes[..count], false);
        stream
            .write_u16(u16::try_from(response.len()).unwrap())
            .await
            .unwrap();
        stream.write_all(&response).await.unwrap();
        // The connection remains established until the runtime cancels.
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 0);
    };
    let lookup = async {
        assert_eq!(
            resolver.resolve(HOST, 4661).await.unwrap(),
            [
                SocketAddrV4::new(ANSWER, 4661),
                SocketAddrV4::new(ALTERNATE, 4661)
            ]
        );
        cancel.cancel();
        assert_eq!(
            resolver.resolve(HOST, 4661).await.unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    };
    timeout(FIXTURE_TIMEOUT, async { tokio::join!(serve, lookup) })
        .await
        .unwrap();
}

#[tokio::test]
async fn numeric_targets_skip_dns_and_name_resolution_fails_closed() {
    let cancel = CancellationToken::new();
    let resolver = BoundDnsResolver::new(binding(), &[], &cancel).unwrap();
    assert_eq!(
        resolver.resolve("192.0.2.25", 4662).await.unwrap(),
        [SocketAddrV4::new(ANSWER, 4662)]
    );
    assert_eq!(
        resolver.resolve(HOST, 4662).await.unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    let unpinned = EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute);
    let resolver = BoundDnsResolver::new(unpinned, &[], &cancel).unwrap();
    assert_eq!(
        resolver.resolve(HOST, 4662).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn rejects_local_dns_stubs() {
    let stub = "127.0.0.53:53".parse().unwrap();
    let error = BoundDnsResolver::new(binding(), &[stub], &CancellationToken::new())
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn strict_routes_reject_system_dns_and_mismatched_resolver_handles() {
    let cancel = CancellationToken::new();
    let strict = binding();
    let dns = BoundDnsHandle::from(BoundDnsResolver::new(strict.clone(), &[], &cancel).unwrap());
    let different = EgressBinding::new(Ipv4Addr::new(192, 0, 2, 40), EgressRoute::StrictInterface);

    assert_eq!(
        resolve_ipv4_endpoint(&strict, None, "192.0.2.25", 4661)
            .await
            .unwrap(),
        SocketAddrV4::new(ANSWER, 4661)
    );
    assert_eq!(
        resolve_ipv4_endpoint(&strict, None, "localhost", 4661)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        resolve_ipv4_endpoint(&different, Some(&dns), "localhost", 4661)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        resolve_ipv4_endpoint(&strict, Some(&dns), "localhost", 4661)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    let direct = EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute);
    assert_eq!(
        resolve_ipv4_endpoint(&direct, None, "localhost", 4661)
            .await
            .unwrap(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4661)
    );
}

#[test]
fn ordered_endpoints_limit_distinct_answers_without_reordering() {
    let endpoint = |last| SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 4662);
    let answers = [5, 5, 2, 3, 2, 4, 1].into_iter().map(endpoint);
    assert_eq!(ordered_endpoints(answers), [5, 2, 3, 4].map(endpoint));
}
