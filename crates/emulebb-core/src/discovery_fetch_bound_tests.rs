use super::*;

use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const TIMEOUT: Duration = Duration::from_secs(5);

mod tls_fixture {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/tls_fixture.rs"
    ));
}

fn fixture_tls_config() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        include_bytes!("../tests/tls-fixtures/root.der").as_slice(),
    ))?;
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

fn selected_loopback() -> EgressBinding {
    EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::StrictInterface)
}

async fn read_request(stream: &mut TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut request).await.unwrap() > 0);
        assert!(request.len() < 4096);
    }
    request
}

#[tokio::test]
async fn selected_discovery_follows_relative_redirect_and_bounds_chunked_body() {
    let binding = selected_loopback();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/initial?test=1", listener.local_addr().unwrap());
    let cancel = CancellationToken::new();
    let client = fetch_bound_discovery_bytes(
        &url,
        2,
        TIMEOUT,
        DiscoveryUrlPolicy::OperatorImport,
        &binding,
        None,
        &cancel,
    );
    let server = async {
        for (expected, response) in [
            (
                "GET /initial?test=1 HTTP/1.1",
                b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
            ),
            (
                "GET /final HTTP/1.1",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n".as_slice(),
            ),
        ] {
            let (mut stream, source) = listener.accept().await.unwrap();
            assert_eq!(source.ip(), std::net::IpAddr::V4(binding.address));
            assert!(read_request(&mut stream).await.starts_with(expected));
            stream.write_all(response).await.unwrap();
        }
    };
    let (bytes, served) = tokio::join!(client, tokio::time::timeout(TIMEOUT, server));
    served.unwrap();
    assert_eq!(bytes.unwrap(), b"ok");
}

#[tokio::test]
async fn selected_discovery_rejects_body_above_the_chunked_limit() {
    let binding = selected_loopback();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/oversized", listener.local_addr().unwrap());
    let cancel = CancellationToken::new();
    let fetch = fetch_bound_discovery_bytes(
        &url,
        2,
        TIMEOUT,
        DiscoveryUrlPolicy::OperatorImport,
        &binding,
        None,
        &cancel,
    );
    let serve = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        stream.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nbig\r\n0\r\n\r\n",
        ).await.unwrap();
    };
    let (result, served) = tokio::join!(fetch, tokio::time::timeout(TIMEOUT, serve));
    served.unwrap();
    assert!(result.unwrap_err().to_string().contains("exceeds 2 bytes"));
}

#[tokio::test]
async fn selected_discovery_rejects_a_hostname_without_a_bound_resolver() {
    let error = fetch_bound_discovery_bytes(
        "http://localhost/",
        8,
        TIMEOUT,
        DiscoveryUrlPolicy::OperatorImport,
        &selected_loopback(),
        None,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("selected-interface DNS resolver"));
}

#[tokio::test]
async fn route_readmission_keeps_the_revoked_discovery_connection_closed() {
    let root = crate::unique_runtime_dir("discovery-route-readmission");
    let id = emulebb_ed2k::detect_interfaces()
        .unwrap()
        .into_iter()
        .find(|interface| interface.owns_ipv4(Ipv4Addr::LOCALHOST))
        .unwrap()
        .routing_id
        .unwrap();
    let binding = EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::AdmittedInterface(id));
    let mut network =
        crate::tests::test_network_config_with_store(&root, Default::default(), Default::default());
    network.bind_ip = binding.address;
    network.p2p_bind_ip = Some(binding.address);
    network.egress_route = binding.route.clone();
    let core = crate::EmulebbCore::new_with_network(
        "test",
        emulebb_index::FileIndex::in_memory().unwrap(),
        &root,
        Some(network),
    )
    .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/pending", listener.local_addr().unwrap());
    let fetch =
        core.fetch_p2p_discovery_bytes(&url, 8, TIMEOUT, DiscoveryUrlPolicy::OperatorImport);
    let observe_close = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        core.publish_p2p_binding(None, None, false);
        core.publish_p2p_binding(Some(binding), None, false);
        let mut tail = Vec::new();
        if let Err(error) = stream.read_to_end(&mut tail).await {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
    };
    let (result, observed) = tokio::join!(fetch, tokio::time::timeout(TIMEOUT, observe_close));
    observed.unwrap();
    let error = result.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<DiscoveryRouteInterrupted>(),
        Some(DiscoveryRouteInterrupted::Revoked)
    ));
    assert_eq!(error.to_string(), "discovery route was revoked");
    assert!(core.admitted_ed2k_network().is_some());
}

#[tokio::test]
async fn selected_https_rejects_the_untrusted_fixture_certificate() {
    let (address, server) = tls_fixture::serve(tls_fixture::VALID).await;
    let error = fetch_bound_discovery_bytes(
        &format!("https://{address}/"),
        8,
        tls_fixture::TIMEOUT,
        DiscoveryUrlPolicy::TrustedBootstrap,
        &selected_loopback(),
        None,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("TLS verification failed"));
    assert_eq!(
        server.await.unwrap(),
        tls_fixture::Outcome::CertificateRejected
    );
}

#[tokio::test]
async fn selected_https_accepts_a_trusted_echo() {
    let (address, server) = tls_fixture::serve_response(
        tls_fixture::VALID,
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n8.8.4.4\n".to_vec(),
    )
    .await;
    let url = Url::parse(&format!("https://{address}/")).unwrap();
    let result = tokio::time::timeout(
        TIMEOUT,
        fetch_hop(
            &url,
            &selected_loopback(),
            None,
            DiscoveryUrlPolicy::TrustedBootstrap,
            64,
            fixture_tls_config,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(result, Hop::Document(body) if body == b"8.8.4.4\n"));
    assert_eq!(server.await.unwrap(), tls_fixture::Outcome::Served);
}

#[tokio::test]
async fn selected_https_rejects_a_plain_http_redirect() {
    let (address, server) = tls_fixture::serve_response(
        tls_fixture::VALID,
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    let url = Url::parse(&format!("https://{address}/")).unwrap();
    let result = tokio::time::timeout(
        TIMEOUT,
        fetch_hop(
            &url,
            &selected_loopback(),
            None,
            DiscoveryUrlPolicy::TrustedBootstrap,
            64,
            fixture_tls_config,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(error) if error.to_string().contains("unsupported scheme")));
    assert_eq!(server.await.unwrap(), tls_fixture::Outcome::Served);
}
