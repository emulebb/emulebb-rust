use super::*;

use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const TIMEOUT: Duration = Duration::from_secs(5);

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
async fn cancellation_closes_the_owned_http_connection() {
    let binding = selected_loopback();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("http://{}/pending", listener.local_addr().unwrap());
    let cancel = CancellationToken::new();
    let fetch = fetch_bound_discovery_bytes(
        &url,
        8,
        TIMEOUT,
        DiscoveryUrlPolicy::OperatorImport,
        &binding,
        None,
        &cancel,
    );
    let observe_close = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        cancel.cancel();
        let mut tail = Vec::new();
        if let Err(error) = stream.read_to_end(&mut tail).await {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
    };
    let (result, observed) = tokio::join!(fetch, tokio::time::timeout(TIMEOUT, observe_close));
    observed.unwrap();
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("route was revoked")
    );
}

#[tokio::test]
async fn selected_https_rejects_the_untrusted_fixture_certificate() {
    mod fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/tls_fixture.rs"
        ));
    }

    let (address, server) = fixture::serve(fixture::VALID).await;
    let error = fetch_bound_discovery_bytes(
        &format!("https://{address}/"),
        8,
        fixture::TIMEOUT,
        DiscoveryUrlPolicy::TrustedBootstrap,
        &selected_loopback(),
        None,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("TLS verification failed"));
    assert_eq!(server.await.unwrap(), fixture::Outcome::CertificateRejected);
}
