//! Discovery fetches on an admitted IPv4 interface. Each hop owns its connection.

use std::{
    net::{SocketAddr, SocketAddrV4},
    sync::{Arc, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use emulebb_ed2k::{
    bound_dns::{BoundDnsHandle, resolve_ipv4_endpoint},
    networking::{EgressBinding, EgressRoute},
};
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response, StatusCode,
    body::{Body, Incoming},
    client::conn::http1,
    header,
};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpSocket,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::{Host, Position, Url};

use crate::discovery_fetch::{DiscoveryRouteInterrupted, DiscoveryUrlPolicy, parse_discovery_url};

const MAX_REDIRECTS: usize = 3;
const MAX_HTTP_HEADERS: usize = 48;
const HTTP_READ_BUFFER_MAX: usize = 16 * 1024;
enum Hop {
    Redirect(Url),
    Document(Vec<u8>),
}

/// Download discovery data through one selected-interface binding.
///
/// HTTPS verifies peer identity with the packaged Mozilla trust roots. Every
/// redirect is checked against the same scheme policy and resolved using DNS
/// owned by this binding. Literal IPv4 endpoints do not require a resolver.
/// Pass a cancellation token owned by the route generation; cancellation or
/// timeout drops both the request and its connection.
pub async fn fetch_bound_discovery_bytes(
    url: &str,
    max_bytes: usize,
    budget: Duration,
    policy: DiscoveryUrlPolicy,
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    cancel: &CancellationToken,
) -> Result<Vec<u8>> {
    let operation = async {
        ensure!(
            matches!(
                binding.route,
                EgressRoute::AdmittedInterface(_) | EgressRoute::StrictInterface
            ),
            "discovery fetch requires a selected interface"
        );
        let mut url = parse_discovery_url(url, policy)?;
        let mut redirects_remaining = MAX_REDIRECTS;
        loop {
            match fetch_hop(&url, binding, dns, policy, max_bytes, tls_config).await? {
                Hop::Document(body) => return Ok(body),
                Hop::Redirect(next) => {
                    ensure!(
                        redirects_remaining != 0,
                        "discovery redirect limit exceeded"
                    );
                    redirects_remaining -= 1;
                    url = next;
                }
            }
        }
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => bail!(DiscoveryRouteInterrupted::Revoked),
        result = tokio::time::timeout(budget, operation) => {
            result.context("discovery fetch exceeded its elapsed-time budget")?
        }
    }
}

async fn fetch_hop(
    url: &Url,
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    policy: DiscoveryUrlPolicy,
    max_bytes: usize,
    tls_config: impl FnOnce() -> Result<Arc<ClientConfig>>,
) -> Result<Hop> {
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "discovery URL credentials are unsupported on a selected interface"
    );
    ensure!(
        matches!(url.host(), Some(Host::Domain(_) | Host::Ipv4(_))),
        "discovery URL requires a hostname or IPv4 address"
    );
    let host = url.host_str().context("discovery URL has no host")?;
    let port = url
        .port_or_known_default()
        .context("discovery URL has no port")?;
    let endpoint = resolve_ipv4_endpoint(binding, dns, host, port)
        .await
        .context("discovery IPv4 resolution failed")?;

    let index = binding
        .interface_index("discovery HTTP")?
        .filter(|index| *index != 0)
        .context("discovery HTTP has no selected interface")?;
    let socket = TcpSocket::new_v4().context("cannot create discovery TCP socket")?;
    socket
        .bind(SocketAddr::V4(SocketAddrV4::new(binding.address, 0)))
        .context("cannot bind discovery TCP source")?;
    emulebb_kad_dht::socket_opts::pin_egress_to_interface(SockRef::from(&socket), Some(index))
        .context("cannot pin discovery TCP egress")?;
    let stream = socket
        .connect(SocketAddr::V4(endpoint))
        .await
        .context("cannot connect discovery TCP socket")?;

    let request = Request::get(&url[Position::BeforePath..Position::AfterQuery])
        .header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        )
        .header(header::USER_AGENT, policy.user_agent())
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .context("invalid discovery HTTP request")?;
    if url.scheme() == "https" {
        let server_name =
            ServerName::try_from(host.to_owned()).context("invalid discovery TLS server name")?;
        let stream = TlsConnector::from(tls_config()?)
            .connect(server_name, stream)
            .await
            .context("discovery TLS verification failed")?;
        exchange(stream, request, url, policy, max_bytes).await
    } else {
        exchange(stream, request, url, policy, max_bytes).await
    }
}

fn tls_config() -> Result<Arc<ClientConfig>> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        let (loaded, _) = roots
            .add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        if loaded == 0 {
            return Err("packaged discovery TLS roots are empty".into());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(config))
    });
    config
        .as_ref()
        .cloned()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    request: Request<Empty<Bytes>>,
    url: &Url,
    policy: DiscoveryUrlPolicy,
    max_bytes: usize,
) -> Result<Hop> {
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(MAX_HTTP_HEADERS)
        .max_buf_size(HTTP_READ_BUFFER_MAX)
        .handshake(TokioIo::new(stream))
        .await
        .context("discovery HTTP handshake failed")?;
    let response = async move {
        let response = sender
            .send_request(request)
            .await
            .context("discovery HTTP request failed")?;
        read_response(response, url, policy, max_bytes).await
    };
    tokio::pin!(response, connection);
    // WHY: this connection may not outlive its operation or its selected route.
    tokio::select! {
        biased;
        result = &mut response => result,
        driver = &mut connection => {
            driver.context("discovery HTTP connection failed")?;
            response.await
        }
    }
}

async fn read_response(
    mut response: Response<Incoming>,
    url: &Url,
    policy: DiscoveryUrlPolicy,
    max_bytes: usize,
) -> Result<Hop> {
    let status = response.status();
    if matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) {
        let location = response
            .headers()
            .get(header::LOCATION)
            .context("discovery redirect has no location")?
            .to_str()
            .context("discovery redirect has an invalid location")?;
        let next = url
            .join(location)
            .map_err(|_| anyhow::anyhow!("invalid discovery redirect"))?;
        let next = parse_discovery_url(next.as_str(), policy)?;
        return Ok(Hop::Redirect(next));
    }

    ensure!(status.is_success(), "discovery HTTP returned {status}");
    ensure!(
        response
            .body()
            .size_hint()
            .upper()
            .is_none_or(|length| length <= max_bytes as u64),
        "discovery response exceeds {max_bytes} bytes"
    );
    let mut body = Vec::new();
    body.try_reserve_exact(max_bytes)
        .context("cannot allocate bounded discovery response")?;
    ensure!(
        body.capacity() <= max_bytes,
        "discovery response allocation exceeds limit"
    );
    while let Some(frame) = response.body_mut().frame().await {
        let frame = frame.context("discovery HTTP body read failed")?;
        if let Ok(data) = frame.into_data() {
            ensure!(
                data.len() <= max_bytes.saturating_sub(body.len()),
                "discovery response exceeds {max_bytes} bytes"
            );
            body.extend_from_slice(&data);
        }
    }
    Ok(Hop::Document(body))
}

#[cfg(test)]
#[path = "discovery_fetch_bound_tests.rs"]
mod tests;
