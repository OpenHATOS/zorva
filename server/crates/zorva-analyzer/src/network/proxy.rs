//! Recording proxy to the internet.
//!
//! The proxy permits downloads only. It connects only to public addresses, and
//! it uses the addresses that it checked. Thus, a DNS server cannot send it to a
//! private network.

use std::error::Error;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use ring::digest::{Context, SHA256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use uuid::Uuid;

use super::address::all_permitted;
use super::ca::RunCa;
use super::web::{self, Body};
use super::{NetworkError, Recorder};
use crate::fetch::hex;

const WEB_PORTS: [u16; 4] = [80, 443, 8080, 8443];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Headers that are for one connection only, or that the proxy sets. Without
/// `accept-encoding`, the hash is the hash of the file and not of its
/// compressed form.
const REMOVED_HEADERS: [HeaderName; 11] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::CONTENT_LENGTH,
    header::HOST,
    header::ACCEPT_ENCODING,
];

/// Limits of one run.
#[derive(Debug, Clone, Copy)]
pub struct ProxyLimits {
    /// Number of requests to the internet.
    pub requests: u32,
    /// Size of one response body.
    pub body_bytes: u64,
    /// Size of all response bodies.
    pub total_bytes: u64,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            requests: 200,
            body_bytes: 512 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
        }
    }
}

/// Decides if the proxy can connect to an address.
pub type AddressRule = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Settings of the proxy.
#[derive(Clone)]
pub struct ProxySettings {
    /// Limits.
    pub limits: ProxyLimits,
    /// Permitted addresses.
    pub permits: AddressRule,
    /// Permitted ports in addition to the web ports.
    pub extra_ports: Vec<u16>,
    /// Trusted certificates in addition to the public ones.
    pub extra_roots: Vec<reqwest::Certificate>,
}

/// Proxy that permits downloads only.
#[derive(Clone)]
pub struct Proxy(Arc<Shared>);

struct Shared {
    client: reqwest::Client,
    settings: ProxySettings,
    ca: Arc<RunCa>,
    recorder: Recorder,
    bodies: PathBuf,
    requests: AtomicU32,
    bytes: AtomicU64,
}

/// The proxy did not connect because of a rule.
#[derive(Debug, thiserror::Error)]
#[error("the address is not on the public internet")]
struct Refused;

struct CheckedResolver(AddressRule);

impl Resolve for CheckedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let permits = Arc::clone(&self.0);
        Box::pin(async move {
            let addresses: Vec<IpAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .map(|address| address.ip())
                .collect();
            if !all_permitted(&addresses, |address| permits(address)) {
                return Err(Refused.into());
            }
            let addresses = addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, 0));
            Ok(Box::new(addresses) as Addrs)
        })
    }
}

/// End of a request without a complete download.
struct Failure {
    status: StatusCode,
    message: &'static str,
    size: u64,
}

impl Failure {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            message,
            size: 0,
        }
    }
}

/// A complete download.
struct Download {
    status: StatusCode,
    headers: HeaderMap,
    /// Hash and size of the body, when there is one.
    body: Option<(String, u64)>,
}

impl Proxy {
    /// Makes a proxy that saves each response body in `bodies`.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] when the HTTP client cannot be made.
    pub fn new(
        settings: ProxySettings,
        ca: Arc<RunCa>,
        recorder: Recorder,
        bodies: PathBuf,
    ) -> Result<Self, NetworkError> {
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(CheckedResolver(settings.permits.clone())))
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT);
        for root in &settings.extra_roots {
            client = client.add_root_certificate(root.clone());
        }
        Ok(Self(Arc::new(Shared {
            client: client.build()?,
            settings,
            ca,
            recorder,
            bodies,
            requests: AtomicU32::new(0),
            bytes: AtomicU64::new(0),
        })))
    }

    /// Serves the guest.
    pub async fn serve(self, listener: TcpListener) {
        web::accept(listener, |stream| {
            let proxy = self.clone();
            async move {
                web::serve_http(stream, |request| proxy.clone().handle(request)).await;
            }
        })
        .await;
    }

    async fn handle(self, request: Request<Incoming>) -> Response<Body> {
        if request.method() == Method::CONNECT {
            return self.connect(request);
        }
        let url = request.uri().to_string();
        self.forward(&request, &url).await
    }

    /// Opens a tunnel and reads the requests in it.
    fn connect(self, request: Request<Incoming>) -> Response<Body> {
        let Some(target) = request.uri().authority().cloned() else {
            return web::text(StatusCode::BAD_REQUEST, "there is no host\n");
        };
        tokio::spawn(async move {
            let Ok(stream) = hyper::upgrade::on(request).await else {
                return;
            };
            let host = target.host().trim_matches(['[', ']']);
            let port = target.port_u16().unwrap_or(443);
            let tunnel = web::accept_tls(TokioIo::new(stream), &self.0.ca, host).await;
            // The name in the tunnel can be different from the target. The
            // connection must go to the target.
            let Ok((stream, _)) = tunnel else {
                let target = format!("{host}:{port}");
                self.0.recorder.request("CONNECT", &target, None, 0, None);
                return;
            };
            let base = format!("https://{}", web::authority(host, port, 443));
            web::serve_http(stream, |request| {
                let (proxy, base) = (self.clone(), base.clone());
                async move {
                    let url = format!("{base}{}", web::path(request.uri()));
                    proxy.forward(&request, &url).await
                }
            })
            .await;
        });
        web::text(StatusCode::OK, "")
    }

    async fn forward(&self, request: &Request<Incoming>, url: &str) -> Response<Body> {
        let method = request.method();
        let record = |status: StatusCode, size, sha256| {
            self.0
                .recorder
                .request(method.as_str(), url, Some(status.as_u16()), size, sha256);
        };
        let download = match self.fetch(method, url, request.headers()).await {
            Ok(download) => download,
            Err(failure) => {
                record(failure.status, failure.size, None);
                return web::text(failure.status, failure.message);
            }
        };
        let (sha256, size) = download.body.clone().unzip();
        let size = size.unwrap_or_default();
        record(download.status, size, sha256.filter(|_| size > 0));

        let mut response = match download.body {
            Some((sha256, size)) if size > 0 => {
                match self.saved_body(&self.0.bodies.join(sha256)).await {
                    Ok(body) => {
                        let mut response = Response::new(body);
                        response
                            .headers_mut()
                            .insert(header::CONTENT_LENGTH, HeaderValue::from(size));
                        response
                    }
                    Err(error) => {
                        tracing::warn!(%error, "cannot read a saved download");
                        return web::text(StatusCode::BAD_GATEWAY, "");
                    }
                }
            }
            _ => web::text(StatusCode::OK, ""),
        };
        *response.status_mut() = download.status;
        for (name, value) in &download.headers {
            if !REMOVED_HEADERS.contains(name) {
                response.headers_mut().append(name, value.clone());
            }
        }
        response
    }

    async fn fetch(
        &self,
        method: &Method,
        url: &str,
        headers: &HeaderMap,
    ) -> Result<Download, Failure> {
        if ![Method::GET, Method::HEAD].contains(method) {
            return Err(Failure::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "the analysis permits downloads only\n",
            ));
        }
        let url = self.checked_url(url)?;
        let limits = self.0.settings.limits;
        if self.0.requests.fetch_add(1, Ordering::Relaxed) >= limits.requests {
            self.0.recorder.limit("proxy_requests", url.as_str());
            return Err(Failure::new(StatusCode::TOO_MANY_REQUESTS, ""));
        }
        let mut forwarded = headers.clone();
        for name in &REMOVED_HEADERS {
            forwarded.remove(name);
        }
        let response = self
            .0
            .client
            .request(method.clone(), url.clone())
            .headers(forwarded)
            .send()
            .await
            .map_err(|error| {
                if is_refused(&error) {
                    return Failure::new(StatusCode::FORBIDDEN, "");
                }
                tracing::debug!(%error, "a download of the guest failed");
                Failure::new(StatusCode::BAD_GATEWAY, "")
            })?;
        let (status, headers) = (response.status(), response.headers().clone());
        let body = if method == Method::HEAD {
            None
        } else {
            Some(self.save(response, url.as_str()).await?)
        };
        Ok(Download {
            status,
            headers,
            body,
        })
    }

    /// Checks the scheme, the port and an address in the URL. The resolver
    /// checks names.
    fn checked_url(&self, url: &str) -> Result<Url, Failure> {
        let url =
            Url::parse(url).map_err(|_| Failure::new(StatusCode::BAD_REQUEST, "bad URL\n"))?;
        let refused = || Failure::new(StatusCode::FORBIDDEN, "");
        let port = url.port_or_known_default().ok_or_else(refused)?;
        let settings = &self.0.settings;
        let port_permitted = WEB_PORTS.contains(&port) || settings.extra_ports.contains(&port);
        let host = url.host_str().ok_or_else(refused)?;
        let address: Option<IpAddr> = host.trim_matches(['[', ']']).parse().ok();
        let address_permitted = address.is_none_or(|address| (settings.permits)(address));
        let scheme_permitted = matches!(url.scheme(), "http" | "https");
        if scheme_permitted && port_permitted && address_permitted {
            Ok(url)
        } else {
            Err(refused())
        }
    }

    /// Saves a body in a file with its hash as the name.
    async fn save(
        &self,
        mut response: reqwest::Response,
        url: &str,
    ) -> Result<(String, u64), Failure> {
        let partial = self.0.bodies.join(format!("partial-{}", Uuid::new_v4()));
        let result = self.write_body(&mut response, &partial, url).await;
        match result {
            Ok((sha256, size)) if size > 0 => {
                tokio::fs::rename(&partial, self.0.bodies.join(&sha256))
                    .await
                    .map(|()| (sha256, size))
                    .map_err(|error| save_failure(&error, size))
            }
            result => {
                let _ = tokio::fs::remove_file(&partial).await;
                result
            }
        }
    }

    async fn write_body(
        &self,
        response: &mut reqwest::Response,
        path: &Path,
        url: &str,
    ) -> Result<(String, u64), Failure> {
        let limits = self.0.settings.limits;
        let mut file = tokio::fs::File::create_new(path)
            .await
            .map_err(|error| save_failure(&error, 0))?;
        let mut hash = Context::new(&SHA256);
        let mut size = 0;
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => {
                    return Err(Failure {
                        size,
                        ..Failure::new(StatusCode::BAD_GATEWAY, "the download stopped\n")
                    });
                }
            };
            let length = chunk.len() as u64;
            size += length;
            let total = self.0.bytes.fetch_add(length, Ordering::Relaxed) + length;
            if size > limits.body_bytes || total > limits.total_bytes {
                self.0.recorder.limit("download_bytes", url);
                return Err(Failure {
                    size,
                    ..Failure::new(StatusCode::BAD_GATEWAY, "the download is too large\n")
                });
            }
            hash.update(&chunk);
            file.write_all(&chunk)
                .await
                .map_err(|error| save_failure(&error, size))?;
        }
        file.flush()
            .await
            .map_err(|error| save_failure(&error, size))?;
        Ok((hex(hash.finish().as_ref()), size))
    }

    async fn saved_body(&self, path: &Path) -> io::Result<Body> {
        let mut file = tokio::fs::File::open(path).await?;
        let (mut sender, body) = http_body_util::channel::Channel::<Bytes, io::Error>::new(4);
        tokio::spawn(async move {
            let mut chunk = vec![0; 64 * 1024];
            loop {
                match file.read(&mut chunk).await {
                    Ok(0) => return,
                    Ok(length) => {
                        let data = Bytes::copy_from_slice(&chunk[..length]);
                        if sender.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => {
                        sender.abort(error);
                        return;
                    }
                }
            }
        });
        Ok(web::from_channel(body))
    }
}

fn save_failure(error: &io::Error, size: u64) -> Failure {
    tracing::warn!(%error, "cannot save a download of the guest");
    Failure {
        size,
        ..Failure::new(StatusCode::BAD_GATEWAY, "")
    }
}

fn is_refused(error: &reqwest::Error) -> bool {
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.is::<Refused>() {
            return true;
        }
        source = cause.source();
    }
    false
}
