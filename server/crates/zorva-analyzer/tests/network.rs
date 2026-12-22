//! Services that the helper process gives to the guest.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::Redirect;
use axum::routing::{get, post};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use uuid::Uuid;
use zorva_analyzer::network::ca::RunCa;
use zorva_analyzer::network::proxy::{Proxy, ProxyLimits, ProxySettings};
use zorva_analyzer::network::{NetworkRecord, Recorder, simulated};
use zorva_core::deep_scan::ReportRequest;

const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("zorva-network-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn client(ca: &RunCa) -> reqwest::ClientBuilder {
    let root = reqwest::Certificate::from_pem(ca.certificate_pem().as_bytes()).unwrap();
    reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(root)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
}

/// Waits until the record has `count` requests.
async fn requests(recorder: &Recorder, count: usize) -> Vec<ReportRequest> {
    for _ in 0..200 {
        let requests = recorder.snapshot().requests;
        if requests.len() >= count {
            return requests;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no {count} requests: {:?}", recorder.snapshot());
}

fn lines(requests: &[ReportRequest]) -> Vec<String> {
    requests
        .iter()
        .map(|r| format!("{} {} {:?} {}", r.method, r.url, r.status, r.size))
        .collect()
}

#[tokio::test]
async fn simulated_web_services_answer_each_host() {
    let ca = Arc::new(RunCa::new().unwrap());
    let recorder = Recorder::default();
    let (plain, plain_address) = listener().await;
    let (tls, tls_address) = listener().await;
    tokio::spawn(simulated::http(plain, recorder.clone()));
    tokio::spawn(simulated::https(tls, ca.clone(), recorder.clone()));
    let client = client(&ca)
        .resolve("download.example.com", plain_address)
        .resolve("secure.example.com", tls_address)
        .build()
        .unwrap();

    let url = format!(
        "http://download.example.com:{}/x/install.sh?a=1",
        plain_address.port()
    );
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let script = response.text().await.unwrap();
    assert!(
        !script.contains('<'),
        "a shell can run the answer: {script}"
    );

    let url = format!("https://secure.example.com:{}/beacon", tls_address.port());
    let response = client.post(&url).body("data").send().await.unwrap();
    assert_eq!(response.status(), 200);
    // A connection to an address has no server name.
    let url = format!("https://127.0.0.1:{}/", tls_address.port());
    assert_eq!(client.get(&url).send().await.unwrap().status(), 200);

    let requests = requests(&recorder, 3).await;
    let urls: Vec<_> = requests
        .iter()
        .map(|r| (r.method.as_str(), r.url.as_str(), r.status))
        .collect();
    assert_eq!(
        urls,
        [
            (
                "GET",
                &*format!(
                    "http://download.example.com:{}/x/install.sh?a=1",
                    plain_address.port()
                ),
                Some(200)
            ),
            (
                "POST",
                &*format!("https://secure.example.com:{}/beacon", tls_address.port()),
                Some(200)
            ),
            (
                "GET",
                &*format!("https://127.0.0.1:{}/", tls_address.port()),
                Some(200)
            ),
        ]
    );
}

#[tokio::test]
async fn a_client_that_does_not_trust_the_ca_leaves_the_host_name() {
    let ca = Arc::new(RunCa::new().unwrap());
    let recorder = Recorder::default();
    let (https, address) = listener().await;
    tokio::spawn(simulated::https(https, ca, recorder.clone()));
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve("pinned.example.com", address)
        .build()
        .unwrap();
    let url = format!("https://pinned.example.com:{}/secret", address.port());
    assert!(client.get(url).send().await.is_err());
    let requests = requests(&recorder, 1).await;
    assert_eq!(
        lines(&requests),
        [format!(
            "CONNECT pinned.example.com:{} None 0",
            address.port()
        )]
    );
}

#[tokio::test]
async fn simulated_smtp_accepts_a_message() {
    let recorder = Recorder::default();
    let (smtp, address) = listener().await;
    tokio::spawn(simulated::smtp(smtp, recorder.clone()));
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            b"EHLO host\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.org>\r\nDATA\r\n\
              Subject: x\r\n\r\nstolen\r\n.\r\nQUIT\r\n",
        )
        .await
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    let codes: Vec<&str> = answer.lines().map(|line| &line[..3]).collect();
    assert_eq!(codes, ["220", "250", "250", "250", "354", "250", "221"]);
    assert_eq!(
        lines(&requests(&recorder, 1).await),
        ["MAIL mailto:b@example.org None 22"]
    );
}

fn dns_query(name: &str, kind: u8) -> Vec<u8> {
    let mut query = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).unwrap());
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, kind, 0, 1]);
    query
}

async fn ask(server: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    socket.send_to(query, server).await.unwrap();
    let mut answer = vec![0; 512];
    let wait = socket.recv(&mut answer);
    let length = tokio::time::timeout(Duration::from_millis(500), wait)
        .await
        .ok()?
        .unwrap();
    answer.truncate(length);
    Some(answer)
}

#[tokio::test]
async fn dns_gives_the_gateway_or_no_address() {
    let gateway = Ipv4Addr::new(10, 77, 0, 1);
    for address in [Some(gateway), None] {
        let recorder = Recorder::default();
        let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
        let server = socket.local_addr().unwrap();
        tokio::spawn(simulated::dns(socket, address, recorder.clone()));

        let answer = ask(server, &dns_query("C2.example.com", 1)).await.unwrap();
        assert_eq!(answer[..2], [0xab, 0xcd]);
        assert_eq!(answer[2] & 0x80, 0x80, "it is a response");
        if address.is_some() {
            assert_eq!(answer[3] & 0x0f, 0);
            assert_eq!(answer[7], 1, "one answer");
            assert_eq!(answer[answer.len() - 4..], gateway.octets());
        } else {
            assert_eq!(answer[3] & 0x0f, 3, "the name does not exist");
            assert_eq!(answer[7], 0);
        }
        // A client that gets an error for AAAA can stop the search for A.
        let answer = ask(server, &dns_query("c2.example.com", 28)).await.unwrap();
        assert_eq!(answer[7], 0);

        // Bad packets have no answer and do not stop the server.
        let mut pointer = dns_query("a", 1);
        pointer[12] = 0xc0;
        for bad in [&b""[..], b"abc", &[0xff; 40], &pointer, &answer] {
            assert_eq!(ask(server, bad).await, None, "{bad:?}");
        }
        assert!(
            ask(server, &dns_query("last.example.net", 16))
                .await
                .is_some()
        );
        assert_eq!(
            recorder.snapshot().dns_names,
            ["c2.example.com", "last.example.net"]
        );
    }
}

#[test]
fn the_record_has_limits() {
    let recorder = Recorder::default();
    for index in 0..5000 {
        recorder.dns(&format!("{index}.example.com"));
        recorder.request("GET", &"u".repeat(5000), Some(200), 1, None);
    }
    let record: NetworkRecord = recorder.snapshot();
    assert_eq!(record.dns_names.len(), 1000);
    assert_eq!(record.requests.len(), 1000);
    assert!(record.requests[0].url.len() <= 2048 + 3);
    let limits: Vec<&str> = record.limits.iter().map(|l| l.limit.as_str()).collect();
    assert_eq!(limits, ["dns_names", "requests"]);
}

struct Origin {
    ca: Arc<RunCa>,
    http: SocketAddr,
    https: SocketAddr,
}

/// A web server with HTTP and HTTPS.
async fn origin() -> Origin {
    let app = Router::new()
        .route("/tool", get(|| async { "#!/bin/sh\necho tool\n" }))
        .route("/redirect", get(|| async { Redirect::temporary("/tool") }))
        .route("/large", get(|| async { vec![b'x'; 200_000] }))
        .route(
            "/headers",
            get(|headers: axum::http::HeaderMap| async move { format!("{headers:?}") }),
        )
        .route("/upload", post(|| async { StatusCode::OK }));
    let ca = Arc::new(RunCa::new().unwrap());
    let (listener, http) = listener().await;
    tokio::spawn(async move { axum::serve(listener, app).await });
    // TLS in front of the same server.
    let (tls, https) = self::listener().await;
    let acceptor = tokio_rustls::TlsAcceptor::from(ca.server_config("127.0.0.1").unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = tls.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut plain = TcpStream::connect(http).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut plain).await;
            });
        }
    });
    Origin { ca, http, https }
}

struct ProxyFixture {
    client: reqwest::Client,
    recorder: Recorder,
    dir: TempDir,
    address: SocketAddr,
}

async fn proxy(origin: &Origin, limits: ProxyLimits, permits_localhost: bool) -> ProxyFixture {
    let ca = Arc::new(RunCa::new().unwrap());
    let recorder = Recorder::default();
    let dir = TempDir::new();
    let settings = ProxySettings {
        limits,
        permits: Arc::new(move |address: IpAddr| permits_localhost && address == LOCALHOST),
        // The test server uses random ports.
        extra_ports: vec![origin.http.port(), origin.https.port()],
        extra_roots: vec![
            reqwest::Certificate::from_pem(origin.ca.certificate_pem().as_bytes()).unwrap(),
        ],
    };
    let proxy = Proxy::new(settings, ca.clone(), recorder.clone(), dir.0.clone()).unwrap();
    let (listener, address) = listener().await;
    tokio::spawn(proxy.serve(listener));
    let client = client(&ca)
        .proxy(reqwest::Proxy::all(format!("http://{address}")).unwrap())
        .build()
        .unwrap();
    ProxyFixture {
        client,
        recorder,
        dir,
        address,
    }
}

const TOOL_SHA256: &str = "bf664cf84f00f6ed76164c8457fdeaf8e4dee547226e9ffcf8274e2d2246fed9";

#[tokio::test]
async fn proxy_records_the_url_and_the_hash_of_each_download() {
    let origin = origin().await;
    let proxy = proxy(&origin, ProxyLimits::default(), true).await;
    let http = format!("http://{}", origin.http);
    let https = format!("https://{}", origin.https);
    for url in [&http, &https] {
        let response = proxy
            .client
            .get(format!("{url}/tool"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "#!/bin/sh\necho tool\n");
    }
    let requests = requests(&proxy.recorder, 2).await;
    assert_eq!(
        lines(&requests),
        [
            format!("GET {http}/tool Some(200) 20"),
            format!("GET {https}/tool Some(200) 20"),
        ]
    );
    for request in &requests {
        assert_eq!(request.sha256.as_deref(), Some(TOOL_SHA256));
    }
    let files: Vec<String> = std::fs::read_dir(&proxy.dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files, [TOOL_SHA256]);
}

#[tokio::test]
async fn proxy_gives_redirects_to_the_client() {
    let origin = origin().await;
    let proxy = proxy(&origin, ProxyLimits::default(), true).await;
    let url = format!("http://{}", origin.http);
    let response = proxy
        .client
        .get(format!("{url}/redirect"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 307);
    assert_eq!(response.headers()["location"], "/tool");
    let response = proxy
        .client
        .head(format!("{url}/tool"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        lines(&requests(&proxy.recorder, 2).await),
        [
            format!("GET {url}/redirect Some(307) 0"),
            format!("HEAD {url}/tool Some(200) 0"),
        ]
    );
}

#[tokio::test]
async fn proxy_refuses_uploads() {
    let origin = origin().await;
    let proxy = proxy(&origin, ProxyLimits::default(), true).await;
    let url = format!("https://{}/upload", origin.https);
    let response = proxy.client.post(&url).body("secret").send().await.unwrap();
    assert_eq!(response.status(), 405);
    assert_eq!(
        lines(&requests(&proxy.recorder, 1).await),
        [format!("POST {url} Some(405) 0")]
    );
}

#[tokio::test]
async fn proxy_does_not_send_its_own_headers() {
    let origin = origin().await;
    let proxy = proxy(&origin, ProxyLimits::default(), true).await;
    let response = proxy
        .client
        .get(format!("http://{}/headers", origin.http))
        .header("user-agent", "curl/8")
        .header("proxy-authorization", "Basic eA==")
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    let headers = response.text().await.unwrap();
    assert!(headers.contains("curl/8"), "{headers}");
    for name in ["proxy-", "gzip", "via", "forwarded"] {
        assert!(!headers.contains(name), "{name} in {headers}");
    }
}

#[tokio::test]
async fn proxy_limits_the_size_and_the_number_of_downloads() {
    let origin = origin().await;
    let limits = ProxyLimits {
        body_bytes: 100_000,
        ..ProxyLimits::default()
    };
    let fixture = proxy(&origin, limits, true).await;
    let large = format!("http://{}/large", origin.http);
    let response = fixture.client.get(&large).send().await.unwrap();
    assert_eq!(response.status(), 502);
    let record = fixture.recorder.snapshot();
    assert_eq!(record.requests[0].sha256, None);
    assert_eq!(record.limits[0].limit, "download_bytes");
    assert_eq!(std::fs::read_dir(&fixture.dir.0).unwrap().count(), 0);

    let limits = ProxyLimits {
        total_bytes: 300_000,
        requests: 3,
        ..ProxyLimits::default()
    };
    let fixture = proxy(&origin, limits, true).await;
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(
            fixture
                .client
                .get(&large)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
        );
    }
    assert_eq!(codes, [200, 502, 502, 429]);
}

#[tokio::test]
async fn proxy_refuses_private_addresses_and_unusual_ports() {
    let origin = origin().await;
    let proxy = proxy(&origin, ProxyLimits::default(), false).await;
    // `localhost` needs the resolver. The other URLs have an address.
    for url in [
        format!("http://127.0.0.1:{}/tool", origin.http.port()),
        format!("http://localhost:{}/tool", origin.http.port()),
        format!("http://[::ffff:127.0.0.1]:{}/tool", origin.http.port()),
        format!("https://127.0.0.1:{}/tool", origin.https.port()),
        "http://127.0.0.1:25/".to_owned(),
    ] {
        let response = proxy.client.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 403, "{url}");
    }
    let record = proxy.recorder.snapshot();
    assert_eq!(record.requests.len(), 5);
    assert!(record.requests.iter().all(|r| r.status == Some(403)));
}

#[tokio::test]
async fn proxy_records_a_tunnel_without_readable_content() {
    let origin = origin().await;
    let proxy = proxy(&origin, ProxyLimits::default(), true).await;
    let mut stream = TcpStream::connect(proxy.address).await.unwrap();
    stream
        .write_all(b"CONNECT c2.example.com:443 HTTP/1.1\r\nHost: c2.example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut answer = vec![0; 12];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, b"HTTP/1.1 200");
    stream
        .write_all(b"SSH-2.0-custom\r\n\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        lines(&requests(&proxy.recorder, 1).await),
        ["CONNECT c2.example.com:443 None 0"]
    );
}
