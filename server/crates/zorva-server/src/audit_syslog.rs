//! Best-effort, authenticated RFC 5425 transport for fleet audit events.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::Semaphore;

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);
static DELIVERY_SLOTS: Semaphore = Semaphore::const_new(16);
static CLIENT: LazyLock<Result<Arc<rustls::ClientConfig>, String>> = LazyLock::new(|| {
    let read = |name: &str| {
        let path = std::env::var(name).map_err(|_| format!("{name} is not configured"))?;
        std::fs::read(path).map_err(|e| format!("cannot read {name}: {e}"))
    };
    let ca = read("ZORVA_AUDIT_SYSLOG_CA_PATH")?;
    let cert = read("ZORVA_AUDIT_SYSLOG_CERT_PATH")?;
    let key = read("ZORVA_AUDIT_SYSLOG_KEY_PATH")?;
    client_config(&ca, &cert, &key).map(Arc::new)
});

fn client_config(ca: &[u8], cert: &[u8], key: &[u8]) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    let authorities = CertificateDer::pem_slice_iter(ca)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid audit syslog CA: {e}"))?;
    if authorities.is_empty() {
        return Err("audit syslog CA file has no certificates".into());
    }
    for authority in authorities {
        roots
            .add(authority)
            .map_err(|e| format!("invalid audit syslog CA: {e}"))?;
    }
    let certs = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid audit syslog client certificate: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(key)
        .map_err(|e| format!("invalid audit syslog client key: {e}"))?;
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("invalid audit syslog identity: {e}"))
}

fn endpoint(target: &str) -> Result<(String, u16), String> {
    let url = reqwest::Url::parse(target).map_err(|_| "invalid syslog target URL")?;
    if url.scheme() != "tls"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "syslog target must be tls://host:port without credentials, path, query or fragment"
                .into(),
        );
    }
    let host = url
        .host_str()
        .ok_or("syslog target has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = url.port().unwrap_or(6514);
    if port == 0 {
        return Err("syslog port cannot be zero".into());
    }
    Ok((host, port))
}

pub(crate) fn validate_target(target: &str) -> Result<(), String> {
    endpoint(target).map(|_| ())
}

async fn send(
    target: &str,
    message: &str,
    config: Arc<rustls::ClientConfig>,
) -> Result<(), String> {
    let (host, port) = endpoint(target)?;
    let name = ServerName::try_from(host.clone()).map_err(|_| "invalid syslog TLS server name")?;
    let socket = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("syslog connection failed: {e}"))?;
    let mut stream = tokio_rustls::TlsConnector::from(config)
        .connect(name, socket)
        .await
        .map_err(|e| format!("syslog TLS handshake failed: {e}"))?;
    // RFC 5425 section 4.3.1 counts octets, not characters.
    let frame = format!("{} {message}", message.len());
    stream
        .write_all(frame.as_bytes())
        .await
        .map_err(|e| format!("syslog write failed: {e}"))?;
    stream
        .shutdown()
        .await
        .map_err(|e| format!("syslog shutdown failed: {e}"))?;
    Ok(())
}

pub(crate) fn dispatch(target: String, message: String) {
    let Ok(permit) = DELIVERY_SLOTS.try_acquire() else {
        tracing::warn!("audit syslog delivery dropped: concurrency limit reached");
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let result = match &*CLIENT {
            Ok(config) => tokio::time::timeout(
                DELIVERY_TIMEOUT,
                send(&target, &message, Arc::clone(config)),
            )
            .await
            .map_err(|_| "syslog delivery timed out".to_owned())
            .and_then(|result| result),
            Err(error) => Err(error.clone()),
        };
        if let Err(error) = result {
            tracing::warn!(%error, "audit syslog forwarding failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;
    use zorva_core::{DeviceCa, DeviceId, DeviceIdentityKey, verify_device_csr};

    #[test]
    fn validates_destination_and_credentials() {
        assert_eq!(
            endpoint("tls://example.com").unwrap(),
            ("example.com".into(), 6514)
        );
        assert_eq!(endpoint("tls://[::1]:1234").unwrap(), ("::1".into(), 1234));
        for bad in [
            "http://example.com",
            "tls://user@example.com",
            "tls://example.com/path",
            "tls://example.com?x=y",
            "tls://example.com:0",
        ] {
            assert!(endpoint(bad).is_err(), "accepted {bad}");
        }
        assert!(client_config(b"", b"", b"").is_err());
    }

    #[tokio::test]
    async fn sends_octet_counted_frame_over_mutually_authenticated_tls() {
        let ca = DeviceCa::generate().unwrap();
        let server_key = DeviceIdentityKey::generate(false).unwrap();
        let server_pub = verify_device_csr(&server_key.sign_csr(DeviceId::new())).unwrap();
        let server_cert = ca.issue_localhost_server_cert(&server_pub).unwrap();
        let server_config =
            crate::build_mtls_server_config(&ca, &server_cert, &server_key.pkcs8_pem()).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let client_key = DeviceIdentityKey::generate(false).unwrap();
        let client_id = DeviceId::new();
        let client_pub = verify_device_csr(&client_key.sign_csr(client_id)).unwrap();
        let client_cert = ca.issue_client_cert(client_id, &client_pub, 3600).unwrap();
        let config = Arc::new(
            client_config(
                ca.ca_cert_pem().as_bytes(),
                client_cert.cert_pem.as_bytes(),
                client_key.pkcs8_pem().as_bytes(),
            )
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let receiver = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            assert!(stream.get_ref().1.peer_certificates().is_some());
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        });
        let message = "<134>1 test café";
        send(&format!("tls://localhost:{port}"), message, config)
            .await
            .unwrap();
        assert_eq!(
            receiver.await.unwrap(),
            format!("{} {message}", message.len()).as_bytes()
        );
    }

    #[tokio::test]
    async fn rejects_untrusted_receiver() {
        let trusted = DeviceCa::generate().unwrap();
        let untrusted = DeviceCa::generate().unwrap();
        let server_key = DeviceIdentityKey::generate(false).unwrap();
        let server_pub = verify_device_csr(&server_key.sign_csr(DeviceId::new())).unwrap();
        let server_cert = untrusted.issue_localhost_server_cert(&server_pub).unwrap();
        let server_config =
            crate::build_mtls_server_config(&untrusted, &server_cert, &server_key.pkcs8_pem())
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let client_key = DeviceIdentityKey::generate(false).unwrap();
        let client_id = DeviceId::new();
        let client_pub = verify_device_csr(&client_key.sign_csr(client_id)).unwrap();
        let client_cert = trusted
            .issue_client_cert(client_id, &client_pub, 3600)
            .unwrap();
        let config = Arc::new(
            client_config(
                trusted.ca_cert_pem().as_bytes(),
                client_cert.cert_pem.as_bytes(),
                client_key.pkcs8_pem().as_bytes(),
            )
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let receiver = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(stream).await.is_err());
        });
        assert!(
            send(&format!("tls://localhost:{port}"), "message", config)
                .await
                .is_err()
        );
        receiver.await.unwrap();
    }
}
