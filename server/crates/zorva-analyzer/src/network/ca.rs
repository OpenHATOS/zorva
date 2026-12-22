//! Certificate authority of one run.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use super::NetworkError;

/// A CA that only the guest of one run trusts. Its key is never in a file.
pub struct RunCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
    certificate_pem: String,
    /// Key of all server certificates.
    server_key: KeyPair,
}

impl RunCa {
    /// Makes a CA with a new key.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] when the key or the certificate cannot be made.
    pub fn new() -> Result<Self, NetworkError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "Zorva analysis run");
        let key = || KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(certificate_error);
        let issuer = CertifiedIssuer::self_signed(params, key()?).map_err(certificate_error)?;
        Ok(Self {
            certificate_pem: issuer.pem(),
            issuer,
            server_key: key()?,
        })
    }

    /// CA certificate in PEM.
    #[must_use]
    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    /// Returns a TLS configuration with a certificate for `host`, a name or an
    /// address.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] when `host` is not valid.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, NetworkError> {
        let mut params =
            CertificateParams::new(vec![host.to_owned()]).map_err(certificate_error)?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params
            .signed_by(&self.server_key, &self.issuer)
            .map_err(certificate_error)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key.serialize_der()));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .map_err(certificate_error)?;
        Ok(Arc::new(config))
    }
}

fn certificate_error(error: impl std::fmt::Display) -> NetworkError {
    NetworkError::Certificate(error.to_string())
}
