//! `OpenAPI` representations of shared device-enrollment wire types.
//!
//! These types live on the server so the permissively licensed client does not
//! need to depend on `OpenAPI` tooling. Tests compare their fields to wire types.

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct DeviceCsrSchema {
    #[schema(format = "uuid")]
    device_id: String,
    public_key_b64: String,
    tpm_backed: bool,
    signature_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CsrEnrollRequestSchema {
    hostname: String,
    /// Platform, such as `fedora`.
    platform: String,
    /// Form factor, such as `desktop`.
    form_factor: String,
    csr: DeviceCsrSchema,
    wireguard_pubkey_b64: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct ClientCertBundleSchema {
    serial_hex: String,
    fingerprint_sha256: String,
    cert_pem: String,
    ca_cert_pem: String,
    #[schema(format = DateTime)]
    not_before: String,
    #[schema(format = DateTime)]
    not_after: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct WireGuardBootstrapSchema {
    #[schema(format = "uuid")]
    device_id: String,
    device_public_key_b64: String,
    address: String,
    server_public_key_b64: String,
    endpoint: String,
    private_management_url: String,
    #[schema(format = DateTime)]
    issued_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct SignedWireGuardBootstrapSchema {
    payload: WireGuardBootstrapSchema,
    key_id: String,
    signature_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CsrEnrollResponseSchema {
    enrollment: String,
    certificate: ClientCertBundleSchema,
    wireguard_bootstrap: Option<SignedWireGuardBootstrapSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CertRenewRequestSchema {
    current_fingerprint_sha256: String,
    csr: DeviceCsrSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe the device enrollment API")]
pub(crate) struct CertRenewResponseSchema {
    enrollment: String,
    certificate: ClientCertBundleSchema,
}
