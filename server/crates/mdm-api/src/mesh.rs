use crate::{
    ApiError, AppState, DeviceStore, fleet, parse_device_id, require_device_tls_identity,
    tls::TlsPeer,
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
};
use chrono::Utc;
use mdm_core::{
    AccessGrant, AdminSessionInfo, CheckId, CompiledPacketRule, DeviceId, DnsRecord,
    MeshCertRequest, MeshCertResponse, MeshNodeConfig, MeshProvider, MeshRegisterRequest,
    NetworkMapPayload, PrivateResource, PrivateResourceKind, SignedNetworkMap,
    allocate_overlay_ips, resolve_excepted_checks_for_device, sign_network_map,
};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Native Rust `WireGuard` coordination provider.
#[derive(Debug, Default)]
pub struct NativeWireGuardProvider;

impl MeshProvider for NativeWireGuardProvider {
    fn provider_name(&self) -> &'static str {
        "native-wireguard"
    }
}

#[derive(Debug, Default)]
pub(crate) struct MemoryMeshState {
    pub nodes: HashMap<DeviceId, MeshNodeConfig>,
    pub resources: HashMap<String, PrivateResource>,
    pub grants: HashMap<String, AccessGrant>,
    pub approved_subnets: HashMap<DeviceId, Vec<String>>,
    pub certs: Vec<MeshCertResponse>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApproveSubnetsRequest {
    pub subnets: Vec<String>,
}

/// Registers a device's `WireGuard` public key and endpoints and allocates overlay IPs (`POST /api/v1/mesh/register`).
///
/// # Errors
///
/// Returns [`ApiError`] if the device is unknown or validation fails.
pub(crate) async fn register_mesh_node(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Json(req): Json<MeshRegisterRequest>,
) -> Result<Json<MeshNodeConfig>, ApiError> {
    require_device_tls_identity(&state.store, req.device_id, peer).await?;
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let hostname = guard
                .devices
                .get(&req.device_id)
                .map(|d| d.record.hostname.clone())
                .ok_or_else(|| ApiError::NotFound(format!("device {} not found", req.device_id)))?;
            let node = build_mesh_node(req, &hostname, guard.mesh.nodes.values())?;
            guard.mesh.nodes.insert(node.device_id, node.clone());
            Ok(Json(node))
        }
        DeviceStore::Postgres(pool) => Ok(Json(register_postgres_node(pool, req).await?)),
    }
}

fn build_mesh_node<'a>(
    req: MeshRegisterRequest,
    hostname: &str,
    existing: impl Iterator<Item = &'a MeshNodeConfig>,
) -> Result<MeshNodeConfig, ApiError> {
    let mut used_v4 = HashSet::new();
    let mut used_v6 = HashSet::new();
    let mut previous = None;
    let label = req
        .magic_dns_label
        .unwrap_or_else(|| sanitize_dns_label(hostname));
    for node in existing {
        if node.device_id == req.device_id {
            previous = Some(node);
            continue;
        }
        if node.magic_dns_label == label {
            return Err(ApiError::BadRequest(
                "mesh DNS label is already in use".to_owned(),
            ));
        }
        used_v4.insert(node.ipv4_cgnat);
        used_v6.extend(node.ipv6_ula);
    }
    let (ipv4_cgnat, ipv6_ula) = if let Some(node) = previous {
        (node.ipv4_cgnat, node.ipv6_ula)
    } else {
        let (v4, v6) = (0..(1 << 22))
            .map(allocate_overlay_ips)
            .find(|(v4, v6)| !used_v4.contains(v4) && !used_v6.contains(v6))
            .ok_or_else(|| ApiError::BadRequest("mesh address pool is full".to_owned()))?;
        (v4, Some(v6))
    };
    let node = MeshNodeConfig {
        device_id: req.device_id,
        ipv4_cgnat,
        ipv6_ula,
        wireguard_pubkey: req.wireguard_pubkey,
        endpoints: req.endpoints,
        advertised_subnets: req.advertised_subnets,
        magic_dns_label: label,
    };
    node.validate()
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    Ok(node)
}

async fn register_postgres_node(
    pool: &sqlx::PgPool,
    req: MeshRegisterRequest,
) -> Result<MeshNodeConfig, ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    // Keep address selection and registration exclusive across server processes.
    sqlx::query("LOCK TABLE mesh_nodes IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let hostname: String = sqlx::query_scalar("SELECT hostname FROM devices WHERE id = $1")
        .bind(req.device_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound(format!("device {} not found", req.device_id)))?;
    let existing: Vec<sqlx::types::Json<MeshNodeConfig>> =
        sqlx::query_scalar("SELECT config FROM mesh_nodes")
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    let node = build_mesh_node(req, &hostname, existing.iter().map(|item| &item.0))?;
    sqlx::query(
        "INSERT INTO mesh_nodes (device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, magic_dns_label, config, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now()) ON CONFLICT (device_id) DO UPDATE SET
         wireguard_pubkey = EXCLUDED.wireguard_pubkey, magic_dns_label = EXCLUDED.magic_dns_label,
         config = EXCLUDED.config, updated_at = EXCLUDED.updated_at",
    )
    .bind(node.device_id.as_uuid())
    .bind(node.ipv4_cgnat.to_string())
    .bind(node.ipv6_ula.map(|ip| ip.to_string()))
    .bind(&node.wireguard_pubkey)
    .bind(&node.magic_dns_label)
    .bind(sqlx::types::Json(&node))
    .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(node)
}

/// Compiles and Ed25519-signs the device's posture-gated Network Map (`GET /api/v1/mesh/map/{id}`).
///
/// # Errors
///
/// Returns [`ApiError`] if the node is not registered or signing fails.
#[expect(
    clippy::too_many_lines,
    reason = "Evaluates RFC-0002 check predicates, active exceptions, group membership, and DNS/packet rules"
)]
pub(crate) async fn get_network_map(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Path(raw_id): Path<String>,
) -> Result<Json<SignedNetworkMap>, ApiError> {
    let device_id = parse_device_id(&raw_id)?;
    require_device_tls_identity(&state.store, device_id, peer).await?;
    let now = Utc::now();

    let payload = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let self_node =
                guard.mesh.nodes.get(&device_id).cloned().ok_or_else(|| {
                    ApiError::NotFound(format!("mesh node {device_id} not found"))
                })?;
            let dev_rec = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;

            let mut dev_status = dev_rec.record.status.clone();
            let latest_results: Vec<mdm_core::CheckResult> = guard
                .checks
                .latest
                .iter()
                .filter(|((did, _), _)| *did == device_id)
                .map(|(_, r)| r.clone())
                .collect();
            if !latest_results.is_empty() {
                dev_status.check_results = latest_results;
            }

            let all_exceptions: Vec<mdm_core::CheckException> =
                guard.exceptions.exceptions.values().cloned().collect();
            let group_ids: Vec<String> = guard
                .fleet
                .groups
                .values()
                .filter(|g| g.device_ids.contains(&device_id))
                .map(|g| g.group_id.clone())
                .collect();
            let group_names: Vec<String> = guard
                .fleet
                .groups
                .values()
                .filter(|g| g.device_ids.contains(&device_id))
                .flat_map(|g| std::iter::once(g.name.clone()).chain(g.tags.iter().cloned()))
                .collect();

            let excepted_ids: BTreeSet<CheckId> =
                resolve_excepted_checks_for_device(&all_exceptions, device_id, &group_ids, now)
                    .into_keys()
                    .collect();

            let mut allowed_peer_ids = HashSet::new();
            let mut packet_rules = Vec::new();
            let mut dns_records = vec![DnsRecord {
                fqdn: format!("{}.mesh.internal", self_node.magic_dns_label),
                ipv4: self_node.ipv4_cgnat,
                ipv6: self_node.ipv6_ula,
            }];

            for grant in guard.mesh.grants.values() {
                if grant.expires_at.is_some_and(|exp| exp <= now) {
                    continue;
                }
                let group_match = grant.source_groups.is_empty()
                    || grant
                        .source_groups
                        .iter()
                        .any(|sg| group_names.contains(sg) || group_ids.contains(sg));
                if !group_match {
                    continue;
                }
                if !grant.posture.matches_at(&dev_status, &excepted_ids, now) {
                    continue;
                }

                for res_id in &grant.destination_resources {
                    if let Some(res) = guard.mesh.resources.get(res_id) {
                        if res.kind == PrivateResourceKind::Node
                            && let Ok(peer_uuid) = uuid::Uuid::parse_str(&res.target)
                        {
                            let peer_id = DeviceId::from_uuid(peer_uuid);
                            if let Some(peer_node) = guard.mesh.nodes.get(&peer_id) {
                                allowed_peer_ids.insert(peer_id);
                                packet_rules.push(CompiledPacketRule {
                                    grant_id: grant.grant_id.clone(),
                                    destination: format!("{}/32", peer_node.ipv4_cgnat),
                                    ports: grant.ports.clone(),
                                });
                                if let Some(ref alias) = res.dns_alias {
                                    dns_records.push(DnsRecord {
                                        fqdn: alias.clone(),
                                        ipv4: peer_node.ipv4_cgnat,
                                        ipv6: peer_node.ipv6_ula,
                                    });
                                }
                            }
                        } else if res.kind == PrivateResourceKind::SubnetCidr {
                            packet_rules.push(CompiledPacketRule {
                                grant_id: grant.grant_id.clone(),
                                destination: res.target.clone(),
                                ports: grant.ports.clone(),
                            });
                        }
                    }
                }
            }

            let mut peers: Vec<MeshNodeConfig> = allowed_peer_ids
                .into_iter()
                .filter_map(|pid| guard.mesh.nodes.get(&pid).cloned())
                .collect();
            peers.sort_by_key(|p| p.device_id.as_uuid());
            for p in &peers {
                dns_records.push(DnsRecord {
                    fqdn: format!("{}.mesh.internal", p.magic_dns_label),
                    ipv4: p.ipv4_cgnat,
                    ipv6: p.ipv6_ula,
                });
            }

            NetworkMapPayload {
                self_node,
                peers,
                dns_records,
                packet_rules,
                compiled_at: now,
            }
        }
        DeviceStore::Postgres(_) => {
            return Err(ApiError::NotFound(
                "mesh postgres backing pending".to_owned(),
            ));
        }
    };

    let active_key = {
        let guard = state.signing_keys.read().await;
        guard.last().cloned().ok_or(ApiError::Internal)?
    };
    let signed = sign_network_map(&active_key, payload).map_err(|_| ApiError::Internal)?;
    Ok(Json(signed))
}

/// Lists all registered mesh nodes (admin-only).
pub(crate) async fn list_mesh_nodes(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<MeshNodeConfig>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(guard.mesh.nodes.values().cloned().collect()))
        }
        DeviceStore::Postgres(pool) => {
            let rows: Vec<sqlx::types::Json<MeshNodeConfig>> =
                sqlx::query_scalar("SELECT config FROM mesh_nodes ORDER BY magic_dns_label")
                    .fetch_all(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            Ok(Json(rows.into_iter().map(|row| row.0).collect()))
        }
    }
}

/// Approves advertised subnet router CIDRs for a mesh node (admin-only).
pub(crate) async fn approve_mesh_subnets(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(raw_id): Path<String>,
    Json(req): Json<ApproveSubnetsRequest>,
) -> Result<Json<MeshNodeConfig>, ApiError> {
    let device_id = parse_device_id(&raw_id)?;
    let updated = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .mesh
                .approved_subnets
                .insert(device_id, req.subnets.clone());
            let node =
                guard.mesh.nodes.get_mut(&device_id).ok_or_else(|| {
                    ApiError::NotFound(format!("mesh node {device_id} not found"))
                })?;
            node.advertised_subnets = req.subnets;
            node.clone()
        }
        DeviceStore::Postgres(_) => {
            return Err(ApiError::NotFound(
                "mesh postgres backing pending".to_owned(),
            ));
        }
    };
    fleet::record_fleet_audit(
        &state.store,
        Some(device_id),
        "mesh_subnets",
        &session.user.email,
        &format!(
            "approved subnets {:?} for node {device_id}",
            updated.advertised_subnets
        ),
    )
    .await;
    Ok(Json(updated))
}

/// Lists private resources (admin-only).
pub(crate) async fn list_resources(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<PrivateResource>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(guard.mesh.resources.values().cloned().collect()))
        }
        DeviceStore::Postgres(_) => Ok(Json(Vec::new())),
    }
}

/// Creates or updates a private resource (admin-only).
pub(crate) async fn upsert_resource(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Json(res): Json<PrivateResource>,
) -> Result<(StatusCode, Json<PrivateResource>), ApiError> {
    if res.resource_id.trim().is_empty() || res.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "resource_id and name must not be empty".to_owned(),
        ));
    }
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        guard
            .mesh
            .resources
            .insert(res.resource_id.clone(), res.clone());
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_resource",
        &session.user.email,
        &format!("upserted private resource {}", res.name),
    )
    .await;
    Ok((StatusCode::CREATED, Json(res)))
}

/// Deletes a private resource (admin-only).
pub(crate) async fn delete_resource(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        if guard.mesh.resources.remove(&id).is_none() {
            return Err(ApiError::NotFound(format!("resource {id} not found")));
        }
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_resource",
        &session.user.email,
        &format!("deleted private resource {id}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists posture-gated access grants (admin-only).
pub(crate) async fn list_grants(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<AccessGrant>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(guard.mesh.grants.values().cloned().collect()))
        }
        DeviceStore::Postgres(_) => Ok(Json(Vec::new())),
    }
}

/// Creates or updates a posture-gated access grant (admin-only).
pub(crate) async fn upsert_grant(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Json(grant): Json<AccessGrant>,
) -> Result<(StatusCode, Json<AccessGrant>), ApiError> {
    grant
        .validate()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        guard
            .mesh
            .grants
            .insert(grant.grant_id.clone(), grant.clone());
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_grant",
        &session.user.email,
        &format!("upserted access grant {}", grant.name),
    )
    .await;
    Ok((StatusCode::CREATED, Json(grant)))
}

/// Deletes a posture-gated access grant (admin-only).
pub(crate) async fn delete_grant(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        if guard.mesh.grants.remove(&id).is_none() {
            return Err(ApiError::NotFound(format!("grant {id} not found")));
        }
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_grant",
        &session.user.email,
        &format!("deleted access grant {id}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Issues a short-lived internal TLS certificate for an authorized `MagicDNS` FQDN (`POST /api/v1/mesh/certs`).
///
/// # Errors
///
/// Returns [`ApiError::Forbidden`] if the device is not authorized for `req.fqdn`.
pub(crate) async fn issue_mesh_cert(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Json(req): Json<MeshCertRequest>,
) -> Result<(StatusCode, Json<MeshCertResponse>), ApiError> {
    require_device_tls_identity(&state.store, req.device_id, peer).await?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || !fqdn.ends_with(".mesh.internal") {
        return Err(ApiError::BadRequest(
            "fqdn must end with .mesh.internal".to_owned(),
        ));
    }
    let authorized = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let Some(node) = guard.mesh.nodes.get(&req.device_id) else {
                return Err(ApiError::NotFound(format!(
                    "mesh node {} not found",
                    req.device_id
                )));
            };
            let own_fqdn = format!("{}.mesh.internal", node.magic_dns_label);
            fqdn == own_fqdn
        }
        DeviceStore::Postgres(_) => false,
    };
    if !authorized {
        return Err(ApiError::Forbidden(format!(
            "device {} is not authorized for certificate FQDN '{fqdn}'",
            req.device_id
        )));
    }
    let ttl = req.ttl_hours.unwrap_or(24);
    let (cert_pem, expires_at) = state
        .device_ca
        .issue_dns_server_cert_b64(&fqdn, &req.public_key_b64, ttl)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let resp = MeshCertResponse {
        cert_id: uuid::Uuid::new_v4().to_string(),
        device_id: req.device_id,
        fqdn: fqdn.clone(),
        cert_pem,
        ca_pem: state.device_ca.ca_cert_pem().to_owned(),
        expires_at,
    };
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        guard.mesh.certs.push(resp.clone());
    }
    fleet::record_fleet_audit(
        &state.store,
        Some(req.device_id),
        "mesh_cert",
        &req.device_id.to_string(),
        &format!("issued short-lived internal TLS cert for {fqdn}"),
    )
    .await;
    Ok((StatusCode::CREATED, Json(resp)))
}

/// Lists issued short-lived internal TLS certificates (admin-only).
pub(crate) async fn list_mesh_certs(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<MeshCertResponse>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(guard.mesh.certs.clone()))
        }
        DeviceStore::Postgres(_) => Ok(Json(Vec::new())),
    }
}

fn sanitize_dns_label(hostname: &str) -> String {
    let cleaned: String = hostname
        .chars()
        .filter_map(|c| {
            let lc = c.to_ascii_lowercase();
            if lc.is_ascii_alphanumeric() || lc == '-' {
                Some(lc)
            } else {
                None
            }
        })
        .take(63)
        .collect();
    if cleaned.is_empty() {
        "node".to_owned()
    } else {
        cleaned.trim_matches('-').to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use mdm_core::{
        AdminRole, CheckMode, CheckResult, CheckStatus, DeviceState, EnforcementOutcome,
        PolicyKeyRing, PosturePredicate, RequiredMeshState, verify_network_map,
    };
    use tower::ServiceExt;

    fn tls_peer(id: DeviceId) -> ConnectInfo<TlsPeer> {
        ConnectInfo(TlsPeer {
            fingerprint: Some(id.to_string()),
        })
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_mesh_registration_preserves_addresses() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        let app = build_router(state.clone(), &[]);
        let first = DeviceId::new();
        let second = DeviceId::new();
        let first_label = format!("mesh-{first}");
        let second_label = format!("mesh-{second}");
        crate::tests::register_test_device(&app, first, &first_label).await;
        crate::tests::register_test_device(&app, second, &second_label).await;
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required");
        };
        let register = |device_id, label: String| {
            register_postgres_node(
                pool,
                MeshRegisterRequest {
                    device_id,
                    wireguard_pubkey: "A".repeat(44),
                    endpoints: Vec::new(),
                    advertised_subnets: Vec::new(),
                    magic_dns_label: Some(label),
                },
            )
        };
        let (first_node, second_node) = tokio::try_join!(
            register(first, first_label.clone()),
            register(second, second_label),
        )
        .expect("concurrent registrations");
        assert_ne!(first_node.ipv4_cgnat, second_node.ipv4_cgnat);
        assert_ne!(first_node.ipv6_ula, second_node.ipv6_ula);
        let renamed = register(first, format!("renamed-{first}"))
            .await
            .expect("update");
        assert_eq!(first_node.ipv4_cgnat, renamed.ipv4_cgnat);
        assert_eq!(first_node.ipv6_ula, renamed.ipv6_ula);

        let now = Utc::now();
        let session = AdminSessionInfo {
            user: mdm_core::AdminUser {
                id: uuid::Uuid::new_v4(),
                email: "owner@example.test".to_owned(),
                display_name: "Owner".to_owned(),
                role: AdminRole::Owner,
                created_at: now,
            },
            csrf_token: String::new(),
            expires_at: now + chrono::Duration::minutes(5),
        };
        let Json(nodes) = list_mesh_nodes(State(state), Extension(session))
            .await
            .expect("registered nodes");
        assert!(nodes.contains(&renamed));
        assert!(nodes.contains(&second_node));
    }

    #[tokio::test]
    async fn mesh_map_requires_the_target_devices_certificate() {
        let state = AppState::default();
        let device_id = DeviceId::new();
        let other = DeviceId::new();
        add_certificates(&state, &[other]).await;
        let app = build_router(state, &[]);
        let uri = format!("/api/v1/mesh/map/{device_id}");
        for (peer, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(tls_peer(other)), StatusCode::FORBIDDEN),
        ] {
            let mut request = Request::get(&uri).body(Body::empty()).expect("request");
            if let Some(peer) = peer {
                request.extensions_mut().insert(peer);
            }
            assert_eq!(
                app.clone()
                    .oneshot(request)
                    .await
                    .expect("response")
                    .status(),
                expected
            );
        }
    }

    async fn add_certificates(state: &AppState, devices: &[DeviceId]) {
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store required")
        };
        let mut guard = mem.write().await;
        for &device_id in devices {
            let fingerprint = device_id.to_string();
            guard.certificates.insert(
                fingerprint.clone(),
                crate::StoredDeviceCert {
                    device_id,
                    fingerprint_sha256: fingerprint,
                    not_after: Utc::now() + chrono::Duration::hours(1),
                    revoked_at: None,
                },
            );
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests mesh registration, signed map verification, and RFC-0002 posture revocation"
    )]
    async fn mesh_map_signs_and_revokes_access_when_check_fails() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let ws = DeviceId::new();
        let db = DeviceId::new();
        crate::tests::register_test_device(&app, ws, "ws-mesh-01").await;
        crate::tests::register_test_device(&app, db, "db-mesh-01").await;

        add_certificates(&state, &[ws, db]).await;

        // Register both mesh nodes.
        for dev in [ws, db] {
            let reg = MeshRegisterRequest {
                device_id: dev,
                wireguard_pubkey: "A".repeat(44),
                endpoints: vec!["198.51.100.10:51820".to_owned()],
                advertised_subnets: vec![],
                magic_dns_label: None,
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/mesh/register")
                        .extension(tls_peer(dev))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&reg).expect("ser")))
                        .expect("req"),
                )
                .await
                .expect("call");
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Create private resource pointing to db node + posture-gated grant requiring disk.root_encrypted.
        let res = PrivateResource {
            resource_id: "res-db".to_owned(),
            name: "Prod DB".to_owned(),
            kind: PrivateResourceKind::Node,
            target: db.to_string(),
            dns_alias: Some("db.mesh.internal".to_owned()),
        };
        let r_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mesh/resources")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&res).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(r_resp.status(), StatusCode::CREATED);

        let disk_id = CheckId::parse("disk.root_encrypted").expect("id");
        let grant = AccessGrant {
            grant_id: "grant-db".to_owned(),
            name: "DB Access".to_owned(),
            source_groups: vec![],
            destination_resources: vec!["res-db".to_owned()],
            ports: vec!["tcp:5432".to_owned()],
            posture: PosturePredicate {
                require_state: Some(RequiredMeshState::Compliant),
                require_checks: vec![disk_id.clone()],
                allow_excepted: false,
                max_result_age_secs: None,
            },
            expires_at: None,
        };
        let g_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mesh/grants")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&grant).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(g_resp.status(), StatusCode::CREATED);

        // Give ws a passing disk.root_encrypted check + Compliant state.
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            if let Some(d) = guard.devices.get_mut(&ws) {
                d.record.status.state = DeviceState::Compliant;
            }
            guard.checks.latest.insert(
                (ws, disk_id.clone()),
                CheckResult {
                    check_id: disk_id.clone(),
                    status: CheckStatus::Pass,
                    mode: CheckMode::Enforce,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "LUKS2 encrypted".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: Utc::now(),
                    duration_ms: 3,
                },
            );
        }

        // Compliant ws receives db peer + packet rule + valid signature.
        let map_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/mesh/map/{ws}"))
                    .extension(tls_peer(ws))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(map_resp.status(), StatusCode::OK);
        let signed: SignedNetworkMap = serde_json::from_slice(
            &axum::body::to_bytes(map_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(signed.payload.peers.len(), 1);
        assert_eq!(signed.payload.packet_rules.len(), 1);

        let keys: Vec<_> = state
            .signing_keys
            .read()
            .await
            .iter()
            .map(|k| k.public_key())
            .collect();
        let keyring = PolicyKeyRing::from_keys(&keys).expect("ring");
        verify_network_map(&keyring, &signed).expect("valid map signature");

        // Flip disk.root_encrypted to Fail -> instant posture revocation!
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            if let Some(r) = guard.checks.latest.get_mut(&(ws, disk_id)) {
                r.status = CheckStatus::Fail;
            }
        }
        let revoked_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/mesh/map/{ws}"))
                    .extension(tls_peer(ws))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        let revoked_map: SignedNetworkMap = serde_json::from_slice(
            &axum::body::to_bytes(revoked_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(revoked_map.payload.peers, []);
        assert_eq!(revoked_map.payload.packet_rules, []);
    }
}
