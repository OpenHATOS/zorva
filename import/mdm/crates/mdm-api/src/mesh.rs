use crate::{ApiError, AppState, DeviceStore, fleet, parse_device_id};
use axum::{
    Extension, Json,
    extract::{Path, State},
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
    Json(req): Json<MeshRegisterRequest>,
) -> Result<Json<MeshNodeConfig>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let hostname = guard
                .devices
                .get(&req.device_id)
                .map(|d| d.record.hostname.clone())
                .ok_or_else(|| ApiError::NotFound(format!("device {} not found", req.device_id)))?;
            let slot_idx = u32::try_from(guard.mesh.nodes.len()).unwrap_or(0);
            let (existing_v4, existing_v6) = guard.mesh.nodes.get(&req.device_id).map_or_else(
                || allocate_overlay_ips(slot_idx),
                |n| {
                    (
                        n.ipv4_cgnat,
                        n.ipv6_ula
                            .unwrap_or_else(|| allocate_overlay_ips(slot_idx).1),
                    )
                },
            );
            let label = req
                .magic_dns_label
                .unwrap_or_else(|| sanitize_dns_label(&hostname));
            let node = MeshNodeConfig {
                device_id: req.device_id,
                ipv4_cgnat: existing_v4,
                ipv6_ula: Some(existing_v6),
                wireguard_pubkey: req.wireguard_pubkey,
                endpoints: req.endpoints,
                advertised_subnets: req.advertised_subnets,
                magic_dns_label: label,
            };
            node.validate()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            guard.mesh.nodes.insert(req.device_id, node.clone());
            Ok(Json(node))
        }
        DeviceStore::Postgres(_) => Err(ApiError::NotFound(
            "mesh postgres backing pending".to_owned(),
        )),
    }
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
    Path(raw_id): Path<String>,
) -> Result<Json<SignedNetworkMap>, ApiError> {
    let device_id = parse_device_id(&raw_id)?;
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
        DeviceStore::Postgres(_) => Ok(Json(Vec::new())),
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
    Json(req): Json<MeshCertRequest>,
) -> Result<(StatusCode, Json<MeshCertResponse>), ApiError> {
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
