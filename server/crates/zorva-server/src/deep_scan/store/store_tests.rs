//! Scenarios that must give the same result in the memory store and in PostgreSQL.

use std::str::FromStr as _;

use sqlx::PgPool;
use zorva_core::deep_scan::{HashListEntry, ListKind, ListSource, MAX_HASH_LIST_ENTRIES};

use super::*;
use crate::deep_scan::lookup::Hit;

/// A store with a list service.
struct Env {
    store: DeviceStore,
    service: Uuid,
    now: DateTime<Utc>,
}

/// Runs each scenario on the memory store and on PostgreSQL. The name of the inner module has
/// the text `postgres_`, which `scripts/test-server-postgres.sh` looks for.
macro_rules! scenarios {
    ($($name:ident),+ $(,)?) => {
        mod memory_store {
            $(#[tokio::test]
            async fn $name() {
                super::$name(super::Env::memory()).await;
            })+
        }
        mod postgres_store {
            $(#[tokio::test]
            #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
            async fn $name() {
                super::$name(super::Env::postgres().await).await;
            })+
        }
    };
}

scenarios!(
    malicious_adds_a_deny_entry_and_clean_adds_an_allow_entry_for_seven_days,
    suspicious_and_unknown_add_no_entry,
    the_document_has_the_entries_of_all_sources,
    each_change_increases_the_version_one_time,
    an_expired_entry_is_not_in_the_document,
    a_verdict_change_of_one_tenant_does_not_change_another_tenant,
    a_verdict_change_replaces_the_analysis_entry,
    a_verdict_change_needs_a_report,
    a_submission_without_encrypted_object_is_pending_admin,
    a_request_sample_needs_the_tenant_and_a_waiting_submission,
    a_device_can_start_its_own_upload_again,
    another_tenant_does_not_get_the_verdict_or_the_job,
    only_the_tenant_of_a_submission_can_confirm_the_upload,
    the_verdict_of_a_script_names_its_downloads,
    downloads_from_a_simulated_network_are_not_shown,
    entry_50001_is_refused,
    a_lookup_entry_expires_after_30_days,
    a_result_replaces_a_lookup_entry,
    each_tenant_gets_its_own_lookup_entry,
    a_late_answer_does_not_change_a_result,
    lookup_entries_have_their_own_limit,
);

fn microseconds(at: DateTime<Utc>) -> DateTime<Utc> {
    // PostgreSQL stores microseconds.
    DateTime::from_timestamp_micros(at.timestamp_micros()).unwrap()
}

impl Env {
    fn memory() -> Self {
        Self {
            store: crate::AppState::default().store,
            service: Uuid::new_v4(),
            now: microseconds(Utc::now()),
        }
    }

    async fn postgres() -> Self {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
        let pool = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let service = Uuid::new_v4();
        let env = Self {
            store: DeviceStore::Postgres(pool),
            service,
            now: microseconds(Utc::now()),
        };
        add_service(
            &env.store,
            &ServiceRecord {
                service_id: service,
                name: "test".into(),
                fingerprint_sha256: service.to_string(),
                age_recipient: "age1test".into(),
                created_at: env.now,
            },
        )
        .await
        .unwrap();
        env
    }

    async fn tenant(&self) -> Uuid {
        let id = Uuid::new_v4();
        if let DeviceStore::Postgres(pool) = &self.store {
            sqlx::query("INSERT INTO tenants (id, slug, display_name) VALUES ($1, $2, 'Test')")
                .bind(id)
                .bind(id.to_string())
                .execute(pool)
                .await
                .unwrap();
        }
        id
    }

    async fn begin(&self, tenant: Uuid, device: DeviceId, req: &SubmissionRequest) -> BeginOutcome {
        begin_submission(
            &self.store,
            tenant,
            &Submitter::Device(device),
            req,
            self.now,
        )
        .await
        .unwrap()
    }

    async fn uploaded(
        &self,
        tenant: Uuid,
        submission_id: Uuid,
        device: DeviceId,
    ) -> Result<Uuid, ApiError> {
        let submitter = Submitter::Device(device);
        mark_uploaded(
            &self.store,
            tenant,
            submission_id,
            &submitter,
            None,
            self.now,
        )
        .await
    }

    /// Submits a hash, runs the analysis and stores a report with the verdict.
    async fn analysed(&self, tenant: Uuid, sha256: &Sha256Hex, verdict: Verdict) -> Uuid {
        self.analysed_with(tenant, sha256, verdict, serde_json::Value::Null)
            .await
    }

    async fn analysed_with(
        &self,
        tenant: Uuid,
        sha256: &Sha256Hex,
        verdict: Verdict,
        details: serde_json::Value,
    ) -> Uuid {
        let device = DeviceId::new();
        let BeginOutcome::NeedsUpload { submission_id } =
            self.begin(tenant, device, &request(sha256)).await
        else {
            panic!("expected an upload");
        };
        let job_id = self.uploaded(tenant, submission_id, device).await.unwrap();
        let job = lease_job(&self.store, self.service, self.now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.job_id, job_id);
        let report = AnalysisReport {
            verdict,
            rule_verdict: verdict,
            ai_verdict: None,
            summary: "test".into(),
            details,
        };
        complete_job(&self.store, job_id, self.service, &report, self.now)
            .await
            .unwrap();
        job_id
    }

    async fn document(&self, tenant: Uuid) -> (u64, Vec<HashListEntry>) {
        self.document_at(tenant, self.now).await
    }

    async fn document_at(&self, tenant: Uuid, at: DateTime<Utc>) -> (u64, Vec<HashListEntry>) {
        let document = list_document(&self.store, tenant, at).await.unwrap();
        assert_eq!(document.tenant_id, tenant.to_string());
        assert_eq!(
            document.version,
            list_version(&self.store, tenant).await.unwrap()
        );
        (document.version, document.entries)
    }

    async fn put(&self, tenant: Uuid, entry: &HashListEntry) -> Option<HashListEntry> {
        put_entry(&self.store, tenant, entry, "admin@example.org", self.now)
            .await
            .unwrap()
    }

    async fn change(
        &self,
        tenant: Uuid,
        sha256: &Sha256Hex,
        verdict: Verdict,
    ) -> Result<Verdict, ApiError> {
        let change = VerdictChange {
            sha256,
            verdict,
            reason: "checked",
            admin: "admin@example.org",
        };
        override_verdict(&self.store, tenant, change, self.now).await
    }

    async fn verdict(&self, tenant: Uuid, sha256: &Sha256Hex) -> Option<Verdict> {
        latest_verdict(&self.store, tenant, sha256)
            .await
            .unwrap()
            .map(|(_, verdict)| verdict)
    }
}

fn hash(value: u128) -> Sha256Hex {
    Sha256Hex::from_str(&format!("{value:064x}")).unwrap()
}

fn request(sha256: &Sha256Hex) -> SubmissionRequest {
    SubmissionRequest {
        sha256: sha256.clone(),
        size: 10,
        encrypted_sha256: Some(hash(0xe)),
        encrypted_size: Some(100),
        file_type: None,
        source: SubmissionSource::Quarantine,
        source_url: None,
        path: Some("/home/sam/tool.bin".into()),
        interpreter: None,
    }
}

fn hash_only(sha256: &Sha256Hex) -> SubmissionRequest {
    SubmissionRequest {
        encrypted_sha256: None,
        encrypted_size: None,
        ..request(sha256)
    }
}

fn entry(sha256: &Sha256Hex, kind: ListKind, source: ListSource) -> HashListEntry {
    HashListEntry {
        sha256: sha256.clone(),
        kind,
        source,
        expires_at: None,
        note: None,
    }
}

async fn malicious_adds_a_deny_entry_and_clean_adds_an_allow_entry_for_seven_days(env: Env) {
    let tenant = env.tenant().await;
    env.analysed(tenant, &hash(1), Verdict::Malicious).await;
    env.analysed(tenant, &hash(2), Verdict::Clean).await;
    let allow = HashListEntry {
        expires_at: Some(env.now + Duration::days(7)),
        ..entry(&hash(2), ListKind::Allow, ListSource::Analysis)
    };
    let deny = entry(&hash(1), ListKind::Deny, ListSource::Analysis);
    assert_eq!(env.document(tenant).await, (2, vec![deny, allow]));
}

async fn suspicious_and_unknown_add_no_entry(env: Env) {
    let tenant = env.tenant().await;
    env.analysed(tenant, &hash(1), Verdict::Suspicious).await;
    env.analysed(tenant, &hash(2), Verdict::Unknown).await;
    assert_eq!(env.document(tenant).await, (0, Vec::new()));
}

/// An administrator entry can expire while the device has no new list. Then the entry of the
/// analysis must be on the device.
async fn the_document_has_the_entries_of_all_sources(env: Env) {
    let tenant = env.tenant().await;
    let allow = entry(&hash(1), ListKind::Allow, ListSource::Admin);
    let deny = entry(&hash(1), ListKind::Deny, ListSource::Analysis);
    env.put(tenant, &allow).await;
    env.analysed(tenant, &hash(1), Verdict::Malicious).await;
    let both = vec![allow.clone(), deny.clone()];
    assert_eq!(env.document(tenant).await, (2, both));

    // The administrator sees both entries.
    let listed = list_entries(&env.store, tenant).await.unwrap();
    let mut origins: Vec<_> = listed
        .iter()
        .map(|listed| (listed.entry.clone(), listed.created_by.as_deref()))
        .collect();
    origins.sort_by_key(|(_, created_by)| created_by.is_none());
    assert_eq!(
        origins,
        vec![
            (allow.clone(), Some("admin@example.org")),
            (deny.clone(), None)
        ]
    );

    // An administrator entry that expired is not in the document.
    let expired = HashListEntry {
        expires_at: Some(env.now),
        ..allow
    };
    env.put(tenant, &expired).await;
    assert_eq!(env.document(tenant).await, (3, vec![deny.clone()]));

    // The order of the entries has no effect.
    let tenant = env.tenant().await;
    env.analysed(tenant, &hash(1), Verdict::Malicious).await;
    let allow = entry(&hash(1), ListKind::Allow, ListSource::Admin);
    env.put(tenant, &allow).await;
    assert_eq!(env.document(tenant).await, (2, vec![allow, deny]));
}

async fn each_change_increases_the_version_one_time(env: Env) {
    let tenant = env.tenant().await;
    let deny = entry(&hash(1), ListKind::Deny, ListSource::Admin);
    assert_eq!(env.put(tenant, &deny).await, None);
    assert_eq!(env.document(tenant).await.0, 1);
    // The same entry again is no change.
    assert_eq!(env.put(tenant, &deny).await, Some(deny.clone()));
    assert_eq!(env.document(tenant).await.0, 1);
    let allow = entry(&hash(1), ListKind::Allow, ListSource::Admin);
    assert_eq!(env.put(tenant, &allow).await, Some(deny));
    assert_eq!(env.document(tenant).await.0, 2);

    let (second, third) = (
        entry(&hash(2), ListKind::Deny, ListSource::Admin),
        entry(&hash(3), ListKind::Deny, ListSource::Admin),
    );
    tokio::join!(env.put(tenant, &second), env.put(tenant, &third));
    let (version, entries) = env.document(tenant).await;
    assert_eq!((version, entries.len()), (4, 3));

    let removed = delete_entry(&env.store, tenant, &hash(1)).await.unwrap();
    assert_eq!(removed, vec![allow]);
    assert_eq!(env.document(tenant).await.0, 5);
    let removed = delete_entry(&env.store, tenant, &hash(1)).await.unwrap();
    assert_eq!(removed, Vec::new());
    assert_eq!(env.document(tenant).await.0, 5);
}

async fn an_expired_entry_is_not_in_the_document(env: Env) {
    let tenant = env.tenant().await;
    let short = HashListEntry {
        expires_at: Some(env.now + Duration::hours(1)),
        ..entry(&hash(1), ListKind::Allow, ListSource::Admin)
    };
    env.put(tenant, &short).await;
    assert_eq!(env.document(tenant).await.1, vec![short]);
    let later = env.now + Duration::hours(1);
    assert_eq!(env.document_at(tenant, later).await, (1, Vec::new()));
}

async fn a_verdict_change_of_one_tenant_does_not_change_another_tenant(env: Env) {
    let (one, two) = (env.tenant().await, env.tenant().await);
    let job = env.analysed(one, &hash(1), Verdict::Malicious).await;
    let other = env.analysed(two, &hash(1), Verdict::Malicious).await;
    assert_eq!(
        env.change(one, &hash(1), Verdict::Clean).await.unwrap(),
        Verdict::Malicious
    );
    assert_eq!(env.verdict(one, &hash(1)).await, Some(Verdict::Clean));
    assert_eq!(env.verdict(two, &hash(1)).await, Some(Verdict::Malicious));
    for (tenant, verdict) in [(one, Verdict::Clean), (two, Verdict::Malicious)] {
        let jobs = list_jobs(&env.store, tenant, 10).await.unwrap();
        assert_eq!(
            jobs[0].verdict,
            Some(verdict),
            "the list shows the verdict in effect"
        );
    }
    let change = get_job(&env.store, one, job)
        .await
        .unwrap()
        .unwrap()
        .verdict_change;
    let expected = VerdictOverride {
        verdict: Verdict::Clean,
        reason: "checked".into(),
        changed_by: "admin@example.org".into(),
        changed_at: env.now,
    };
    assert_eq!(change, Some(expected));
    let detail = get_job(&env.store, two, other).await.unwrap().unwrap();
    assert_eq!(detail.verdict_change, None);
    assert_eq!(env.document(one).await.1[0].kind, ListKind::Allow);
    let (version, entries) = env.document(two).await;
    assert_eq!((version, entries[0].kind), (1, ListKind::Deny));
    // A new submission gets the verdict of the administrator.
    let known = env.begin(one, DeviceId::new(), &request(&hash(1))).await;
    assert!(matches!(
        known,
        BeginOutcome::Known {
            verdict: Verdict::Clean,
            ..
        }
    ));
}

async fn a_verdict_change_replaces_the_analysis_entry(env: Env) {
    let tenant = env.tenant().await;
    env.analysed(tenant, &hash(1), Verdict::Malicious).await;
    env.change(tenant, &hash(1), Verdict::Clean).await.unwrap();
    // The decision of an administrator does not expire.
    let allow = entry(&hash(1), ListKind::Allow, ListSource::Analysis);
    assert_eq!(env.document(tenant).await, (2, vec![allow]));
    assert_eq!(
        env.change(tenant, &hash(1), Verdict::Suspicious)
            .await
            .unwrap(),
        Verdict::Clean
    );
    assert_eq!(env.document(tenant).await, (3, Vec::new()));
}

async fn a_verdict_change_needs_a_report(env: Env) {
    let (one, two) = (env.tenant().await, env.tenant().await);
    env.analysed(one, &hash(1), Verdict::Malicious).await;
    assert!(matches!(
        env.change(two, &hash(1), Verdict::Clean).await,
        Err(ApiError::NotFound(_))
    ));
    assert_eq!(env.document(two).await, (0, Vec::new()));
}

async fn a_submission_without_encrypted_object_is_pending_admin(env: Env) {
    let tenant = env.tenant().await;
    let device = DeviceId::new();
    let outcome = env.begin(tenant, device, &hash_only(&hash(1))).await;
    let BeginOutcome::PendingAdmin { submission_id } = outcome else {
        panic!("expected pending_admin, got {outcome:?}");
    };
    // The device asks again and gets the same submission.
    assert_eq!(
        env.begin(tenant, device, &hash_only(&hash(1))).await,
        outcome
    );
    let waiting = list_approvals(&env.store, tenant, Approval::Pending, 10)
        .await
        .unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].submission_id, submission_id);
    assert_eq!(waiting[0].device_id, device.as_uuid());
    assert_eq!(waiting[0].size, 10);
    assert_eq!(waiting[0].path.as_deref(), Some("/home/sam/tool.bin"));
    // There is no object, so an analysis cannot start.
    assert!(matches!(
        env.uploaded(tenant, submission_id, device).await,
        Err(ApiError::Conflict(_))
    ));

    assert_eq!(
        request_sample(&env.store, tenant, submission_id, "admin@example.org")
            .await
            .unwrap(),
        device
    );
    let requested = list_approvals(&env.store, tenant, Approval::Requested, 10)
        .await
        .unwrap();
    assert_eq!(
        requested[0].requested_by.as_deref(),
        Some("admin@example.org")
    );

    let BeginOutcome::NeedsUpload {
        submission_id: upload,
    } = env.begin(tenant, device, &request(&hash(1))).await
    else {
        panic!("expected an upload");
    };
    env.uploaded(tenant, upload, device).await.unwrap();
    let uploaded = list_approvals(&env.store, tenant, Approval::Uploaded, 10)
        .await
        .unwrap();
    assert_eq!(uploaded.len(), 1);
    assert_eq!(uploaded[0].submission_id, submission_id);
}

async fn a_request_sample_needs_the_tenant_and_a_waiting_submission(env: Env) {
    let (one, two) = (env.tenant().await, env.tenant().await);
    let device = DeviceId::new();
    let BeginOutcome::PendingAdmin { submission_id } =
        env.begin(one, device, &hash_only(&hash(1))).await
    else {
        panic!("expected pending_admin");
    };
    assert!(matches!(
        request_sample(&env.store, two, submission_id, "admin@example.org").await,
        Err(ApiError::Forbidden(_))
    ));
    assert!(matches!(
        request_sample(&env.store, two, Uuid::new_v4(), "admin@example.org").await,
        Err(ApiError::NotFound(_))
    ));
    assert_eq!(
        list_approvals(&env.store, two, Approval::Pending, 10)
            .await
            .unwrap(),
        Vec::new()
    );
    let BeginOutcome::NeedsUpload { submission_id } =
        env.begin(one, device, &request(&hash(2))).await
    else {
        panic!("expected an upload");
    };
    assert!(matches!(
        request_sample(&env.store, one, submission_id, "admin@example.org").await,
        Err(ApiError::Conflict(_))
    ));
    // A known hash needs no approval.
    env.uploaded(one, submission_id, device).await.unwrap();
    assert!(matches!(
        env.begin(one, DeviceId::new(), &hash_only(&hash(2))).await,
        BeginOutcome::Pending { .. }
    ));
}

async fn a_device_can_start_its_own_upload_again(env: Env) {
    let tenant = env.tenant().await;
    let (device, other) = (DeviceId::new(), DeviceId::new());
    let BeginOutcome::NeedsUpload { submission_id: old } =
        env.begin(tenant, device, &request(&hash(1))).await
    else {
        panic!("expected an upload");
    };
    let BeginOutcome::Pending {
        submission_id: waiting,
    } = env.begin(tenant, other, &request(&hash(1))).await
    else {
        panic!("another device must wait");
    };
    let BeginOutcome::NeedsUpload { submission_id: new } =
        env.begin(tenant, device, &request(&hash(1))).await
    else {
        panic!("the same device can start again");
    };
    // Only the submission with the open upload starts the analysis.
    for (submission, from) in [(old, device), (waiting, other)] {
        assert!(matches!(
            env.uploaded(tenant, submission, from).await,
            Err(ApiError::Conflict(_))
        ));
    }
    env.uploaded(tenant, new, device).await.unwrap();
}

async fn another_tenant_does_not_get_the_verdict_or_the_job(env: Env) {
    let (one, two) = (env.tenant().await, env.tenant().await);
    let job_id = env.analysed(one, &hash(1), Verdict::Malicious).await;
    assert_eq!(env.verdict(two, &hash(1)).await, None);
    assert!(get_job(&env.store, two, job_id).await.unwrap().is_none());
    assert!(matches!(
        env.begin(two, DeviceId::new(), &hash_only(&hash(1))).await,
        BeginOutcome::PendingAdmin { .. }
    ));
    // Its own upload gives its own job (RFC-0010-R37). Until the end of that job, the answers do
    // not tell that the server knows the file.
    let device = DeviceId::new();
    let BeginOutcome::NeedsUpload { submission_id } =
        env.begin(two, device, &request(&hash(1))).await
    else {
        panic!("expected an upload");
    };
    let own = env.uploaded(two, submission_id, device).await.unwrap();
    assert_ne!(own, job_id);
    assert!(matches!(
        env.begin(two, DeviceId::new(), &request(&hash(1))).await,
        BeginOutcome::Pending { .. }
    ));
    assert_eq!(env.verdict(two, &hash(1)).await, None);
    assert_eq!(env.document(two).await, (0, Vec::new()));
}

async fn only_the_tenant_of_a_submission_can_confirm_the_upload(env: Env) {
    let (one, two) = (env.tenant().await, env.tenant().await);
    // The device moves to another tenant during the upload.
    let device = DeviceId::new();
    let BeginOutcome::NeedsUpload { submission_id } =
        env.begin(one, device, &request(&hash(1))).await
    else {
        panic!("expected an upload");
    };
    assert!(matches!(
        env.uploaded(two, submission_id, device).await,
        Err(ApiError::Forbidden(_))
    ));
    assert_eq!(list_jobs(&env.store, one, 10).await.unwrap(), Vec::new());
    env.uploaded(one, submission_id, device).await.unwrap();
}

async fn entry_50001_is_refused(env: Env) {
    let tenant = env.tenant().await;
    let count = u128::try_from(MAX_HASH_LIST_ENTRIES).unwrap();
    let first = HashListEntry {
        expires_at: Some(env.now + Duration::hours(1)),
        ..entry(&hash(1), ListKind::Deny, ListSource::Admin)
    };
    env.put(tenant, &first).await;
    if let DeviceStore::Postgres(pool) = &env.store {
        sqlx::query(
            "INSERT INTO hash_list_entries (tenant_id, sha256, source, kind, created_at)
             SELECT $1, lpad(to_hex(n), 64, '0'), 'admin', 'deny', $2 FROM generate_series(2, $3) n",
        )
        .bind(tenant)
        .bind(env.now)
        .bind(i32::try_from(count).unwrap())
        .execute(pool)
        .await
        .unwrap();
    } else {
        for n in 2..=count {
            env.put(tenant, &entry(&hash(n), ListKind::Deny, ListSource::Admin))
                .await;
        }
    }
    let next = entry(&hash(count + 1), ListKind::Deny, ListSource::Admin);
    let put = |at| put_entry(&env.store, tenant, &next, "admin@example.org", at);
    assert!(matches!(put(env.now).await, Err(ApiError::Conflict(_))));
    // A full list does not refuse the report of an analysis.
    env.analysed(tenant, &hash(count + 2), Verdict::Malicious)
        .await;
    assert_eq!(env.document(tenant).await.1.len(), MAX_HASH_LIST_ENTRIES);
    // A change of an entry that exists is possible.
    env.put(tenant, &entry(&hash(2), ListKind::Allow, ListSource::Admin))
        .await;
    // An expired entry makes room.
    put(env.now + Duration::hours(2)).await.unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_two_changes_at_the_same_time_cannot_exceed_the_limit() {
    let env = Env::postgres().await;
    let DeviceStore::Postgres(pool) = env.store.clone() else {
        panic!("expected PostgreSQL");
    };
    let tenant = env.tenant().await;
    env.put(tenant, &entry(&hash(1), ListKind::Deny, ListSource::Admin))
        .await;
    let insert = "INSERT INTO hash_list_entries (tenant_id, sha256, source, kind, created_at)
         SELECT $1, lpad(to_hex(n), 64, '0'), 'admin', 'deny', now() FROM generate_series($2, $3) n";
    let count = i32::try_from(MAX_HASH_LIST_ENTRIES).unwrap();
    sqlx::query(insert)
        .bind(tenant)
        .bind(2)
        .bind(count - 1)
        .execute(&pool)
        .await
        .unwrap();

    // The first change has the lock and adds the last entry.
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM hash_list_versions WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant)
        .execute(&mut *first)
        .await
        .unwrap();
    sqlx::query(insert)
        .bind(tenant)
        .bind(count)
        .bind(count)
        .execute(&mut *first)
        .await
        .unwrap();
    let store = env.store.clone();
    let second = tokio::spawn(async move {
        let sha256 = hash(u128::try_from(MAX_HASH_LIST_ENTRIES).unwrap() + 1);
        let entry = entry(&sha256, ListKind::Deny, ListSource::Admin);
        put_entry(&store, tenant, &entry, "admin@example.org", Utc::now()).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    first.commit().await.unwrap();
    assert!(matches!(second.await.unwrap(), Err(ApiError::Conflict(_))));
}

fn network_details(profile: &str, count: usize) -> serde_json::Value {
    let mut requests: Vec<_> = (0..count)
        .map(|n| {
            serde_json::json!({ "method": "GET", "url": format!("https://example.org/{n}"),
                "status": 200, "size": 1, "sha256": hash(n as u128) })
        })
        .collect();
    // A request without content and a repeated request are not downloads.
    requests.insert(
        0,
        serde_json::json!({ "method": "HEAD", "url": "https://example.org/", "status": 200,
            "size": 0, "sha256": null }),
    );
    requests.insert(1, requests[1].clone());
    serde_json::json!({ "dynamic": { "network_profile": profile, "requests": requests } })
}

async fn the_verdict_of_a_script_names_its_downloads(env: Env) {
    let (tenant, other) = (env.tenant().await, env.tenant().await);
    let script = hash(900);
    env.analysed_with(
        tenant,
        &script,
        Verdict::Clean,
        network_details("proxied", 30),
    )
    .await;
    let found = script_downloads(&env.store, tenant, &script).await.unwrap();
    assert_eq!(found.len(), 20);
    assert_eq!(found[0].url, "https://example.org/0");
    assert_eq!(found[0].sha256, hash(0).as_str());
    assert_eq!(found[1].url, "https://example.org/1");
    assert_eq!(
        script_downloads(&env.store, other, &script).await.unwrap(),
        []
    );
    let without_run = hash(901);
    env.analysed(tenant, &without_run, Verdict::Clean).await;
    assert_eq!(
        script_downloads(&env.store, tenant, &without_run)
            .await
            .unwrap(),
        []
    );
}

/// The analysis service makes the content of a simulated network.
async fn downloads_from_a_simulated_network_are_not_shown(env: Env) {
    let tenant = env.tenant().await;
    let script = hash(902);
    env.analysed_with(
        tenant,
        &script,
        Verdict::Clean,
        network_details("simulated", 2),
    )
    .await;
    assert_eq!(
        script_downloads(&env.store, tenant, &script).await.unwrap(),
        []
    );
}

/// Samples from before the migration have a different object key, so their jobs cannot end.
#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_migration_drops_unfinished_jobs() {
    let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
    let admin = PgPool::connect(&url).await.unwrap();
    let name = format!("migration_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let options = sqlx::postgres::PgConnectOptions::from_str(&url).unwrap();
    let pool = PgPool::connect_with(options.database(&name).options([("search_path", "public")]))
        .await
        .unwrap();
    let all = sqlx::migrate!("./migrations");
    let old = all.iter().filter(|step| step.version < 43).cloned();
    sqlx::migrate::Migrator::with_migrations(old.collect())
        .run(&pool)
        .await
        .unwrap();
    for (sha256, job_state) in [("a", "queued"), ("b", "leased"), ("c", "done")] {
        let (submission, sha256) = (Uuid::new_v4(), sha256.repeat(64));
        sqlx::query(
            "INSERT INTO analysis_samples VALUES ($1, 1, $1, 1, NULL, 'uploaded', NULL, now())",
        )
        .bind(&sha256)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO analysis_submissions (submission_id, sha256, source, created_at)
             VALUES ($1, $2, 'manual', now())",
        )
        .bind(submission)
        .bind(&sha256)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO analysis_jobs (job_id, sha256, submission_id, state, network_profile, created_at, updated_at)
             VALUES ($1, $2, $1, $3, 'none', now(), now())",
        )
        .bind(submission)
        .bind(&sha256)
        .bind(job_state)
        .execute(&pool)
        .await
        .unwrap();
    }
    all.run(&pool).await.unwrap();
    let jobs: Vec<String> = sqlx::query_scalar("SELECT state FROM analysis_jobs")
        .fetch_all(&pool)
        .await
        .unwrap();
    let samples: Vec<String> =
        sqlx::query_scalar("SELECT upload_state FROM analysis_samples ORDER BY sha256")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    assert_eq!(jobs, ["done"]);
    assert_eq!(samples, ["deleted", "deleted", "uploaded"]);
}

impl Env {
    async fn looked_up(&self, tenant: Uuid, sha256: &Sha256Hex, kind: ListKind) {
        let hit = Hit {
            kind,
            note: "from a source".into(),
        };
        let stored = add_lookup_entry(&self.store, tenant, sha256, &hit, self.now).await;
        assert!(matches!(stored, Ok(_) | Err(ApiError::Conflict(_))));
    }

    /// Adds the entries of the hashes 1 to `count`.
    async fn fill_lookups(&self, tenant: Uuid, count: u32) {
        if let DeviceStore::Postgres(pool) = &self.store {
            sqlx::query(
                "INSERT INTO hash_list_entries (tenant_id, sha256, source, kind, expires_at, created_at)
                 SELECT $1, lpad(to_hex(n), 64, '0'), 'lookup', 'allow', $2, $3 FROM generate_series(1, $4) n",
            )
            .bind(tenant)
            .bind(self.now + Duration::days(30))
            .bind(self.now)
            .bind(i32::try_from(count).unwrap())
            .execute(pool)
            .await
            .unwrap();
        } else {
            for n in 1..=count {
                self.looked_up(tenant, &hash(n.into()), ListKind::Allow)
                    .await;
            }
        }
    }

    async fn lookup_kind(&self, tenant: Uuid, sha256: &Sha256Hex) -> Option<ListKind> {
        entry_kind(&self.store, tenant, sha256, ListSource::Lookup, self.now)
            .await
            .unwrap()
    }
}

async fn a_lookup_entry_expires_after_30_days(env: Env) {
    let tenant = env.tenant().await;
    env.looked_up(tenant, &hash(1), ListKind::Allow).await;
    let end = env.now + Duration::days(30);
    let expected = HashListEntry {
        expires_at: Some(end),
        note: Some("from a source".into()),
        ..entry(&hash(1), ListKind::Allow, ListSource::Lookup)
    };
    assert_eq!(env.document(tenant).await, (1, vec![expected]));
    for (at, kind) in [
        (end - Duration::seconds(1), Some(ListKind::Allow)),
        (end, None),
    ] {
        let found = entry_kind(&env.store, tenant, &hash(1), ListSource::Lookup, at)
            .await
            .unwrap();
        assert_eq!(found, kind);
    }
    // An entry of an administrator is not an answer of a source.
    let allow = entry(&hash(2), ListKind::Allow, ListSource::Admin);
    env.put(tenant, &allow).await;
    assert_eq!(env.lookup_kind(tenant, &hash(2)).await, None);
}

/// On a device, `deny` wins between an entry of an analysis and an entry of a source.
async fn a_result_replaces_a_lookup_entry(env: Env) {
    use ListKind::{Allow, Deny};
    for (kind, verdict, left) in [
        (Deny, Verdict::Clean, None),
        (Allow, Verdict::Malicious, None),
        (Allow, Verdict::Suspicious, None),
        // The analysis did not remove the suspicion.
        (Deny, Verdict::Suspicious, Some(Deny)),
        (Deny, Verdict::Unknown, Some(Deny)),
        (Allow, Verdict::Unknown, Some(Allow)),
    ] {
        let tenant = env.tenant().await;
        env.looked_up(tenant, &hash(1), kind).await;
        env.analysed(tenant, &hash(1), verdict).await;
        assert_eq!(
            env.lookup_kind(tenant, &hash(1)).await,
            left,
            "{kind:?} {verdict:?}"
        );
        // An administrator decides for each verdict.
        env.change(tenant, &hash(1), Verdict::Suspicious)
            .await
            .unwrap();
        assert_eq!(env.lookup_kind(tenant, &hash(1)).await, None);
    }
}

/// The answer of a source can come after the report.
async fn a_late_answer_does_not_change_a_result(env: Env) {
    let tenant = env.tenant().await;
    env.analysed(tenant, &hash(1), Verdict::Clean).await;
    env.looked_up(tenant, &hash(1), ListKind::Deny).await;
    assert_eq!(env.lookup_kind(tenant, &hash(1)).await, None);
}

/// Devices must not fill the list, because administrators and reports need it.
async fn lookup_entries_have_their_own_limit(env: Env) {
    let tenant = env.tenant().await;
    env.fill_lookups(tenant, 10_000).await;
    let new = hash(20_000);
    env.looked_up(tenant, &new, ListKind::Deny).await;
    assert_eq!(env.lookup_kind(tenant, &new).await, None);
    // An entry that is in the list can change.
    env.looked_up(tenant, &hash(1), ListKind::Deny).await;
    assert_eq!(
        env.lookup_kind(tenant, &hash(1)).await,
        Some(ListKind::Deny)
    );
    // Expired entries make room.
    let later = env.now + Duration::days(31);
    let hit = Hit {
        kind: ListKind::Deny,
        note: String::new(),
    };
    add_lookup_entry(&env.store, tenant, &new, &hit, later)
        .await
        .unwrap();
    let found = entry_kind(&env.store, tenant, &new, ListSource::Lookup, later)
        .await
        .unwrap();
    assert_eq!(found, Some(ListKind::Deny));
}

async fn each_tenant_gets_its_own_lookup_entry(env: Env) {
    let (one, two) = (env.tenant().await, env.tenant().await);
    env.looked_up(one, &hash(1), ListKind::Deny).await;
    assert_eq!(env.lookup_kind(one, &hash(1)).await, Some(ListKind::Deny));
    assert_eq!(env.lookup_kind(two, &hash(1)).await, None);
    assert_eq!(env.document(two).await, (0, Vec::new()));
}
