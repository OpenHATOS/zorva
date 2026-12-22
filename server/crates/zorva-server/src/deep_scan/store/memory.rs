//! In-memory deep scan store for isolated tests and development.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;
use zorva_core::deep_scan::{
    AnalysisJob, AnalysisReport, JobFailure, LEASE_SECS, MAX_ATTEMPTS, NetworkProfile, Sha256Hex,
    SubmissionRequest, SubmissionSource,
};

use super::{
    BeginOutcome, Decision, JobDetail, JobState, JobSummary, StoredReport, SubmissionInfo,
    Submitter, UploadState, conflict_deleted, conflict_not_leased, decide_submission, profile_for,
    rejected_report, unknown_report, upload_expiry,
};
use crate::ApiError;

#[derive(Debug, Clone)]
struct Sample {
    size: u64,
    encrypted_sha256: Option<Sha256Hex>,
    encrypted_size: Option<u64>,
    file_type: Option<String>,
    upload_state: UploadState,
    upload_expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct Submission {
    id: Uuid,
    tenant: String,
    sha256: String,
    device_id: Option<Uuid>,
    admin_email: Option<String>,
    source: SubmissionSource,
    source_url: Option<String>,
    path: Option<String>,
    interpreter: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct Job {
    id: Uuid,
    tenant: String,
    sha256: String,
    submission_id: Uuid,
    state: JobState,
    network_profile: NetworkProfile,
    attempts: u32,
    leased_by: Option<Uuid>,
    lease_expires_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ReportRecord {
    id: Uuid,
    job_id: Uuid,
    sha256: String,
    report: AnalysisReport,
    created_at: DateTime<Utc>,
}

/// Deep scan records held in memory. Vectors keep creation order.
#[derive(Debug, Default)]
pub(crate) struct DeepScanMemory {
    pub(super) services: super::services::ServicesMemory,
    samples: HashMap<String, Sample>,
    submissions: Vec<Submission>,
    jobs: Vec<Job>,
    reports: Vec<ReportRecord>,
}

fn lease_end(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::seconds(i64::try_from(LEASE_SECS).unwrap_or(600))
}

impl DeepScanMemory {
    /// Ends every live lease before `now`, to test lease expiry without waiting.
    #[cfg(test)]
    pub(crate) fn expire_leases(&mut self, now: DateTime<Utc>) {
        for job in &mut self.jobs {
            if job.state == JobState::Leased {
                job.lease_expires_at = Some(now - Duration::seconds(1));
            }
        }
    }

    pub(crate) fn latest_verdict(
        &self,
        sha256: &Sha256Hex,
    ) -> Option<(Uuid, zorva_core::deep_scan::Verdict)> {
        self.reports
            .iter()
            .rev()
            .find(|report| report.sha256 == sha256.as_str())
            .map(|report| (report.id, report.report.verdict))
    }

    pub(crate) fn begin_submission(
        &mut self,
        tenant: &str,
        submitter: &Submitter,
        req: &SubmissionRequest,
        now: DateTime<Utc>,
    ) -> BeginOutcome {
        let sha = req.sha256.as_str();
        let decision = decide_submission(
            self.latest_verdict(&req.sha256),
            self.samples
                .get(sha)
                .map(|sample| (sample.upload_state, sample.upload_expires_at)),
            now,
        );
        let fresh_sample = || Sample {
            size: req.size,
            encrypted_sha256: req.encrypted_sha256.clone(),
            encrypted_size: req.encrypted_size,
            file_type: req.file_type.clone(),
            upload_state: UploadState::AwaitingUpload,
            upload_expires_at: Some(upload_expiry(now)),
        };
        if let Decision::NeedsUpload { .. } = decision {
            self.samples.insert(sha.to_owned(), fresh_sample());
        }
        let submission_id = Uuid::new_v4();
        let (device_id, admin_email) = match submitter {
            Submitter::Device(id) => (Some(id.as_uuid()), None),
            Submitter::Admin(email) => (None, Some(email.clone())),
        };
        self.submissions.push(Submission {
            id: submission_id,
            tenant: tenant.to_owned(),
            sha256: sha.to_owned(),
            device_id,
            admin_email,
            source: req.source,
            source_url: req.source_url.clone(),
            path: req.path.clone(),
            interpreter: req.interpreter.clone(),
            created_at: now,
        });
        match decision {
            Decision::Known { report_id, verdict } => BeginOutcome::Known {
                submission_id,
                verdict,
                report_id,
            },
            Decision::NeedsUpload { .. } => BeginOutcome::NeedsUpload { submission_id },
            Decision::Pending => BeginOutcome::Pending { submission_id },
        }
    }

    pub(crate) fn mark_uploaded(
        &mut self,
        submission_id: Uuid,
        submitter: &Submitter,
        network_profile: Option<NetworkProfile>,
        now: DateTime<Utc>,
    ) -> Result<Uuid, ApiError> {
        let submission = self
            .submissions
            .iter()
            .find(|submission| submission.id == submission_id)
            .ok_or_else(|| ApiError::NotFound(format!("submission {submission_id} not found")))?
            .clone();
        let owner = match submitter {
            Submitter::Device(id) => submission.device_id == Some(id.as_uuid()),
            Submitter::Admin(email) => submission.admin_email.as_deref() == Some(email.as_str()),
        };
        if !owner {
            return Err(ApiError::Forbidden(
                "the submission belongs to another identity".to_owned(),
            ));
        }
        if let Some(job) = self
            .jobs
            .iter()
            .find(|job| job.sha256 == submission.sha256 && job.state != JobState::Failed)
        {
            return Ok(job.id);
        }
        let sample = self
            .samples
            .get_mut(&submission.sha256)
            .ok_or(ApiError::Internal)?;
        if sample.upload_state == UploadState::Deleted {
            return Err(conflict_deleted());
        }
        sample.upload_state = UploadState::Uploaded;
        sample.upload_expires_at = None;
        let job_id = Uuid::new_v4();
        self.jobs.push(Job {
            id: job_id,
            tenant: submission.tenant,
            sha256: submission.sha256,
            submission_id,
            state: JobState::Queued,
            network_profile: network_profile.unwrap_or_else(|| profile_for(submission.source)),
            attempts: 0,
            leased_by: None,
            lease_expires_at: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        });
        Ok(job_id)
    }

    /// Fails jobs whose lease expired after the last allowed attempt.
    fn fail_exhausted_expired(&mut self, now: DateTime<Utc>) {
        let exhausted: Vec<Uuid> = self
            .jobs
            .iter()
            .filter(|job| {
                job.state == JobState::Leased
                    && job.attempts >= MAX_ATTEMPTS
                    && job.lease_expires_at.is_some_and(|end| end <= now)
            })
            .map(|job| job.id)
            .collect();
        for id in exhausted {
            let failure = JobFailure {
                reason: "analysis timed out".to_owned(),
            };
            self.finish_failed(id, &failure.reason, unknown_report(&failure), now);
        }
    }

    fn finish_failed(
        &mut self,
        job_id: Uuid,
        reason: &str,
        report: AnalysisReport,
        now: DateTime<Utc>,
    ) {
        let Some(job) = self.jobs.iter_mut().find(|job| job.id == job_id) else {
            return;
        };
        job.state = JobState::Failed;
        job.leased_by = None;
        job.lease_expires_at = None;
        job.last_error = Some(reason.to_owned());
        job.updated_at = now;
        let sha256 = job.sha256.clone();
        self.reports.push(ReportRecord {
            id: Uuid::new_v4(),
            job_id,
            sha256,
            report,
            created_at: now,
        });
    }

    pub(crate) fn lease_job(
        &mut self,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> Option<AnalysisJob> {
        self.fail_exhausted_expired(now);
        let index = self.jobs.iter().position(|job| {
            job.state == JobState::Queued
                || (job.state == JobState::Leased
                    && job.lease_expires_at.is_some_and(|end| end <= now))
        })?;
        let job = &mut self.jobs[index];
        job.state = JobState::Leased;
        job.attempts += 1;
        job.leased_by = Some(service_id);
        let lease_expires_at = lease_end(now);
        job.lease_expires_at = Some(lease_expires_at);
        job.updated_at = now;
        let job = job.clone();
        let sample = self.samples.get(&job.sha256)?;
        let submission = self
            .submissions
            .iter()
            .find(|submission| submission.id == job.submission_id)?;
        Some(AnalysisJob {
            job_id: job.id,
            sample_sha256: job.sha256.parse().ok()?,
            sample_size: sample.size,
            encrypted_sha256: sample.encrypted_sha256.clone()?,
            encrypted_size: sample.encrypted_size?,
            file_type: sample.file_type.clone(),
            source: submission.source,
            network_profile: job.network_profile,
            interpreter: submission.interpreter.clone(),
            source_url: submission.source_url.clone(),
            attempt: job.attempts,
            lease_expires_at,
        })
    }

    fn live_lease(
        &self,
        job_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<&Job, ApiError> {
        self.jobs
            .iter()
            .find(|job| {
                job.id == job_id
                    && job.state == JobState::Leased
                    && job.leased_by == Some(service_id)
                    && job.lease_expires_at.is_some_and(|end| end > now)
            })
            .ok_or_else(conflict_not_leased)
    }

    pub(crate) fn job_sample(
        &self,
        job_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Sha256Hex, ApiError> {
        self.live_lease(job_id, service_id, now)?
            .sha256
            .parse()
            .map_err(|_| ApiError::Internal)
    }

    pub(crate) fn extend_lease(
        &mut self,
        job_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, ApiError> {
        self.live_lease(job_id, service_id, now)?;
        let end = lease_end(now);
        let job = self
            .jobs
            .iter_mut()
            .find(|job| job.id == job_id)
            .ok_or(ApiError::Internal)?;
        job.lease_expires_at = Some(end);
        job.updated_at = now;
        Ok(end)
    }

    pub(crate) fn complete_job(
        &mut self,
        job_id: Uuid,
        service_id: Uuid,
        report: &AnalysisReport,
        now: DateTime<Utc>,
    ) -> Result<Uuid, ApiError> {
        let sha256 = self.live_lease(job_id, service_id, now)?.sha256.clone();
        let report_id = Uuid::new_v4();
        self.reports.push(ReportRecord {
            id: report_id,
            job_id,
            sha256,
            report: report.clone(),
            created_at: now,
        });
        let job = self
            .jobs
            .iter_mut()
            .find(|job| job.id == job_id)
            .ok_or(ApiError::Internal)?;
        job.state = JobState::Done;
        job.leased_by = None;
        job.lease_expires_at = None;
        job.updated_at = now;
        Ok(report_id)
    }

    pub(crate) fn fail_job(
        &mut self,
        job_id: Uuid,
        service_id: Uuid,
        failure: &JobFailure,
        now: DateTime<Utc>,
    ) -> Result<JobState, ApiError> {
        let attempts = self.live_lease(job_id, service_id, now)?.attempts;
        if attempts >= MAX_ATTEMPTS {
            self.finish_failed(job_id, &failure.reason, unknown_report(failure), now);
            return Ok(JobState::Failed);
        }
        let job = self
            .jobs
            .iter_mut()
            .find(|job| job.id == job_id)
            .ok_or(ApiError::Internal)?;
        job.state = JobState::Queued;
        job.leased_by = None;
        job.lease_expires_at = None;
        job.last_error = Some(failure.reason.clone());
        job.updated_at = now;
        Ok(JobState::Queued)
    }

    pub(crate) fn reject_job(
        &mut self,
        job_id: Uuid,
        service_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<Sha256Hex, ApiError> {
        let sha256 = self.job_sample(job_id, service_id, now)?;
        self.finish_failed(job_id, reason, rejected_report(reason), now);
        if let Some(sample) = self.samples.get_mut(sha256.as_str()) {
            sample.upload_state = UploadState::Deleted;
        }
        Ok(sha256)
    }

    fn summary(&self, job: &Job) -> Option<JobSummary> {
        let source = self
            .submissions
            .iter()
            .find(|submission| submission.id == job.submission_id)?
            .source;
        let verdict = self
            .reports
            .iter()
            .find(|report| report.job_id == job.id)
            .map(|report| report.report.verdict);
        Some(JobSummary {
            job_id: job.id,
            sha256: job.sha256.parse().ok()?,
            state: job.state,
            source,
            verdict,
            attempts: job.attempts,
            created_at: job.created_at,
            updated_at: job.updated_at,
        })
    }

    pub(crate) fn list_jobs(&self, tenant: &str, limit: u32) -> Vec<JobSummary> {
        self.jobs
            .iter()
            .rev()
            .filter(|job| job.tenant == tenant)
            .filter_map(|job| self.summary(job))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect()
    }

    pub(crate) fn get_job(&self, tenant: &str, job_id: Uuid) -> Option<JobDetail> {
        let job = self
            .jobs
            .iter()
            .find(|job| job.id == job_id && job.tenant == tenant)?;
        let summary = self.summary(job)?;
        let submissions = self
            .submissions
            .iter()
            .filter(|submission| submission.sha256 == job.sha256 && submission.tenant == tenant)
            .map(|submission| SubmissionInfo {
                submission_id: submission.id,
                device_id: submission.device_id,
                admin_email: submission.admin_email.clone(),
                source: submission.source,
                source_url: submission.source_url.clone(),
                path: submission.path.clone(),
                created_at: submission.created_at,
            })
            .collect();
        let report = self
            .reports
            .iter()
            .find(|report| report.job_id == job.id)
            .map(|report| StoredReport {
                report_id: report.id,
                created_at: report.created_at,
                report: report.report.clone(),
            });
        Some(JobDetail {
            summary,
            network_profile: job.network_profile,
            last_error: job.last_error.clone(),
            submissions,
            report,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use chrono::TimeZone as _;
    use zorva_core::deep_scan::Verdict;

    use super::*;

    const TENANT: &str = super::super::DEFAULT_TENANT;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap()
    }

    fn request(hash_char: &str) -> SubmissionRequest {
        SubmissionRequest {
            sha256: Sha256Hex::from_str(&hash_char.repeat(64)).unwrap(),
            size: 10,
            encrypted_sha256: Some(Sha256Hex::from_str(&"e".repeat(64)).unwrap()),
            encrypted_size: Some(100),
            file_type: None,
            source: SubmissionSource::Manual,
            source_url: None,
            path: None,
            interpreter: None,
        }
    }

    fn admin() -> Submitter {
        Submitter::Admin("admin@example.org".to_owned())
    }

    fn report(verdict: Verdict) -> AnalysisReport {
        AnalysisReport {
            verdict,
            rule_verdict: verdict,
            ai_verdict: None,
            summary: "s".into(),
            details: serde_json::json!({}),
        }
    }

    fn queued(store: &mut DeepScanMemory, hash: &str, at: DateTime<Utc>) -> Uuid {
        let BeginOutcome::NeedsUpload { submission_id } =
            store.begin_submission(TENANT, &admin(), &request(hash), at)
        else {
            panic!("expected an upload request");
        };
        store
            .mark_uploaded(submission_id, &admin(), None, at)
            .unwrap()
    }

    #[test]
    fn second_submission_of_same_hash_while_upload_open_is_pending() {
        let mut store = DeepScanMemory::default();
        let first = store.begin_submission(TENANT, &admin(), &request("a"), now());
        let second = store.begin_submission(TENANT, &admin(), &request("a"), now());
        assert!(matches!(first, BeginOutcome::NeedsUpload { .. }));
        assert!(matches!(second, BeginOutcome::Pending { .. }));
    }

    #[test]
    fn submission_after_upload_url_expired_gets_new_upload() {
        let mut store = DeepScanMemory::default();
        store.begin_submission(TENANT, &admin(), &request("a"), now());
        let later = now() + Duration::seconds(901);
        let again = store.begin_submission(TENANT, &admin(), &request("a"), later);
        assert!(matches!(again, BeginOutcome::NeedsUpload { .. }));
        assert_eq!(
            store.samples[&"a".repeat(64)].upload_expires_at,
            Some(later + Duration::seconds(900))
        );
    }

    #[test]
    fn submission_of_hash_with_report_is_known() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        let service = Uuid::new_v4();
        store.lease_job(service, now()).unwrap();
        let report_id = store
            .complete_job(job_id, service, &report(Verdict::Malicious), now())
            .unwrap();
        let outcome = store.begin_submission(TENANT, &admin(), &request("a"), now());
        assert!(matches!(
            outcome,
            BeginOutcome::Known { verdict: Verdict::Malicious, report_id: id, .. } if id == report_id
        ));
    }

    #[test]
    fn mark_uploaded_is_idempotent_and_checks_the_owner() {
        let mut store = DeepScanMemory::default();
        let BeginOutcome::NeedsUpload { submission_id } =
            store.begin_submission(TENANT, &admin(), &request("a"), now())
        else {
            panic!("expected an upload request");
        };
        let other = Submitter::Admin("other@example.org".to_owned());
        assert!(matches!(
            store.mark_uploaded(submission_id, &other, None, now()),
            Err(ApiError::Forbidden(_))
        ));
        let first = store
            .mark_uploaded(submission_id, &admin(), None, now())
            .unwrap();
        let second = store
            .mark_uploaded(submission_id, &admin(), None, now())
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(store.jobs.len(), 1);
    }

    #[test]
    fn lease_returns_oldest_queued_job_and_sets_lease() {
        let mut store = DeepScanMemory::default();
        let older = queued(&mut store, "a", now());
        queued(&mut store, "b", now() + Duration::seconds(1));
        let service = Uuid::new_v4();
        let job = store
            .lease_job(service, now() + Duration::seconds(5))
            .unwrap();
        assert_eq!(job.job_id, older);
        assert_eq!(job.attempt, 1);
        assert_eq!(job.lease_expires_at, now() + Duration::seconds(5 + 600));
        assert_eq!(job.network_profile, NetworkProfile::Simulated);
        assert_eq!(job.sample_sha256.as_str(), "a".repeat(64));
    }

    #[test]
    fn expired_lease_is_leased_again_with_higher_attempt() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        store.lease_job(Uuid::new_v4(), now()).unwrap();
        assert!(
            store
                .lease_job(Uuid::new_v4(), now() + Duration::seconds(599))
                .is_none()
        );
        let again = store
            .lease_job(Uuid::new_v4(), now() + Duration::seconds(600))
            .unwrap();
        assert_eq!(again.job_id, job_id);
        assert_eq!(again.attempt, 2);
    }

    #[test]
    fn report_from_other_service_or_after_expiry_is_conflict() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        let service = Uuid::new_v4();
        store.lease_job(service, now()).unwrap();
        assert!(matches!(
            store.complete_job(job_id, Uuid::new_v4(), &report(Verdict::Clean), now()),
            Err(ApiError::Conflict(_))
        ));
        let expired = now() + Duration::seconds(600);
        assert!(matches!(
            store.complete_job(job_id, service, &report(Verdict::Clean), expired),
            Err(ApiError::Conflict(_))
        ));
        // The expired job goes to the next service.
        assert!(store.lease_job(Uuid::new_v4(), expired).is_some());
    }

    #[test]
    fn third_failure_sets_unknown_verdict() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        let service = Uuid::new_v4();
        let failure = JobFailure {
            reason: "vm did not boot".into(),
        };
        for attempt in 1..MAX_ATTEMPTS {
            store.lease_job(service, now()).unwrap();
            assert_eq!(
                store.fail_job(job_id, service, &failure, now()).unwrap(),
                JobState::Queued,
                "attempt {attempt}"
            );
        }
        store.lease_job(service, now()).unwrap();
        assert_eq!(
            store.fail_job(job_id, service, &failure, now()).unwrap(),
            JobState::Failed
        );
        let sha = Sha256Hex::from_str(&"a".repeat(64)).unwrap();
        assert_eq!(store.latest_verdict(&sha).unwrap().1, Verdict::Unknown);
        let detail = store.get_job(TENANT, job_id).unwrap();
        assert_eq!(detail.last_error.as_deref(), Some("vm did not boot"));
    }

    #[test]
    fn a_deleted_sample_needs_a_new_submission() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        let service = Uuid::new_v4();
        store.lease_job(service, now()).unwrap();
        store
            .reject_job(job_id, service, "mismatch", now())
            .unwrap();
        let old = store.submissions[0].id;
        assert!(matches!(
            store.mark_uploaded(old, &admin(), None, now()),
            Err(ApiError::Conflict(_))
        ));
        assert_eq!(store.jobs.len(), 1);
    }

    #[test]
    fn a_wrong_upload_does_not_block_the_analysis_of_the_real_file() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        let service = Uuid::new_v4();
        store.lease_job(service, now()).unwrap();
        let sha256 = store
            .reject_job(job_id, service, "hash mismatch", now())
            .unwrap();
        assert_eq!(sha256.as_str(), "a".repeat(64));
        assert_eq!(
            store.samples[sha256.as_str()].upload_state,
            UploadState::Deleted
        );

        let again = queued(&mut store, "a", now());
        assert_ne!(again, job_id);
        assert_eq!(store.lease_job(service, now()).unwrap().job_id, again);
    }

    #[test]
    fn exhausted_job_with_expired_lease_fails_instead_of_leasing_again() {
        let mut store = DeepScanMemory::default();
        let job_id = queued(&mut store, "a", now());
        let service = Uuid::new_v4();
        store.lease_job(service, now()).unwrap();
        // The last allowed attempt ends without a report.
        store.jobs[0].attempts = MAX_ATTEMPTS;
        let after_expiry = now() + Duration::seconds(600);
        assert!(store.lease_job(service, after_expiry).is_none());
        assert_eq!(store.jobs[0].state, JobState::Failed);
        assert_eq!(store.jobs[0].id, job_id);
        let sha = Sha256Hex::from_str(&"a".repeat(64)).unwrap();
        assert_eq!(store.latest_verdict(&sha).unwrap().1, Verdict::Unknown);
    }

    #[test]
    fn job_detail_has_report_and_list_is_newest_first() {
        let mut store = DeepScanMemory::default();
        let older = queued(&mut store, "a", now());
        let newer = queued(&mut store, "b", now() + Duration::seconds(1));
        let listed: Vec<Uuid> = store
            .list_jobs(TENANT, 10)
            .into_iter()
            .map(|job| job.job_id)
            .collect();
        assert_eq!(listed, vec![newer, older]);
        assert_eq!(store.list_jobs(TENANT, 1).len(), 1);
        assert_eq!(store.list_jobs("other-tenant", 10).len(), 0);
        assert!(store.get_job("other-tenant", older).is_none());
    }
}
