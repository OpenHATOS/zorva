-- Deep scan sample analysis queue, reports and analysis service enrolment.

CREATE TABLE analysis_services (
    service_id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL UNIQUE,
    age_recipient TEXT NOT NULL,
    status JSONB,
    last_seen TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE analysis_samples (
    sha256 TEXT PRIMARY KEY,
    size BIGINT NOT NULL,
    encrypted_sha256 TEXT NOT NULL,
    encrypted_size BIGINT NOT NULL,
    file_type TEXT,
    upload_state TEXT NOT NULL,
    upload_expires_at TIMESTAMPTZ,
    first_seen TIMESTAMPTZ NOT NULL
);

CREATE TABLE analysis_submissions (
    submission_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    sha256 TEXT NOT NULL REFERENCES analysis_samples(sha256),
    device_id UUID,
    admin_email TEXT,
    source TEXT NOT NULL,
    source_url TEXT,
    path TEXT,
    interpreter TEXT,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX analysis_submissions_sha256 ON analysis_submissions (sha256, created_at);

CREATE TABLE analysis_jobs (
    job_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    sha256 TEXT NOT NULL REFERENCES analysis_samples(sha256),
    submission_id UUID NOT NULL REFERENCES analysis_submissions(submission_id),
    state TEXT NOT NULL,
    network_profile TEXT NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    leased_by UUID REFERENCES analysis_services(service_id),
    lease_expires_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX analysis_jobs_queue ON analysis_jobs (state, created_at);

CREATE TABLE analysis_reports (
    report_id UUID PRIMARY KEY,
    job_id UUID NOT NULL UNIQUE REFERENCES analysis_jobs(job_id),
    sha256 TEXT NOT NULL REFERENCES analysis_samples(sha256),
    verdict TEXT NOT NULL,
    rule_verdict TEXT NOT NULL,
    ai_verdict TEXT,
    report JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX analysis_reports_sha256 ON analysis_reports (sha256, created_at DESC);

CREATE TABLE analysis_enrollment_codes (
    code_hash TEXT PRIMARY KEY,
    created_by TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);
