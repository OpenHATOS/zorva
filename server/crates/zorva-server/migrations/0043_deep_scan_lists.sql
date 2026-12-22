-- Hash lists, verdict changes, sample requests and tenant separation for deep scan (RFC-0010).

-- The object key of a sample gets the tenant, so the analysis service cannot find an object from
-- before this migration. Remove the jobs that did not end. Their files need a new upload.
UPDATE analysis_samples SET upload_state = 'deleted'
    WHERE sha256 IN (SELECT sha256 FROM analysis_jobs WHERE state IN ('queued', 'leased'));
DELETE FROM analysis_jobs WHERE state IN ('queued', 'leased');

-- Each tenant has its own samples, jobs and reports (RFC-0010-R28, R37). Thus a tenant cannot
-- learn from a hash that another tenant submitted the same file. All existing rows belong to
-- the default tenant, because deep scan had only one tenant before this migration.
ALTER TABLE analysis_submissions DROP CONSTRAINT analysis_submissions_sha256_fkey;
ALTER TABLE analysis_jobs DROP CONSTRAINT analysis_jobs_sha256_fkey;
ALTER TABLE analysis_reports DROP CONSTRAINT analysis_reports_sha256_fkey;

ALTER TABLE analysis_submissions ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE analysis_submissions ALTER COLUMN tenant_id TYPE UUID
    USING '00000000-0000-0000-0000-000000000001'::uuid;
ALTER TABLE analysis_submissions ADD FOREIGN KEY (tenant_id) REFERENCES tenants(id);

ALTER TABLE analysis_jobs ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE analysis_jobs ALTER COLUMN tenant_id TYPE UUID
    USING '00000000-0000-0000-0000-000000000001'::uuid;
ALTER TABLE analysis_jobs ADD FOREIGN KEY (tenant_id) REFERENCES tenants(id);

ALTER TABLE analysis_samples ADD COLUMN tenant_id UUID NOT NULL
    DEFAULT '00000000-0000-0000-0000-000000000001'::uuid REFERENCES tenants(id);
ALTER TABLE analysis_samples ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE analysis_samples DROP CONSTRAINT analysis_samples_pkey;
ALTER TABLE analysis_samples ADD PRIMARY KEY (tenant_id, sha256);

ALTER TABLE analysis_reports ADD COLUMN tenant_id UUID NOT NULL
    DEFAULT '00000000-0000-0000-0000-000000000001'::uuid REFERENCES tenants(id);
ALTER TABLE analysis_reports ALTER COLUMN tenant_id DROP DEFAULT;

ALTER TABLE analysis_submissions
    ADD FOREIGN KEY (tenant_id, sha256) REFERENCES analysis_samples (tenant_id, sha256);
ALTER TABLE analysis_jobs
    ADD FOREIGN KEY (tenant_id, sha256) REFERENCES analysis_samples (tenant_id, sha256);
ALTER TABLE analysis_reports
    ADD FOREIGN KEY (tenant_id, sha256) REFERENCES analysis_samples (tenant_id, sha256);

DROP INDEX analysis_submissions_sha256;
CREATE INDEX analysis_submissions_sha256 ON analysis_submissions (tenant_id, sha256, created_at);
DROP INDEX analysis_reports_sha256;
CREATE INDEX analysis_reports_sha256 ON analysis_reports (tenant_id, sha256, created_at DESC);

-- A device can report a hash without an upload. Then the sample has no encrypted object.
ALTER TABLE analysis_samples ALTER COLUMN encrypted_sha256 DROP NOT NULL;
ALTER TABLE analysis_samples ALTER COLUMN encrypted_size DROP NOT NULL;
-- The submission that has the open upload URL.
ALTER TABLE analysis_samples ADD COLUMN upload_submission_id UUID;

-- 'pending' waits for an administrator, 'requested' waits for the device. NULL needs no approval.
ALTER TABLE analysis_submissions ADD COLUMN approval TEXT
    CHECK (approval IN ('pending', 'requested', 'uploaded'));
ALTER TABLE analysis_submissions ADD COLUMN requested_by TEXT;
CREATE INDEX analysis_submissions_approval ON analysis_submissions (tenant_id, approval, created_at)
    WHERE approval IS NOT NULL;

CREATE TABLE hash_list_versions (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    version BIGINT NOT NULL
);

CREATE TABLE hash_list_entries (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    expires_at TIMESTAMPTZ,
    note TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, sha256, source)
);

CREATE TABLE verdict_overrides (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, sha256)
);

-- Object store settings of the server. One row, because the bucket is common to all tenants.
CREATE TABLE deep_scan_settings (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    endpoint TEXT NOT NULL,
    region TEXT NOT NULL,
    bucket TEXT NOT NULL,
    addressing TEXT NOT NULL CHECK (addressing IN ('path', 'virtual-host')),
    access_key_id TEXT NOT NULL,
    sealed_secret TEXT NOT NULL,
    max_upload_mib INT NOT NULL,
    sample_retention_days INT NOT NULL,
    artifact_retention_days INT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
