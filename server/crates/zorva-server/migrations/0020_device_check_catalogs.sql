CREATE TABLE device_check_catalogs (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    definitions JSONB NOT NULL
);
