-- YeYing Vault foundation schema.
-- The service stores client-encrypted values only. Server-side envelope
-- encryption is applied to the client ciphertext as defense in depth.

CREATE SEQUENCE IF NOT EXISTS vault_item_seq;

CREATE TABLE IF NOT EXISTS vault_accounts (
    subject      TEXT PRIMARY KEY,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS vault_devices (
    device_id    UUID PRIMARY KEY,
    subject      TEXT NOT NULL REFERENCES vault_accounts(subject) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    platform     TEXT NOT NULL,
    public_key   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_vault_devices_subject
    ON vault_devices(subject, created_at DESC);

CREATE TABLE IF NOT EXISTS vaults (
    vault_id           UUID PRIMARY KEY,
    owner_subject      TEXT NOT NULL REFERENCES vault_accounts(subject) ON DELETE CASCADE,
    name_ciphertext    TEXT NOT NULL,
    name_nonce         TEXT NOT NULL,
    name_key_version   SMALLINT NOT NULL DEFAULT 1,
    client_name_nonce  TEXT NOT NULL,
    client_name_aad    TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at         TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_vaults_owner
    ON vaults(owner_subject, created_at DESC)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS vault_items (
    vault_id         UUID NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
    item_id          TEXT NOT NULL,
    item_type        TEXT NOT NULL,
    sealed_ciphertext TEXT NOT NULL,
    sealed_nonce     TEXT NOT NULL,
    key_version      SMALLINT NOT NULL DEFAULT 1,
    client_nonce     TEXT NOT NULL,
    client_aad       TEXT NOT NULL DEFAULT '',
    revision         BIGINT NOT NULL DEFAULT 1,
    server_seq       BIGINT NOT NULL DEFAULT nextval('vault_item_seq'),
    deleted          BOOLEAN NOT NULL DEFAULT false,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, item_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uidx_vault_items_server_seq
    ON vault_items(server_seq);

CREATE INDEX IF NOT EXISTS idx_vault_items_changes
    ON vault_items(vault_id, server_seq);

CREATE TABLE IF NOT EXISTS vault_audit_events (
    id            BIGSERIAL PRIMARY KEY,
    subject       TEXT NOT NULL,
    action        TEXT NOT NULL,
    vault_id      UUID,
    item_id       TEXT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vault_audit_subject_time
    ON vault_audit_events(subject, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vault_audit_vault_time
    ON vault_audit_events(vault_id, created_at DESC)
    WHERE vault_id IS NOT NULL;
