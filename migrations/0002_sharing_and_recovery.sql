CREATE TABLE IF NOT EXISTS vault_shares (
    share_id                UUID PRIMARY KEY,
    vault_id                UUID NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
    owner_subject           TEXT NOT NULL,
    recipient_subject       TEXT NOT NULL,
    permission              TEXT NOT NULL CHECK (permission IN ('read', 'write')),
    status                  TEXT NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'active', 'revoked')),
    sealed_envelope         TEXT NOT NULL,
    envelope_nonce          TEXT NOT NULL,
    envelope_key_version    SMALLINT NOT NULL DEFAULT 1,
    client_envelope_nonce   TEXT NOT NULL,
    client_envelope_aad     TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    accepted_at             TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    UNIQUE (vault_id, recipient_subject)
);

CREATE INDEX IF NOT EXISTS idx_vault_shares_recipient
    ON vault_shares(recipient_subject, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vault_shares_vault
    ON vault_shares(vault_id, created_at DESC);

CREATE TABLE IF NOT EXISTS vault_recovery_envelopes (
    recovery_id             UUID PRIMARY KEY,
    vault_id                UUID NOT NULL UNIQUE REFERENCES vaults(vault_id) ON DELETE CASCADE,
    owner_subject           TEXT NOT NULL,
    sealed_envelope         TEXT NOT NULL,
    envelope_nonce          TEXT NOT NULL,
    envelope_key_version    SMALLINT NOT NULL DEFAULT 1,
    client_envelope_nonce   TEXT NOT NULL,
    client_envelope_aad     TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vault_recovery_owner
    ON vault_recovery_envelopes(owner_subject, created_at DESC);
