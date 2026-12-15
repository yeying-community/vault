ALTER TABLE vault_devices
    ADD COLUMN IF NOT EXISTS public_key_algorithm TEXT NOT NULL DEFAULT 'ed25519';

CREATE TABLE IF NOT EXISTS vault_device_nonces (
    device_id  UUID NOT NULL REFERENCES vault_devices(device_id) ON DELETE CASCADE,
    nonce      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_vault_device_nonces_expires
    ON vault_device_nonces(expires_at);
