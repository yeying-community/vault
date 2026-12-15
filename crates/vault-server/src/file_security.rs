use std::{env, fs, path::Path};

use anyhow::{Context, bail};

pub fn read_sensitive_file(path: &str, label: &str) -> anyhow::Result<String> {
    validate_sensitive_file(path, label)?;
    let value = fs::read_to_string(path)
        .with_context(|| format!("failed to read {label} from {path}"))?
        .trim()
        .to_string();
    if value.is_empty() {
        bail!("{label} points to an empty file");
    }
    Ok(value)
}

pub fn validate_sensitive_file(path: &str, label: &str) -> anyhow::Result<()> {
    let metadata = fs::metadata(Path::new(path))
        .with_context(|| format!("{label} file does not exist: {path}"))?;
    if !metadata.is_file() {
        bail!("{label} must point to a regular file: {path}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            let allow_insecure = env::var("VAULT_ALLOW_INSECURE_KEY_FILE_PERMISSIONS")
                .map(|value| {
                    matches!(
                        value.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
                .unwrap_or(false);
            if !allow_insecure {
                bail!(
                    "{label} permissions are too open ({mode:o}); chmod 600 {path} or set \
                     VAULT_ALLOW_INSECURE_KEY_FILE_PERMISSIONS=true only for local development"
                );
            }
            tracing::warn!(
                service = "yeying-vault",
                event = "INSECURE_SECRET_FILE_PERMISSIONS",
                schema_version = 1,
                operation = "secret_file_permission_check",
                source = "configuration",
                outcome = "warn",
                error_code = "insecure_secret_file_permissions",
                retryable = false,
                path = %path,
                mode = format!("{mode:o}"),
                "sensitive file permissions are too open"
            );
        }
    }
    Ok(())
}
