use super::INITIAL_PASSWORD_FILE;
use super::auth::{MIN_PASSWORD_CHARS, hash_password, random_hex};
use crate::config::{ConfigEngine, DitchConfig};
use crate::config_check::validate_config;
use std::path::Path;

/// Console recovery for a lost password or authenticator. Both need write access to
/// `config.json`, and to the node's `ditch_configs` row where one is configured, since startup
/// would otherwise restore the old credentials from it.
async fn edit(
    config_path: &Path,
    change: impl FnOnce(&mut DitchConfig),
) -> Result<DitchConfig, String> {
    if !config_path.is_file() {
        return Err(format!("`{}` does not exist", config_path.display()));
    }
    let engine = ConfigEngine::load_or_init_local(config_path).map_err(|err| err.to_string())?;
    let mut config = (*engine.snapshot()).clone();
    change(&mut config);
    validate_config(&config)?;
    engine
        .save(config.clone())
        .await
        .map_err(|err| err.to_string())?;
    Ok(config)
}

#[must_use]
pub fn generate_password() -> Option<String> {
    random_hex(16)
}

/// Returns the username to sign in with.
pub async fn reset_password(config_path: &Path, password: &str) -> Result<String, String> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!("use at least {MIN_PASSWORD_CHARS} characters"));
    }
    let password = password.to_owned();
    let hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|err| err.to_string())?
        .ok_or("no randomness available")?;
    // Whoever took the account may have left tokens, a passkey, which signs in alone, or a user
    // of their own behind. Users are switched off rather than removed, for the admin to look over.
    let config = edit(config_path, |config| {
        config.panel.password_hash = Some(hash);
        config.panel.api_tokens.clear();
        config.panel.passkeys.clear();
        for user in &mut config.panel.users {
            user.disabled = true;
        }
    })
    .await?;
    if let Some(base_dir) = config_path.parent() {
        let _ = std::fs::remove_file(base_dir.join(INITIAL_PASSWORD_FILE));
    }
    Ok(config.panel.admin_username)
}

/// Also removes every passkey, since a lost one is the other way to be locked out. `false` when
/// two-factor sign-in was already off.
pub async fn disable_totp(config_path: &Path) -> Result<bool, String> {
    let mut was_on = false;
    edit(config_path, |config| {
        was_on = config.panel.totp_secret.take().is_some() || !config.panel.passkeys.is_empty();
        config.panel.totp_recovery_codes.clear();
        config.panel.passkeys.clear();
    })
    .await?;
    Ok(was_on)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::auth::verify_password;
    use tempfile::TempDir;

    fn config_file(tmp: &TempDir) -> std::path::PathBuf {
        let path = tmp.path().join("config.json");
        let mut config = DitchConfig::default();
        config.panel.admin_username = "ops".to_string();
        config.panel.totp_secret = Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".to_string());
        config.panel.totp_recovery_codes = vec!["0".repeat(64)];
        config.panel.passkeys = vec![
            serde_json::from_value(serde_json::json!({
                "id": "AAAA", "name": "left behind", "rp_id": "panel.example",
                "algorithm": -7, "public_key": "AAAA", "created": 0,
            }))
            .expect("passkey"),
        ];
        std::fs::write(&path, serde_json::to_vec(&config).expect("json")).expect("write");
        std::fs::write(tmp.path().join(INITIAL_PASSWORD_FILE), "old\n").expect("initial");
        path
    }

    #[tokio::test]
    async fn a_reset_password_replaces_the_hash_and_the_initial_password_file() {
        let tmp = TempDir::new().expect("tempdir");
        let path = config_file(&tmp);

        let username = reset_password(&path, "a long new passphrase")
            .await
            .expect("reset");

        assert_eq!(username, "ops");
        let stored = ConfigEngine::read_file(&path).expect("read");
        let hash = stored.panel.password_hash.expect("hash");
        assert!(verify_password(&hash, "a long new passphrase"));
        assert!(!tmp.path().join(INITIAL_PASSWORD_FILE).exists());
        assert!(
            stored.panel.totp_secret.is_some(),
            "the second factor stays"
        );
        assert!(
            stored.panel.passkeys.is_empty(),
            "a passkey signs in without the password"
        );
    }

    #[tokio::test]
    async fn short_passwords_and_missing_files_are_refused() {
        let tmp = TempDir::new().expect("tempdir");
        let path = config_file(&tmp);

        assert!(reset_password(&path, "short").await.is_err());
        assert!(
            reset_password(&tmp.path().join("missing.json"), "a long new passphrase")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn disabling_totp_clears_the_secret_and_the_recovery_codes() {
        let tmp = TempDir::new().expect("tempdir");
        let path = config_file(&tmp);

        assert!(disable_totp(&path).await.expect("disable"));
        let stored = ConfigEngine::read_file(&path).expect("read");
        assert!(stored.panel.totp_secret.is_none());
        assert!(stored.panel.totp_recovery_codes.is_empty());
        assert!(!disable_totp(&path).await.expect("again"));
    }
}
