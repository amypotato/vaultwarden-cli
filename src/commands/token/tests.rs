use super::*;
use crate::{commands::tests::ENV_LOCK, config};

// Tests for ensure_valid_token helper
mod ensure_valid_token_tests {
    use super::*;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
        Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
    }

    #[test]
    fn test_ensure_valid_token_errors_when_not_logged_in() -> anyhow::Result<()> {
        let _guard = tokio_test::block_on(ENV_LOCK.lock());
        let mut config = Config::default();
        let err = anyhow::Context::context(
            tokio_test::block_on(ensure_valid_token(&mut config, HttpPolicy::AllowInsecure)).err(),
            "expected error",
        )?;
        assert!(err.to_string().contains("Not logged in"));
        Ok(())
    }

    #[test]
    fn test_ensure_valid_token_returns_token_when_not_expired() -> anyhow::Result<()> {
        let _guard = tokio_test::block_on(ENV_LOCK.lock());
        let mut config = Config {
            access_token: Some("valid-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        };
        let token = anyhow::Context::context(
            tokio_test::block_on(ensure_valid_token(&mut config, HttpPolicy::AllowInsecure)),
            "unwrap",
        )?;
        assert_eq!(token, "valid-token");
        Ok(())
    }

    #[test]
    fn test_token_needs_refresh_with_negative_expiry() -> anyhow::Result<()> {
        let config = Config {
            token_expiry: Some(-1),
            ..Default::default()
        };

        assert!(token_needs_refresh(&config).context("unwrap")?);
        Ok(())
    }

    #[test]
    fn test_token_needs_refresh_with_min_expiry() -> anyhow::Result<()> {
        let config = Config {
            token_expiry: Some(i64::MIN),
            ..Default::default()
        };

        assert!(token_needs_refresh(&config).context("unwrap")?);
        Ok(())
    }

    #[test]
    fn test_token_needs_refresh_with_max_expiry() -> anyhow::Result<()> {
        let config = Config {
            token_expiry: Some(i64::MAX),
            ..Default::default()
        };

        assert!(!token_needs_refresh(&config).context("unwrap")?);
        Ok(())
    }

    #[tokio::test]
    async fn refresh_rejects_missing_tokens_logout_and_replaced_login() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let mut stale = Config {
            server: Some(server.uri()),
            access_token: Some("expired-token".into()),
            refresh_token: Some("old-refresh".into()),
            token_expiry: Some(0),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        stale.save()?;
        stale.delete_saved_tokens()?;
        assert!(
            ensure_valid_token(&mut stale, HttpPolicy::AllowInsecure)
                .await
                .is_err()
        );

        stale.save()?;
        let mut current = Config::load_from_dir(temp.path())?;
        current.clear()?;
        assert!(
            ensure_valid_token(&mut stale, HttpPolicy::AllowInsecure)
                .await
                .is_err()
        );
        assert!(!Config::load_from_dir(temp.path())?.is_logged_in());

        // Even a new login to the very same account has a different revision.
        stale.save()?;
        assert!(
            ensure_valid_token(&mut stale, HttpPolicy::AllowInsecure)
                .await
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_ensure_valid_token_errors_when_expired_without_refresh() -> anyhow::Result<()> {
        let _guard = tokio_test::block_on(ENV_LOCK.lock());
        let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
        let _config_dir_override = set_temp_config_dir(&temp_dir);

        let mut config = Config {
            server: Some("https://vault.example".into()),
            access_token: Some("expired-token".to_string()), // secrets-ignore: test fixture
            token_expiry: Some(0),
            ..Default::default()
        };
        config.save()?;
        let err = anyhow::Context::context(
            tokio_test::block_on(ensure_valid_token(&mut config, HttpPolicy::AllowInsecure)).err(),
            "expected error",
        )?;
        assert!(
            err.to_string()
                .contains("Token expired. Please login again.")
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_ensure_valid_token_refreshes_successfully() -> anyhow::Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
        let _config_dir_override = set_temp_config_dir(&temp_dir);

        let mock_server = MockServer::start().await;
        let response = serde_json::json!({
            "access_token": "new-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "refresh_token": "new-refresh"
        });

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=old-refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&response))
            .mount(&mock_server)
            .await;

        let mut config = Config {
            server: Some(mock_server.uri()),
            access_token: Some("expired-token".to_string()), // secrets-ignore: test fixture
            refresh_token: Some("old-refresh".to_string()),  // secrets-ignore: test fixture
            token_expiry: Some(0),
            ..Default::default()
        };
        config.save()?;

        let token = anyhow::Context::context(
            ensure_valid_token(&mut config, HttpPolicy::AllowInsecure) // secrets-ignore: test fixture
                .await,
            "unwrap",
        )?; // secrets-ignore: test fixture
        assert_eq!(token, "new-token");
        assert_eq!(config.access_token, Some("new-token".to_string()));
        assert_eq!(config.refresh_token, Some("new-refresh".to_string()));
        assert!(config.token_expiry.context("unwrap")? > 0);
        Ok(())
    }

    #[tokio::test]
    async fn test_ensure_valid_token_serializes_concurrent_refresh() -> anyhow::Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
        let _config_dir_override = set_temp_config_dir(&temp_dir);

        let mock_server = MockServer::start().await;
        let response = serde_json::json!({
            "access_token": "new-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "refresh_token": "new-refresh"
        });

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=old-refresh"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(&response)
                    .set_delay(std::time::Duration::from_millis(250)),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let expired = Config {
            server: Some(mock_server.uri()),
            access_token: Some("expired-token".to_string()), // secrets-ignore: test fixture
            refresh_token: Some("old-refresh".to_string()),  // secrets-ignore: test fixture
            token_expiry: Some(0),
            ..Default::default()
        };
        anyhow::Context::context(expired.save(), "unwrap")?;

        let mut first = expired.clone();
        let mut second = expired;
        let (first_token, second_token) = tokio::join!(
            ensure_valid_token(&mut first, HttpPolicy::AllowInsecure),
            ensure_valid_token(&mut second, HttpPolicy::AllowInsecure)
        );

        assert_eq!(first_token.context("unwrap")?, "new-token");
        assert_eq!(second_token.context("unwrap")?, "new-token");
        assert_eq!(first.access_token, Some("new-token".to_string()));
        assert_eq!(second.access_token, Some("new-token".to_string()));
        assert_eq!(first.refresh_token, Some("new-refresh".to_string()));
        assert_eq!(second.refresh_token, Some("new-refresh".to_string()));
        Ok(())
    }

    #[tokio::test]
    async fn test_ensure_valid_token_refresh_failure() -> anyhow::Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
        let _config_dir_override = set_temp_config_dir(&temp_dir);

        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(
                ResponseTemplate::new(401).set_body_string("{\"error\":\"invalid_token\"}"),
            )
            .mount(&mock_server)
            .await;

        let mut config = Config {
            server: Some(mock_server.uri()),
            access_token: Some("expired-token".to_string()), // secrets-ignore: test fixture
            refresh_token: Some("old-refresh".to_string()),  // secrets-ignore: test fixture
            token_expiry: Some(0),
            ..Default::default()
        };
        config.save()?;

        let err = anyhow::Context::context(
            ensure_valid_token(&mut config, HttpPolicy::AllowInsecure)
                .await
                .err(),
            "expected error",
        )?;
        let display_chain = format!("{err:#}");
        assert!(
            err.to_string()
                .contains("Token expired and refresh failed. Please login again.")
        );
        assert!(display_chain.contains("Token refresh failed (401 Unauthorized)"));
        assert!(display_chain.contains("invalid_token"));
        Ok(())
    }
}

mod token_expiry_from_lifetime_tests {
    use super::*;

    #[test]
    fn rejects_zero_expires_in() -> anyhow::Result<()> {
        let err = anyhow::Context::context(
            token_expiry_from_lifetime(1_000_000, 0).err(),
            "expected error",
        )?;
        assert!(err.to_string().contains("expires_in must be positive"));
        Ok(())
    }

    #[test]
    fn rejects_negative_expires_in() -> anyhow::Result<()> {
        let err = anyhow::Context::context(
            token_expiry_from_lifetime(1_000_000, -1).err(),
            "expected error",
        )?;
        assert!(err.to_string().contains("expires_in must be positive"));
        Ok(())
    }

    #[test]
    fn rejects_overflowing_expires_in() -> anyhow::Result<()> {
        let err = anyhow::Context::context(
            token_expiry_from_lifetime(i64::MAX, 1).err(),
            "expected error",
        )?;
        assert!(err.to_string().contains("expires_in is too large"));
        Ok(())
    }

    #[test]
    fn returns_valid_expiry() -> anyhow::Result<()> {
        let expiry = anyhow::Context::context(token_expiry_from_lifetime(1_000, 3600), "unwrap")?;
        assert_eq!(expiry, 4_600);
        Ok(())
    }
}

mod token_needs_refresh_no_expiry_tests {
    use super::*;

    #[test]
    fn returns_false_when_no_expiry_set() -> anyhow::Result<()> {
        let config = Config::default();
        assert!(!token_needs_refresh(&config).context("unwrap")?);
        Ok(())
    }
}
