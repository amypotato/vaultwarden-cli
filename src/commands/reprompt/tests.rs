use super::*;
use crate::config::mock_keyring::MockKeyring;

fn unlocked() -> Config {
    Config {
        server: Some("https://vault.example".into()),
        client_id: Some("user.reprompt".into()),
        email: Some("user@example.com".into()),
        access_token: Some("fixture".into()),
        encrypted_key: Some("2.iv|ciphertext|mac".into()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
        ..Config::default()
    }
}

fn proof() -> Proof {
    Proof {
        keys: CryptoKeys::from_key_bytes([1; 32], [2; 32]),
        #[cfg(target_os = "macos")]
        enrollment: None,
    }
}

#[test]
fn password_proof_requires_fresh_input_and_a_valid_authenticated_key() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let mut config = unlocked().with_config_dir(temp.path());
    config.kdf_iterations = crate::crypto::KdfIterations::new(1000);
    config.encrypted_key = Some(unlock::tests::encrypt_symmetric_key_for_test(
        &[7; 64],
        "fixture",
        "user@example.com",
        1000,
    )?);
    config.crypto_keys = Some(CryptoKeys::from_key_bytes([7; 32], [7; 32]));
    config.save()?;
    let accepted = authenticate(&config, || Ok("fixture".into()))?;
    tokio_test::block_on(accepted.validate(&config))?;
    assert!(authenticate(&config, || Ok("wrong".into())).is_err());
    assert!(authenticate(&config, || Err(io::ErrorKind::Interrupted.into())).is_err());

    let key = config.encrypted_key.as_mut().context("missing key")?;
    key.truncate(key.rfind('|').context("missing MAC")?);
    let err = authenticate(&config, || Ok("fixture".into()))
        .err()
        .context("missing MAC accepted")?;
    assert!(err.to_string().contains("authenticated vault key"));
    Ok(())
}

#[test]
fn fresh_proof_requires_both_key_halves_and_the_same_session() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let config = unlocked().with_config_dir(temp.path());
    config.save()?;
    tokio_test::block_on(proof().validate(&config))?;
    for (enc, mac) in [(1, 3), (3, 2)] {
        let mut mismatch = proof();
        mismatch.keys = CryptoKeys::from_key_bytes([enc; 32], [mac; 32]);
        assert!(tokio_test::block_on(mismatch.validate(&config)).is_err());
    }
    tokio_test::block_on(SessionStore::acquire(&config))?.lock()?;
    assert!(tokio_test::block_on(proof().validate(&config)).is_err());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn enrollment_alone_never_selects_touch_id_and_invalid_records_do_not_fall_back() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let mut config = unlocked();
    let cancelled = || Err(io::Error::other("password requested"));
    config.save_touch_id(b"broken")?;
    let error = authenticate(&config, cancelled)
        .err()
        .context("unexpected approval")?;
    assert_eq!(error.to_string(), "password requested");
    config.touch_id_reprompt = true;
    let error = authenticate(&config, cancelled)
        .err()
        .context("unexpected approval")?;
    assert!(error.to_string().contains("touch_id_reprompt"));
    config.delete_touch_id()?;
    let error = authenticate(&config, cancelled)
        .err()
        .context("unexpected approval")?;
    assert_eq!(error.to_string(), "password requested");
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn touch_id_approval_expires_on_opt_out_or_enrollment_change() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let mut config = unlocked().with_config_dir(temp.path());
    config.save_touch_id(b"original")?;
    config.touch_id_reprompt = true;
    config.save()?;
    let approval = || Proof {
        enrollment: Some(b"original".to_vec()),
        ..proof()
    };
    tokio_test::block_on(approval().validate(&config))?;
    config.touch_id_reprompt = false;
    config.save()?;
    assert!(tokio_test::block_on(approval().validate(&config)).is_err());
    config.touch_id_reprompt = true;
    config.save()?;
    config.save_touch_id(b"replacement")?;
    assert!(tokio_test::block_on(approval().validate(&config)).is_err());
    Ok(())
}
