use crate::response::InitResponse;
use std::fs;
use std::path::PathBuf;

pub fn execute(bare: bool, path: Option<String>) -> Result<InitResponse, crate::errors::LitError> {
    execute_with_options(bare, path, false)
}

pub fn execute_with_options(
    bare: bool,
    path: Option<String>,
    encrypt: bool,
) -> Result<InitResponse, crate::errors::LitError> {
    use crate::crypto::encryption::{
        prompt_for_passphrase_confirmation, EncryptionConfig, EncryptionKey, EncryptionManager,
    };

    let repo_path = if let Some(p) = path {
        PathBuf::from(p)
    } else {
        std::env::current_dir().map_err(|e| format!("Failed to get current directory: {}", e))?
    };

    // Fast check before prompting for passphrase.
    let lit_dir = repo_path.join(".lit");
    if lit_dir.symlink_metadata().is_ok() {
        return Err(format!("Repository already exists at {}", repo_path.display()).into());
    }

    // Validate/acquire passphrase before creating repository directories on disk.
    let passphrase = if encrypt {
        Some(prompt_for_passphrase_confirmation(
            "Enter repository encryption passphrase: ",
        )?)
    } else {
        None
    };

    // Stage the entire `.lit` directory inside a private tempdir and publish
    // atomically with a no-replace directory rename so concurrent writers never
    // observe a partially initialized plaintext repository.
    fs::create_dir_all(&repo_path)
        .map_err(|e| format!("Failed to create repository directory: {}", e))?;
    let mut stage_builder = tempfile::Builder::new();
    stage_builder.prefix(".lit-init-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        stage_builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = stage_builder
        .tempdir_in(&repo_path)
        .map_err(|e| format!("Failed to create init staging directory: {}", e))?;
    let staged_lit = stage.path().join(".lit");
    fs::create_dir(&staged_lit)
        .map_err(|e| format!("Failed to create staged .lit directory: {}", e))?;

    // Create subdirectories inside the private stage.
    fs::create_dir_all(staged_lit.join("objects"))
        .map_err(|e| format!("Failed to create objects directory: {}", e))?;
    fs::create_dir_all(staged_lit.join("refs").join("heads"))
        .map_err(|e| format!("Failed to create refs/heads directory: {}", e))?;
    fs::create_dir_all(staged_lit.join("refs").join("tags"))
        .map_err(|e| format!("Failed to create refs/tags directory: {}", e))?;
    fs::create_dir_all(staged_lit.join("refs").join("remotes"))
        .map_err(|e| format!("Failed to create refs/remotes directory: {}", e))?;

    let config_content = if bare {
        "[core]\n    bare = true\n"
    } else {
        "[core]\n    bare = false\n"
    };
    fs::write(staged_lit.join("config"), config_content)
        .map_err(|e| format!("Failed to create config: {}", e))?;
    fs::write(staged_lit.join("description"), "Unnamed Lit repository.\n")
        .map_err(|e| format!("Failed to create description: {}", e))?;

    if let Some(pass) = passphrase.as_deref() {
        let key_rel = ".lit/keys/master.key".to_string();
        let key_abs = stage.path().join(&key_rel);
        let key = EncryptionKey::from_passphrase(pass, &EncryptionKey::generate_salt())?;
        key.save(
            key_abs.to_str().ok_or("Repository key path is not UTF-8")?,
            pass,
        )?;

        let enc_config = EncryptionConfig {
            enabled: true,
            key_file: key_rel,
            fips_mode: true,
            cache_timeout_secs: 300,
        };
        enc_config.save(stage.path())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                staged_lit.join("encryption.toml"),
                fs::Permissions::from_mode(0o600),
            )
            .map_err(|e| format!("Failed to set encryption.toml permissions: {e}"))?;
        }

        let manager = EncryptionManager::from_key(enc_config, &key)?;
        if !bare {
            let enc_head = manager.encrypt(b"ref: refs/heads/main\n")?;
            write_private(&staged_lit.join("HEAD"), &enc_head)?;
        }
        use crate::storage::Index;
        let index = Index::new();
        index.save_with_encryption(stage.path(), Some(pass))?;
    } else {
        if !bare {
            fs::write(staged_lit.join("HEAD"), "ref: refs/heads/main\n")
                .map_err(|e| format!("Failed to create HEAD: {}", e))?;
        }
        use crate::storage::Index;
        let index = Index::new();
        index.save(stage.path())?;
    }

    #[cfg(unix)]
    {
        fs::File::open(&staged_lit).and_then(|d| d.sync_all())?;
    }
    publish_lit_dir(&staged_lit, &lit_dir).map_err(|err| {
        if lit_dir.symlink_metadata().is_ok() {
            crate::errors::LitError::from(format!(
                "Repository already exists at {}",
                repo_path.display()
            ))
        } else {
            err
        }
    })?;
    #[cfg(unix)]
    {
        let _ = fs::File::open(&repo_path).and_then(|d| d.sync_all());
    }

    Ok(InitResponse {
        path: lit_dir.display().to_string(),
        bare,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn publish_lit_dir(
    source: &std::path::Path,
    target: &std::path::Path,
) -> Result<(), crate::errors::LitError> {
    super::worktree::publish_new_directory(source, target)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn publish_lit_dir(
    source: &std::path::Path,
    target: &std::path::Path,
) -> Result<(), crate::errors::LitError> {
    if target.symlink_metadata().is_ok() {
        return Err("Repository .lit directory already exists".into());
    }
    fs::rename(source, target).map_err(|e| format!("Failed to publish .lit directory: {e}").into())
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), crate::errors::LitError> {
    use std::io::Write;
    let parent = path.parent().ok_or("Missing parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
