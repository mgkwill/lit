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

    // Check if already a repository (fast check before prompting for passphrase).
    if repo_path.join(".lit").symlink_metadata().is_ok() {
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

    // Ensure parent repo directory exists, then create `.lit` exclusively so a
    // competing initializer cannot be overwritten or deleted during cleanup.
    fs::create_dir_all(&repo_path)
        .map_err(|e| format!("Failed to create repository directory: {}", e))?;
    let lit_dir = repo_path.join(".lit");
    match fs::create_dir(&lit_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!("Repository already exists at {}", repo_path.display()).into());
        }
        Err(e) => return Err(format!("Failed to create .lit directory: {}", e).into()),
    }

    let init_result = (|| -> Result<(), crate::errors::LitError> {
        // Create subdirectories
        fs::create_dir_all(lit_dir.join("objects"))
            .map_err(|e| format!("Failed to create objects directory: {}", e))?;

        fs::create_dir_all(lit_dir.join("refs").join("heads"))
            .map_err(|e| format!("Failed to create refs/heads directory: {}", e))?;

        fs::create_dir_all(lit_dir.join("refs").join("tags"))
            .map_err(|e| format!("Failed to create refs/tags directory: {}", e))?;

        fs::create_dir_all(lit_dir.join("refs").join("remotes"))
            .map_err(|e| format!("Failed to create refs/remotes directory: {}", e))?;

        // Create config file
        let config_content = if bare {
            "[core]\n    bare = true\n"
        } else {
            "[core]\n    bare = false\n"
        };

        fs::write(lit_dir.join("config"), config_content)
            .map_err(|e| format!("Failed to create config: {}", e))?;

        // Create description
        fs::write(lit_dir.join("description"), "Unnamed Lit repository.\n")
            .map_err(|e| format!("Failed to create description: {}", e))?;

        if let Some(pass) = passphrase.as_deref() {
            let key_rel = ".lit/keys/master.key".to_string();
            let key_abs = repo_path.join(&key_rel);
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
            enc_config.save(&repo_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(
                    lit_dir.join("encryption.toml"),
                    fs::Permissions::from_mode(0o600),
                )
                .map_err(|e| format!("Failed to set encryption.toml permissions: {e}"))?;
            }

            let manager = EncryptionManager::from_key(enc_config, &key)?;
            // Create encrypted HEAD
            if !bare {
                let enc_head = manager.encrypt(b"ref: refs/heads/main\n")?;
                write_private(&lit_dir.join("HEAD"), &enc_head)?;
            }
            // Create encrypted empty index
            use crate::storage::Index;
            let index = Index::new();
            index.save_with_encryption(&repo_path, Some(pass))?;
        } else {
            // Create HEAD
            if !bare {
                fs::write(lit_dir.join("HEAD"), "ref: refs/heads/main\n")
                    .map_err(|e| format!("Failed to create HEAD: {}", e))?;
            }

            // Create empty index
            use crate::storage::Index;
            let index = Index::new();
            index.save(&repo_path)?;
        }
        Ok(())
    })();

    if let Err(err) = init_result {
        let _ = fs::remove_dir_all(&lit_dir);
        return Err(err);
    }

    Ok(InitResponse {
        path: lit_dir.display().to_string(),
        bare,
    })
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
