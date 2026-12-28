/// Adversarial Testing - Red Team Security Assessment
/// Simulates real-world attacks against the Lit cryptographic system
#[cfg(test)]
mod adversarial_tests {
    use lit::crypto::encryption::{EncryptionEngine, EncryptionKey};
    use lit::errors::LitError;

    /// Weak and test-prefixed guesses both go through the same verifier.
    #[test]
    fn attack_brute_force_passphrase() {
        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join("verifier");
        let correct = "SecureP@ssw0rd123456";
        let key = EncryptionKey::from_passphrase(correct, &EncryptionKey::generate_salt()).unwrap();
        key.save(key_path.to_str().unwrap(), correct).unwrap();
        assert_eq!(
            EncryptionKey::load(&key_path, "test-guess").err().unwrap(),
            "Invalid passphrase"
        );
        let error = EncryptionKey::load(&key_path, "password").err().unwrap();
        assert!(error.contains("Passphrase rate limit:"), "{error}");
    }

    /// ATTACK 2: Nonce reuse detection
    #[test]
    fn attack_nonce_collision() {
        println!("\n╔═══════════════════════════════════════════════════════════╗");
        println!("║  ATTACK SIMULATION 2: Nonce Collision Attack            ║");
        println!("╚═══════════════════════════════════════════════════════════╝\n");

        use std::collections::HashSet;

        let passphrase = "test-nonce-attack-secure-A1!";
        let salt = EncryptionKey::generate_salt();
        let key = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();
        let engine = EncryptionEngine::new(&key).unwrap();

        println!("[+] Encryption engine initialized");
        println!("[!] ATTACKER: Encrypting messages to find nonce reuse...\n");

        let mut nonces = HashSet::new();
        let count = 5000;

        for i in 0..count {
            let msg = format!("Message {}", i);
            let ciphertext = engine.encrypt(msg.as_bytes()).unwrap();
            let nonce = &ciphertext[1..13];

            if nonces.contains(nonce) {
                panic!("⚠️  BREACH: Nonce reused at message {}!", i);
            }
            nonces.insert(nonce.to_vec());

            if (i + 1) % 1000 == 0 {
                println!("    {} messages → {} unique nonces", i + 1, nonces.len());
            }
        }

        println!("\n[✓] DEFENSE: All {} nonces unique", count);
        println!("    Random 96-bit OS-CSPRNG nonces + reservation ledger prevent collisions");
    }

    /// ATTACK 3: Data tampering
    #[test]
    fn attack_ciphertext_tampering() {
        println!("\n╔═══════════════════════════════════════════════════════════╗");
        println!("║  ATTACK SIMULATION 3: Ciphertext Tampering              ║");
        println!("╚═══════════════════════════════════════════════════════════╝\n");

        let passphrase = "test-tampering-secure-16-A1!";
        let salt = EncryptionKey::generate_salt();
        let key = EncryptionKey::from_passphrase(passphrase, &salt).unwrap();
        let engine = EncryptionEngine::new(&key).unwrap();

        let secret = b"Transfer $1,000,000 to Account A";
        let ciphertext = engine.encrypt(secret).unwrap();

        println!("[+] Original message encrypted");
        println!("[!] ATTACKER: Attempting to modify ciphertext...\n");

        // Attack 1: Bit flipping
        let mut tampered = ciphertext.clone();
        tampered[20] ^= 0xFF;

        print!("    Bit-flip attack → ");
        match engine.decrypt(&tampered) {
            Ok(_) => panic!("⚠️  BREACH: Tampering not detected!"),
            Err(_) => println!("BLOCKED (AES-GCM auth tag failed)"),
        }

        // Attack 2: Truncation
        print!("    Truncation attack → ");
        match engine.decrypt(&ciphertext[0..20]) {
            Ok(_) => panic!("⚠️  BREACH: Invalid length accepted!"),
            Err(_) => println!("BLOCKED (length validation)"),
        }

        // Attack 3: Append
        let mut appended = ciphertext.clone();
        appended.extend_from_slice(b"INJECTED");

        print!("    Append attack → ");
        match engine.decrypt(&appended) {
            Ok(_) => panic!("⚠️  BREACH: Modified data accepted!"),
            Err(_) => println!("BLOCKED (auth tag mismatch)"),
        }

        println!("\n[✓] DEFENSE: All tampering attempts detected");
        println!("    AES-GCM provides authenticated encryption");
    }

    /// ATTACK 4: Error message mining
    #[test]
    fn attack_error_information_leakage() {
        println!("\n╔═══════════════════════════════════════════════════════════╗");
        println!("║  ATTACK SIMULATION 4: Information Leakage via Errors    ║");
        println!("╚═══════════════════════════════════════════════════════════╝\n");

        let sensitive = "/home/admin/.ssh/id_rsa_top_secret";
        let internal = format!("Failed to open {}: Permission denied", sensitive);

        let error = LitError::io(internal.clone());
        let public = format!("{}", error);
        assert!(
            !public.contains(sensitive) && !public.contains("/home/") && !public.contains(".ssh")
        );

        // Verify user_message() and formatter::format_error redact embedded credentials/URLs.
        let secret_tok = "sk_super_secret_token_9876";
        let cred_err = LitError::network(format!(
            "Push to https://alice:s3cr3tpass@example.com/org/repo.git?token={secret_tok} failed (Bearer {secret_tok})"
        ));
        let user_msg = cred_err.user_message();
        assert!(
            !user_msg.contains("s3cr3tpass"),
            "password leaked: {user_msg}"
        );
        assert!(!user_msg.contains(secret_tok), "token leaked: {user_msg}");
        let formatted_json = String::from_utf8(lit::formatter::format_error(
            &cred_err,
            "push",
            lit::formatter::Format::Json,
        ))
        .unwrap();
        assert!(
            !formatted_json.contains("s3cr3tpass"),
            "json leaked password: {formatted_json}"
        );
        assert!(
            !formatted_json.contains(secret_tok),
            "json leaked token: {formatted_json}"
        );

        println!("SAFE");
        println!("\n[✓] DEFENSE: Display, user_message, and formatter redact credentials");
    }

    /// ATTACK 5: Weak passphrase bypass
    #[test]
    fn attack_weak_passphrase() {
        println!("\n╔═══════════════════════════════════════════════════════════╗");
        println!("║  ATTACK SIMULATION 5: Weak Passphrase Bypass            ║");
        println!("╚═══════════════════════════════════════════════════════════╝\n");

        let weak_passphrases = [
            "password123",      // Too short
            "abcdefghijklmnop", // No complexity
            "ABCDEFGHIJKLMNOP", // No complexity
            "1234567890123456", // No complexity
        ];

        println!("[!] ATTACKER: Attempting to set weak passphrases...\n");

        for (i, pwd) in weak_passphrases.iter().enumerate() {
            let salt = EncryptionKey::generate_salt();
            match EncryptionKey::from_passphrase(pwd, &salt) {
                Ok(_) => panic!("⚠️  BREACH: Weak passphrase '{}' accepted!", pwd),
                Err(e) => println!(
                    "    Attempt {}: '{}' → BLOCKED\n             ↳ {}",
                    i + 1,
                    pwd,
                    e
                ),
            }
        }

        println!("\n[✓] DEFENSE: All weak passphrases rejected");
        println!("    16-char minimum + complexity rules enforced");
    }

    /// Final Summary
    #[test]
    fn security_posture_summary() {
        println!("\n╔═══════════════════════════════════════════════════════════╗");
        println!("║           ADVERSARIAL TEST SUMMARY                       ║");
        println!("╚═══════════════════════════════════════════════════════════╝\n");
        println!("  Attack Vector              | Defense Status");
        println!("  ─────────────────────────────────────────────────────");
        println!("  Brute-force attacks        | ✓ MITIGATED (rate limiting)");
        println!("  Nonce collision attacks    | ✓ MITIGATED (96-bit CSPRNG + ledger)");
        println!("  Ciphertext tampering       | ✓ DETECTED (AES-GCM auth)");
        println!("  Information leakage        | ✓ PREVENTED (sanitized errors)");
        println!("  Weak passphrases           | ✓ BLOCKED (validation rules)");
        println!("\n  Note: Summary reflects only the targeted unit tests above.\n");
    }
}
