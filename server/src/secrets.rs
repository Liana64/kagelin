use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
};
use p256::SecretKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerSecrets {
    pub session_secret: String,
    pub vapid_public_key: String,
    pub vapid_private_key: String,
    pub credential_enc_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialSecrets {
    session_secret: Option<String>,
    vapid_public_key: Option<String>,
    vapid_private_key: Option<String>,
    credential_enc_key: Option<String>,
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn generate_vapid_keys() -> (String, String) {
    let secret = SecretKey::random(&mut rand::thread_rng());
    let pub_point = secret.public_key().to_sec1_bytes();
    let priv_bytes = secret.to_bytes();
    (B64URL.encode(pub_point), B64URL.encode(priv_bytes))
}

fn write_secrets_atomic(path: &Path, secrets: &ServerSecrets) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("secrets.json"),
        std::process::id(),
        random_hex(6),
    );
    let tmp_path = path.with_file_name(tmp_name);
    let content = serde_json::to_string_pretty(secrets)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, content)?;
    }

    fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn load_or_create_secrets(secrets_path: &str) -> std::io::Result<ServerSecrets> {
    let is_memory = secrets_path == ":memory:";
    let path = Path::new(secrets_path);

    if !is_memory && path.exists() {
        let raw = fs::read_to_string(path)?;
        let parsed = serde_json::from_str::<PartialSecrets>(&raw).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Corrupt secrets file {}: {e}", path.display()),
            )
        })?;
        let non_empty = |opt: Option<String>| opt.filter(|s| !s.trim().is_empty());
        let (Some(session_secret), Some(vapid_public_key), Some(vapid_private_key)) = (
            non_empty(parsed.session_secret),
            non_empty(parsed.vapid_public_key),
            non_empty(parsed.vapid_private_key),
        ) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Incomplete secrets file {}: missing required fields",
                    path.display()
                ),
            ));
        };
        if let Some(credential_enc_key) = non_empty(parsed.credential_enc_key) {
            return Ok(ServerSecrets {
                session_secret,
                vapid_public_key,
                vapid_private_key,
                credential_enc_key,
            });
        }
        let backfilled = ServerSecrets {
            session_secret,
            vapid_public_key,
            vapid_private_key,
            credential_enc_key: random_hex(32),
        };
        write_secrets_atomic(path, &backfilled)?;
        return Ok(backfilled);
    }

    let (vapid_public_key, vapid_private_key) = generate_vapid_keys();
    let secrets = ServerSecrets {
        session_secret: random_hex(32),
        vapid_public_key,
        vapid_private_key,
        credential_enc_key: random_hex(32),
    };

    if !is_memory {
        write_secrets_atomic(path, &secrets)?;
    }

    Ok(secrets)
}

fn cipher_from_hex(key_hex: &str) -> Result<Aes256Gcm, String> {
    let key_bytes = hex::decode(key_hex).map_err(|_| "Invalid hex encryption key".to_string())?;
    if key_bytes.len() != 32 {
        return Err("Expected 32-byte encryption key".into());
    }
    Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| "Invalid AES key".into())
}

pub fn encrypt_secret_pair(plaintext: &str, key_hex: &str) -> Result<(String, String), String> {
    let cipher = cipher_from_hex(key_hex)?;
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext.as_bytes())
        .map_err(|_| "Encryption failed".to_string())?;
    Ok((B64.encode(ct), B64.encode(iv)))
}

pub fn decrypt_secret_pair(
    ciphertext_b64: &str,
    iv_b64: &str,
    key_hex: &str,
) -> Result<String, String> {
    let cipher = cipher_from_hex(key_hex)?;
    let iv = B64.decode(iv_b64).map_err(|_| "Invalid IV".to_string())?;
    let ct = B64
        .decode(ciphertext_b64)
        .map_err(|_| "Invalid ciphertext".to_string())?;
    if iv.len() != 12 {
        return Err("Invalid IV length".into());
    }
    let pt = cipher
        .decrypt(Nonce::from_slice(&iv), ct.as_slice())
        .map_err(|_| "Decryption failed".to_string())?;
    String::from_utf8(pt).map_err(|_| "Invalid UTF-8".into())
}

const PUSH_ENC_PREFIX: &str = "enc:v1:";

pub fn encrypt_push_token(plaintext: &str, user_id: &str, key_hex: &str) -> Result<String, String> {
    let cipher = cipher_from_hex(key_hex)?;
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct_with_tag = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext.as_bytes(),
                aad: user_id.as_bytes(),
            },
        )
        .map_err(|_| "Encryption failed".to_string())?;
    let split = ct_with_tag.len().saturating_sub(16);
    let (ct, tag) = ct_with_tag.split_at(split);
    Ok(format!(
        "{PUSH_ENC_PREFIX}{}:{}:{}",
        B64.encode(iv),
        B64.encode(tag),
        B64.encode(ct)
    ))
}

pub fn decrypt_push_token(stored: Option<&str>, user_id: &str, key_hex: &str) -> Option<String> {
    let raw = stored?;
    if !raw.starts_with(PUSH_ENC_PREFIX) {
        return Some(raw.to_string());
    }
    let parts: Vec<&str> = raw[PUSH_ENC_PREFIX.len()..].split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let iv = B64.decode(parts[0]).ok()?;
    let tag = B64.decode(parts[1]).ok()?;
    let ct = B64.decode(parts[2]).ok()?;
    if iv.len() != 12 || tag.len() != 16 {
        return None;
    }
    let cipher = cipher_from_hex(key_hex).ok()?;
    let mut combined = Vec::with_capacity(ct.len() + tag.len());
    combined.extend_from_slice(&ct);
    combined.extend_from_slice(&tag);
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: combined.as_slice(),
                aad: user_id.as_bytes(),
            },
        )
        .ok()?;
    String::from_utf8(pt).ok()
}
