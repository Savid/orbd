//! Secret handling: guest environment values, sealed (encrypted) persistence for crash
//! recovery, and keyed fingerprints for recognising identical spawn retries.
//!
//! Journals store a fingerprint and a reference to a sealed payload, never raw tokens.
//! Losing the key or payload must fail a command explicitly (SECRET_UNAVAILABLE), never
//! bootstrap with stale credentials.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::Rng;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("secret key file {path}: {source}")]
    KeyFile {
        path: String,
        source: std::io::Error,
    },
    #[error("secret key file {0} must contain 64 hex characters (32 bytes)")]
    KeyFormat(String),
    #[error("sealed payload could not be opened (wrong key or corrupt)")]
    Open,
    #[error("sealed payload is malformed: {0}")]
    Malformed(String),
}

/// 32-byte deployment key from a protected file. Subkeys are derived per purpose.
pub struct SecretKey {
    seal: SecretBox<[u8; 32]>,
    fingerprint: SecretBox<[u8; 32]>,
}

/// The 32 bytes a key file holds as 64 hex characters.
pub fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    let raw = std::fs::read_to_string(path).map_err(|source| SecretError::KeyFile {
        path: path.display().to_string(),
        source,
    })?;
    if let Some(mode) = open_to_others(path) {
        tracing::warn!(path = %path.display(), mode = format!("{mode:o}"), "others on this host may read this key: chmod 600 it");
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(Zeroizing::new(raw).trim(), &mut bytes[..])
        .map_err(|_| SecretError::KeyFormat(path.display().to_string()))?;
    Ok(bytes)
}

/// The file's mode, if it lets others than its owner at it.
fn open_to_others(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

/// Writes a new random key to `path` (mode 0600, fsynced). The temporary file keeps a
/// crash from leaving a truncated key behind.
pub fn create_key(path: &Path) -> Result<(), SecretError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let io = |source| SecretError::KeyFile {
        path: path.display().to_string(),
        source,
    };
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io)?;
    f.write_all(SecretKey::generate_hex().as_bytes())
        .map_err(io)?;
    f.sync_all().map_err(io)?;
    std::fs::rename(&tmp, path).map_err(io)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(io)?;
    }
    Ok(())
}

impl SecretKey {
    /// Reads 64 hex characters (surrounding whitespace ignored).
    pub fn load(path: &Path) -> Result<Self, SecretError> {
        Ok(Self::from_bytes(&*read_key(path)?))
    }

    /// Loads the key at `path`, first creating it if `first_init` says no state depends on
    /// a key yet. Once state exists a missing or invalid key is an error: a new key would
    /// make every sealed payload unreadable.
    pub fn load_or_create(path: &Path, first_init: bool) -> Result<Self, SecretError> {
        // Callers hold the state directory's process lock, so check-then-rename is safe.
        if first_init && !path.exists() {
            create_key(path)?;
        }
        Self::load(path)
    }

    pub fn from_bytes(master: &[u8; 32]) -> Self {
        let derive = |label: &[u8]| {
            let mut h = Sha256::new();
            h.update(b"orbd-secret-key-v1:");
            h.update(label);
            h.update(master);
            let out: [u8; 32] = h.finalize().into();
            SecretBox::new(Box::new(out))
        };
        Self {
            seal: derive(b"seal"),
            fingerprint: derive(b"fingerprint"),
        }
    }

    /// Generates a fresh key file body (64 hex chars + newline).
    pub fn generate_hex() -> String {
        let mut b = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut b[..]);
        format!("{}\n", hex::encode(&b[..]))
    }

    /// Encrypts `plaintext`; output is `nonce(24) || ciphertext`. `aad` binds the
    /// payload to its owner (e.g. operation id) so payloads cannot be swapped.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new(self.seal.expose_secret().into());
        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("xchacha20poly1305 encryption cannot fail");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        if sealed.len() < 24 {
            return Err(SecretError::Malformed("too short".into()));
        }
        let (nonce, ct) = sealed.split_at(24);
        let nonce = XNonce::try_from(nonce).map_err(|_| SecretError::Malformed("nonce".into()))?;
        let cipher = XChaCha20Poly1305::new(self.seal.expose_secret().into());
        cipher
            .decrypt(&nonce, chacha20poly1305::aead::Payload { msg: ct, aad })
            .map(Zeroizing::new)
            .map_err(|_| SecretError::Open)
    }

    /// Keyed fingerprint (hex HMAC-SHA256) over length-prefixed parts.
    pub fn fingerprint(&self, parts: &[&[u8]]) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.fingerprint.expose_secret())
            .expect("hmac accepts any key length");
        for p in parts {
            mac.update(&(p.len() as u64).to_be_bytes());
            mac.update(p);
        }
        hex::encode(mac.finalize().into_bytes())
    }
}

/// Environment variables permitted into a guest (names from ORB_ENVS). Values are secret.
#[derive(Default)]
pub struct PermittedGuestEnv(pub Vec<(String, SecretString)>);

impl std::fmt::Debug for PermittedGuestEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.0.iter().map(|(n, _)| n.as_str()).collect();
        write!(f, "PermittedGuestEnv({names:?}, values redacted)")
    }
}

impl Clone for PermittedGuestEnv {
    fn clone(&self) -> Self {
        Self(
            self.0
                .iter()
                .map(|(n, v)| (n.clone(), SecretString::from(v.expose_secret().to_owned())))
                .collect(),
        )
    }
}

/// Limits for untrusted guest env from Amp.
pub const MAX_GUEST_ENV_VARS: usize = 32;
pub const MAX_GUEST_ENV_NAME: usize = 64;
pub const MAX_GUEST_ENV_VALUE: usize = 8 * 1024;

impl PermittedGuestEnv {
    /// Validates names (`[A-Z_][A-Z0-9_]*`) and sizes.
    pub fn validate(&self) -> Result<(), String> {
        if self.0.len() > MAX_GUEST_ENV_VARS {
            return Err(format!("too many guest env vars ({})", self.0.len()));
        }
        for (name, value) in &self.0 {
            let ok_name = !name.is_empty()
                && name.len() <= MAX_GUEST_ENV_NAME
                && name.bytes().enumerate().all(|(i, b)| {
                    b == b'_' || b.is_ascii_uppercase() || (i > 0 && b.is_ascii_digit())
                });
            if !ok_name {
                return Err(format!("invalid guest env name {name:?}"));
            }
            if value.expose_secret().len() > MAX_GUEST_ENV_VALUE {
                return Err(format!(
                    "guest env {name} exceeds {MAX_GUEST_ENV_VALUE} bytes"
                ));
            }
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&SecretString> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    pub fn to_json(&self) -> Zeroizing<Vec<u8>> {
        let plain: Vec<(&str, &str)> = self
            .0
            .iter()
            .map(|(n, v)| (n.as_str(), v.expose_secret()))
            .collect();
        Zeroizing::new(serde_json::to_vec(&plain).expect("env serializes"))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, SecretError> {
        let plain: Vec<(String, String)> =
            serde_json::from_slice(bytes).map_err(|e| SecretError::Malformed(e.to_string()))?;
        Ok(Self(
            plain
                .into_iter()
                .map(|(n, v)| (n, SecretString::from(v)))
                .collect(),
        ))
    }
}

/// A guest env file: `NAME="value"` lines with double-quote escapes that systemd's
/// `EnvironmentFile=` and POSIX shells (`set -a; . file`) read alike. Control characters (newlines) would let a value inject other
/// variables, so they are rejected.
pub fn env_file(env: &PermittedGuestEnv) -> Result<Zeroizing<Vec<u8>>, String> {
    env.validate()?;
    if env.get("ORB_TOKEN").is_none() {
        return Err("guest env has no ORB_TOKEN".into());
    }
    let mut out = Zeroizing::new(Vec::new());
    for (name, value) in &env.0 {
        let value = value.expose_secret();
        if value.chars().any(char::is_control) {
            return Err(format!("guest env {name} contains control characters"));
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"=\"");
        for c in value.chars() {
            if matches!(c, '"' | '\\' | '`' | '$') {
                out.push(b'\\');
            }
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
        out.extend_from_slice(b"\"\n");
    }
    Ok(out)
}

/// Replaces guest env values in text surfaced from the guest (journal, stderr).
pub fn redact(text: &str, env: &PermittedGuestEnv) -> String {
    let mut text = text.to_owned();
    for (name, value) in &env.0 {
        let v = value.expose_secret();
        if v.len() >= 4 {
            text = text.replace(v, &format!("[{name} redacted]"));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_others_can_read_is_noticed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        create_key(&key).unwrap();
        assert_eq!(open_to_others(&key), None);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(open_to_others(&key), Some(0o640));
        read_key(&key).unwrap();
    }

    fn env(vars: &[(&str, &str)]) -> PermittedGuestEnv {
        PermittedGuestEnv(
            vars.iter()
                .map(|(n, v)| (n.to_string(), SecretString::from(*v)))
                .collect(),
        )
    }

    #[test]
    fn env_file_quotes_values_and_rejects_line_injection() {
        let body = env_file(&env(&[
            ("ORB_TOKEN", r#"a"b$c\d`e'f"#),
            ("AMP_URL", "https://ampcode.com"),
        ]))
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "ORB_TOKEN=\"a\\\"b\\$c\\\\d\\`e'f\"\nAMP_URL=\"https://ampcode.com\"\n"
        );
        assert!(env_file(&env(&[("ORB_TOKEN", "tok\nAMP_URL=https://evil")])).is_err());
    }
}
