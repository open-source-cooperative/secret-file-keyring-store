//! Encrypted file service.
//!
//! # Store format
//!
//! The file contains a JSON object with the following fields (format version 1):
//!
//! | Field | Format | Meaning |
//! | --- | --- | --- |
//! | `version` | Unsigned 32-bit integer | Store format version, currently `1`. |
//! | `next_id` | Unsigned 64-bit integer | ID to assign to the next record. |
//! | `salt` | Base64 string encoding 16 bytes | Random salt generated when the store is first created. |
//! | `nonce` | Base64 string encoding 24 bytes | Random nonce generated on every write. |
//! | `ciphertext` | Base64 string | Encrypted records followed by the Poly1305 authentication tag. |
//!
//! All Base64 values use the standard alphabet with padding.
//!
//! After decryption, the payload is a UTF-8 JSON array of serialized Record objects.
//! The binary secrets in record objects are serialized using Base85 strings (RFC 1924).
//! An empty store encrypts `[]`.
//!
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, flock};

use rand::TryRng;
use rand::rngs::SysRng;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_with::{base64::Base64, serde_as};

use zeroize::{Zeroize, Zeroizing};

use crate::errors::platform_failure;
use keyring_core::error::{Error, Result};

/// An encrypted credential store unlocked through a secret.
pub(super) struct FileService {
    keyring_file: PathBuf,
    lock_file: PathBuf,
    key: [u8; KEY_LEN],
    salt: [u8; SALT_LEN],
}

impl FileService {
    pub(super) fn new(keyring_file: &Path, secret: &[u8]) -> Result<Self> {
        let mut lock_file = keyring_file.as_os_str().to_os_string();
        lock_file.push(".lock");
        let lock_file = PathBuf::from(lock_file);
        let _lock = lock(&lock_file, FlockOperation::LockExclusive)?;

        let keyring_file = keyring_file.to_path_buf();
        let existing = read_envelope(&keyring_file)?;

        // Get pre-existing salt or generate a new one.
        let salt = match &existing {
            Some(envelope) => envelope.salt,
            None => random::<SALT_LEN>()?,
        };

        let store = Self {
            keyring_file,
            lock_file,
            key: derive(secret, &salt),
            salt,
        };

        match existing {
            Some(envelope) => {
                store.decrypt(&envelope)?;
            }
            None => store.save(&Records::new(), 0)?,
        }

        Ok(store)
    }

    pub(super) fn find_matching_items(&self, attributes: &HashMap<&str, &str>) -> Result<Vec<u64>> {
        let _lock = lock(&self.lock_file, FlockOperation::LockShared)?;
        let (_, records) = self.load()?;
        Ok(records
            .iter()
            .filter(|r| {
                attributes
                    .iter()
                    .all(|(k, v)| r.attributes.get(*k).is_some_and(|value| value == v))
            })
            .map(|r| r.id)
            .collect())
    }

    pub(super) fn create_item(
        &self,
        collection: &str,
        label: &str,
        attributes: HashMap<&str, &str>,
        secret: &[u8],
    ) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockExclusive)?;
        let (mut envelope, mut records) = self.load()?;
        let id = envelope.next_id;
        envelope.next_id = id
            .checked_add(1)
            .ok_or_else(|| Error::BadStoreFormat("Record IDs exhausted".into()))?;
        records.push(Record {
            secret: Secret::new(secret),
            id,
            label: label.to_string(),
            collection: collection.to_string(),
            attributes: attributes
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        });
        self.save(&records, envelope.next_id)
    }

    pub(super) fn delete_collection(&self, collection: &str) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockExclusive)?;
        if collection.eq("default") {
            return Err(Error::NotSupportedByStore(
                "You cannot delete the default collection".to_string(),
            ));
        }
        let (envelope, mut records) = self.load()?;
        if !records.iter().any(|r| r.collection == collection) {
            return Err(Error::NoEntry);
        }
        records.retain_mut(|r| r.collection != collection);
        self.save(&records, envelope.next_id)
    }

    /// Given an item's ID, ensure it exists
    pub(super) fn ensure_exists(&self, id: u64) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockShared)?;
        let (_, records) = self.load()?;
        position(&records, id).map(|_| ())
    }

    /// Given an item's ID, set its secret.
    pub(super) fn set_secret(&self, id: u64, secret: &[u8]) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockExclusive)?;
        let (envelope, mut records) = self.load()?;
        let index = position(&records, id)?;
        records[index].secret = Secret::new(secret);
        self.save(&records, envelope.next_id)
    }

    /// Given an existing item's ID, retrieve its secret.
    pub(super) fn get_secret(&self, id: u64) -> Result<Vec<u8>> {
        let _lock = lock(&self.lock_file, FlockOperation::LockShared)?;
        let (_, records) = self.load()?;
        let item = &records[position(&records, id)?];
        Ok(item.secret.to_vec())
    }

    /// Given an existing item's ID, retrieve its attributes.
    pub(super) fn get_attributes(&self, id: u64) -> Result<HashMap<String, String>> {
        let _lock = lock(&self.lock_file, FlockOperation::LockShared)?;
        let (_, records) = self.load()?;
        let item = &records[position(&records, id)?];
        Ok(item.attributes.clone())
    }

    /// Given an existing item's ID, update its attributes.
    pub(super) fn update_attributes(
        &self,
        id: u64,
        attributes: &HashMap<&str, &str>,
    ) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockExclusive)?;
        let (envelope, mut records) = self.load()?;
        let index = position(&records, id)?;
        let item = &mut records[index];
        for (k, v) in attributes {
            item.attributes.insert(k.to_string(), v.to_string());
        }
        self.save(&records, envelope.next_id)
    }

    // Given an existing item's ID, delete it.
    pub(super) fn delete(&self, id: u64) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockExclusive)?;
        let (envelope, mut records) = self.load()?;
        let idx = position(&records, id)?;
        records.swap_remove(idx);
        self.save(&records, envelope.next_id)
    }

    // Given an existing item's ID, return its label.
    pub(super) fn get_label(&self, id: u64) -> Result<String> {
        let _lock = lock(&self.lock_file, FlockOperation::LockShared)?;
        let (_, records) = self.load()?;
        let item = &records[position(&records, id)?];
        Ok(item.label.clone())
    }

    // Given an existing item's ID, set its label.
    pub(super) fn set_label(&self, id: u64, label: &str) -> Result<()> {
        let _lock = lock(&self.lock_file, FlockOperation::LockExclusive)?;
        let (envelope, mut records) = self.load()?;
        let index = position(&records, id)?;
        records[index].label = label.to_string();
        self.save(&records, envelope.next_id)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.key.into())
    }

    fn decrypt(&self, envelope: &Envelope) -> Result<Records> {
        if envelope.salt != self.salt {
            return Err(Error::BadStoreFormat("Store salt changed".into()));
        }

        let mut plaintext = self
            .cipher()
            .decrypt(
                &XNonce::from(envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad(&envelope.salt, envelope.next_id),
                },
            )
            .map_err(|_| Error::BadStoreFormat("Wrong secret or corrupted store".into()))?;
        let rec_vec = serde_json::from_slice::<Vec<Record>>(&plaintext);
        plaintext.zeroize();
        rec_vec.map_err(|err| Error::BadStoreFormat(err.to_string()))
    }

    fn save(&self, records: &Records, next_id: u64) -> Result<()> {
        let nonce = random::<NONCE_LEN>()?;
        let aad = aad(&self.salt, next_id);

        // Serialize records to JSON and encrypt.
        let mut buf = Buffer::new();
        serde_json::to_writer(&mut buf, &records).map_err(platform_failure)?;
        let ciphertext = self
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: buf.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(platform_failure)?;

        let envelope = Envelope {
            version: VERSION,
            next_id,
            salt: self.salt,
            nonce,
            ciphertext,
        };

        let bytes = serde_json::to_vec(&envelope).map_err(platform_failure)?;

        let parent = self
            .keyring_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(platform_failure)?;
        temp.write_all(&bytes).map_err(platform_failure)?;
        temp.as_file().sync_all().map_err(platform_failure)?;
        temp.persist(&self.keyring_file).map_err(platform_failure)?;

        Ok(())
    }

    fn load(&self) -> Result<(Envelope, Records)> {
        let envelope = read_envelope(&self.keyring_file)?
            .ok_or_else(|| Error::BadStoreFormat("Store file disappeared".into()))?;
        let records = self.decrypt(&envelope)?;
        Ok((envelope, records))
    }
}

fn lock(lock_file: &Path, operation: FlockOperation) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_file)
        .map_err(platform_failure)?;
    flock(&file, operation).map_err(platform_failure)?;
    Ok(file)
}

fn read_envelope(keyring_file: &Path) -> Result<Option<Envelope>> {
    let bytes = match fs::read(keyring_file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(platform_failure(e)),
    };
    let envelope: Envelope =
        serde_json::from_slice(&bytes).map_err(|err| Error::BadStoreFormat(err.to_string()))?;
    if envelope.version != VERSION {
        return Err(Error::BadStoreFormat("Unsupported store version".into()));
    }
    Ok(Some(envelope))
}

fn position(records: &Records, id: u64) -> Result<usize> {
    records
        .iter()
        .position(|r| r.id == id)
        .ok_or(Error::NoEntry)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(platform_failure)?;
    Ok(bytes)
}

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

const VERSION: u32 = 1;
fn derive(secret: &[u8], salt: &[u8; SALT_LEN]) -> [u8; KEY_LEN] {
    let mut key = [0; KEY_LEN];
    let info = format!("secret-file-keyring-store/{VERSION}/encryption-key");
    Hkdf::<Sha256>::new(Some(salt), secret)
        .expand(info.as_bytes(), &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

#[serde_as]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    next_id: u64,
    #[serde_as(as = "Base64")]
    salt: [u8; SALT_LEN],
    #[serde_as(as = "Base64")]
    nonce: [u8; NONCE_LEN],
    #[serde_as(as = "Base64")]
    ciphertext: Vec<u8>,
}

fn aad(salt: &[u8; SALT_LEN], next_id: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 8 + SALT_LEN);
    aad.extend_from_slice(&VERSION.to_le_bytes());
    aad.extend_from_slice(&next_id.to_le_bytes());
    aad.extend_from_slice(salt);
    aad
}

struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    fn new(secret: &[u8]) -> Self {
        Self(Zeroizing::new(secret.to_vec()))
    }

    fn to_vec(&self) -> Vec<u8> {
        self.0.as_slice().to_vec()
    }
}

impl Serialize for Secret {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut s = base85::encode(self.0.as_slice());
        let result = serializer.serialize_str(&s);
        s.zeroize();
        result
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut s = String::deserialize(deserializer)?;
        let bytes = base85::decode(&s).map_err(serde::de::Error::custom)?;
        let result = Ok(Self(Zeroizing::new(bytes)));
        s.zeroize();
        result
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    secret: Secret,
    id: u64,
    label: String,
    collection: String,
    attributes: HashMap<String, String>,
}

/// The decrypted records from a secret file.
type Records = Vec<Record>;

struct Buffer {
    buf: Zeroizing<Vec<u8>>,
    chunk_size: usize,
}

impl Buffer {
    fn new() -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(10240)),
            chunk_size: 10240,
        }
    }

    // in case we ever want to figure the size from what we're writing
    #[allow(dead_code)]
    fn new_with_chunk_size(chunk_size: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(chunk_size)),
            chunk_size,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..]
    }

    #[inline(always)]
    fn grow_or_shrink(&mut self, need_len: usize) {
        let blocks = ((need_len - self.buf.capacity()) / self.chunk_size) + 1;
        if blocks == 0 {
            return;
        }
        let new_cap = self.buf.capacity() + blocks * self.chunk_size;
        let mut new_buf = Zeroizing::new(Vec::with_capacity(new_cap));
        new_buf.extend_from_slice(&self.buf[..]);
        self.buf = new_buf;
    }
}

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let new_len = self.buf.len() + buf.len();
        if new_len > self.buf.capacity() {
            self.grow_or_shrink(new_len)
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
