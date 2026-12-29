//! Keys and sealing. One random 256-bit key per scope, from which every other key is
//! derived. Each pack and manifest has a key of its own (from its random id), so a chunk's
//! slot number is a nonce that never repeats under a key.

use crate::Id;
use anyhow::{Result, anyhow, bail};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

pub const TAG: usize = 16;
pub type Key = Zeroizing<[u8; 32]>;

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow!("no randomness"))?;
    Ok(b)
}

pub struct Sealer(LessSafeKey);
impl Sealer {
    fn new(key: &[u8; 32]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, key).expect("32 bytes"),
        ))
    }
    fn nonce(slot: u32) -> Nonce {
        let mut n = [0; 12];
        n[8..].copy_from_slice(&slot.to_be_bytes());
        Nonce::assume_unique_for_key(n)
    }
    /// Appends the tag. A slot must be used once per key.
    pub fn seal(&self, slot: u32, aad: &[u8], data: &mut Vec<u8>) -> Result<()> {
        self.0
            .seal_in_place_append_tag(Self::nonce(slot), Aad::from(aad), data)
            .map_err(|_| anyhow!("sealing failed"))
    }
    pub fn open<'a>(&self, slot: u32, aad: &[u8], data: &'a mut [u8]) -> Result<&'a [u8]> {
        match self
            .0
            .open_in_place(Self::nonce(slot), Aad::from(aad), data)
        {
            Ok(p) => Ok(p),
            Err(_) => bail!("not authentic (corrupted, moved, or another key)"),
        }
    }
}

/// The keys of one scope.
#[derive(Clone)]
pub struct ScopeKeys {
    scope: String,
    id: Key,
    pack: Key,
    manifest: Key,
}
impl ScopeKeys {
    pub fn new(scope: &str, root: &[u8; 32]) -> Self {
        let d = |ctx: &str| Zeroizing::new(blake3::derive_key(ctx, root));
        Self {
            scope: scope.into(),
            id: d("orbd-store v1 chunk ids"),
            pack: d("orbd-store v1 packs"),
            manifest: d("orbd-store v1 manifests"),
        }
    }
    /// A chunk's identity in this scope. Keyed: ids in two scopes cannot be compared.
    pub fn chunk_id(&self, data: &[u8]) -> Id {
        let h = blake3::keyed_hash(&self.id, data);
        h.as_bytes()[..16].try_into().expect("16 of 32 bytes")
    }
    pub fn pack(&self, id: &Id) -> Sealer {
        Sealer::new(blake3::keyed_hash(&self.pack, id).as_bytes())
    }
    pub fn manifest(&self, id: &Id) -> Sealer {
        Sealer::new(blake3::keyed_hash(&self.manifest, id).as_bytes())
    }
    /// Binds a sealed chunk to its scope, pack, place in the pack and content.
    pub fn chunk_aad(&self, pack: &Id, slot: u32, chunk: &Id) -> Vec<u8> {
        let mut a = Vec::with_capacity(160);
        a.extend_from_slice(b"orbd-store chunk v1\0");
        a.extend_from_slice(self.scope.as_bytes());
        a.push(0);
        a.extend_from_slice(pack);
        a.extend_from_slice(&slot.to_le_bytes());
        a.extend_from_slice(chunk);
        a
    }
    pub fn manifest_aad(&self, id: &Id) -> Vec<u8> {
        [
            b"orbd-store manifest v1\0",
            self.scope.as_bytes(),
            b"\0",
            id,
        ]
        .concat()
    }
}

const RECORD: &[u8; 8] = b"ORBDREC1";

/// Seals what only holders of the master key may read, for the object `name`: whatever else
/// is found under that name does not open.
pub fn seal_record(master: &[u8; 32], name: &str, data: &[u8]) -> Result<Vec<u8>> {
    let id: [u8; 32] = random()?;
    let mut body = zstd::bulk::compress(data, 3)?;
    Sealer::new(blake3::keyed_hash(master, &id).as_bytes()).seal(
        0,
        &[RECORD, name.as_bytes()].concat(),
        &mut body,
    )?;
    Ok([RECORD.as_slice(), &id, &body].concat())
}

/// Largest record accepted, unpacked.
const MAX_RECORD: usize = 16 << 20;

pub fn open_record(master: &[u8; 32], name: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 40 + TAG || &sealed[..8] != RECORD {
        bail!("not a record");
    }
    let mut body = Zeroizing::new(sealed[40..].to_vec());
    let body = Sealer::new(blake3::keyed_hash(master, &sealed[8..40]).as_bytes()).open(
        0,
        &[RECORD, name.as_bytes()].concat(),
        &mut body,
    )?;
    Ok(Zeroizing::new(zstd::bulk::decompress(body, MAX_RECORD)?))
}

/// Tells a master key from another without giving it away.
pub fn fingerprint(master: &[u8; 32]) -> String {
    let h = blake3::keyed_hash(master, b"orbd-store master key fingerprint");
    hex::encode(&h.as_bytes()[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_open_only_as_they_were_sealed() {
        let s = seal_record(&[1; 32], "records/a/1", b"what").unwrap();
        assert_eq!(&*open_record(&[1; 32], "records/a/1", &s).unwrap(), b"what");
        assert!(open_record(&[2; 32], "records/a/1", &s).is_err());
        assert!(open_record(&[1; 32], "records/a/2", &s).is_err());
        for i in 0..s.len() {
            let mut t = s.clone();
            t[i] ^= 1;
            assert!(open_record(&[1; 32], "records/a/1", &t).is_err(), "{i}");
            assert!(open_record(&[1; 32], "records/a/1", &s[..i]).is_err());
        }
    }
}
