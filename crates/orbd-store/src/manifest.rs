//! One state of a disk: which chunk is where, as one flat list, sealed. It is read only if
//! its bytes hash to what the [`Ref`] says that names it.
//!
//! ```text
//! "ORBDMAN1" | id | sealed zstd of:
//!   version, chunk size, flags (u32) | disk size (u64)
//!   packs, entries, caller's bytes (u32: how many)
//!   the caller's bytes
//!   each pack: task, id, length (u64)
//!   the entries, column by column: index, pack, slot, offset, length (u32), chunk id
//! ```

use crate::crypto::{ScopeKeys, TAG};
use crate::{CHUNK, Damage, Id, MAX_DISK, data_name, disk};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const MAGIC: &[u8; 8] = b"ORBDMAN1";
const HEADER: usize = 24;
const VERSION: u32 = 1;
const INCOMPLETE: u32 = 1;
const MAX_META: usize = 4 << 20;
/// Sealed size of a chunk stored as it is: a codec byte, the data and the tag.
pub const MAX_SEALED: usize = CHUNK + 1 + TAG;
/// The largest unpacked, for a full disk of [`MAX_DISK`].
const MAX_BODY: usize = MAX_META + (MAX_DISK / CHUNK as u64) as usize * 80;

mod hex16 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(v: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let mut id = [0; 16];
        hex::decode_to_slice(String::deserialize(d)?, &mut id).map_err(D::Error::custom)?;
        Ok(id)
    }
}

/// Names a manifest and its content exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    #[serde(with = "hex16")]
    pub task: Id,
    #[serde(with = "hex16")]
    pub id: Id,
    pub bytes: u64,
    /// BLAKE3 of the stored object, in hex.
    pub hash: String,
}
impl Ref {
    pub fn name(&self, scope: &str) -> String {
        data_name(scope, &self.task, &self.id)
    }
}

/// A sealed chunk's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Loc {
    pub pack: u32,
    pub slot: u32,
    pub off: u32,
    pub len: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub index: u32,
    pub id: Id,
    pub loc: Loc,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Pack {
    #[serde(with = "hex16")]
    pub task: Id,
    #[serde(with = "hex16")]
    pub id: Id,
    pub len: u64,
}
impl Pack {
    pub fn name(&self, scope: &str) -> String {
        data_name(scope, &self.task, &self.id)
    }
}

/// Chunks without an entry are zero.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Manifest {
    /// Else it only says what is stored already, for the next [`put`](crate::put::put): it
    /// is no state the disk was ever in.
    pub complete: bool,
    pub disk_size: u64,
    /// What the caller keeps with the disk.
    pub meta: Vec<u8>,
    pub packs: Vec<Pack>,
    /// In order.
    pub entries: Vec<Entry>,
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "manifest is truncated");
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
    fn col(&mut self, n: usize) -> Result<Vec<u32>> {
        let b = self.take(n.checked_mul(4).context("too many entries")?)?;
        let words = b.as_chunks::<4>().0.iter();
        Ok(words.map(|c| u32::from_le_bytes(*c)).collect())
    }
}

fn put_u32s(o: &mut Vec<u8>, v: impl Iterator<Item = u32>) {
    v.for_each(|x| o.extend_from_slice(&x.to_le_bytes()))
}
/// Small differences where values run on: they compress to little.
fn deltas(v: impl Iterator<Item = u32>) -> impl Iterator<Item = u32> {
    let mut last = 0u32;
    v.map(move |x| x.wrapping_sub(std::mem::replace(&mut last, x)))
}
fn undo(v: &mut [u32]) {
    let mut last = 0u32;
    for x in v {
        last = last.wrapping_add(*x);
        *x = last;
    }
}

impl Manifest {
    /// What its chunks take in the packs, each counted once.
    pub fn distinct_bytes(&self) -> u64 {
        let chunks: std::collections::HashSet<_> = self.entries.iter().map(|e| e.loc).collect();
        chunks.iter().map(|l| u64::from(l.len)).sum()
    }

    fn encode(&self) -> Vec<u8> {
        let e = &self.entries;
        let mut o = Vec::with_capacity(
            128 + self.meta.len() + self.packs.len() * 40 + self.entries.len() * 36,
        );
        let flags = if self.complete { 0 } else { INCOMPLETE };
        put_u32s(&mut o, [VERSION, CHUNK as u32, flags].into_iter());
        o.extend_from_slice(&self.disk_size.to_le_bytes());
        let counts = [self.packs.len(), e.len(), self.meta.len()];
        put_u32s(&mut o, counts.into_iter().map(|n| n as u32));
        o.extend_from_slice(&self.meta);
        for p in &self.packs {
            o.extend_from_slice(&p.task);
            o.extend_from_slice(&p.id);
            o.extend_from_slice(&p.len.to_le_bytes());
        }
        put_u32s(&mut o, deltas(e.iter().map(|e| e.index)));
        put_u32s(&mut o, deltas(e.iter().map(|e| e.loc.pack)));
        put_u32s(&mut o, deltas(e.iter().map(|e| e.loc.slot)));
        put_u32s(&mut o, deltas(e.iter().map(|e| e.loc.off)));
        put_u32s(&mut o, e.iter().map(|e| e.loc.len));
        e.iter().for_each(|e| o.extend_from_slice(&e.id));
        o
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader(b);
        ensure!(r.u32()? == VERSION, "unknown manifest version");
        ensure!(r.u32()? == CHUNK as u32, "another chunk size");
        let flags = r.u32()?;
        ensure!(flags & !INCOMPLETE == 0, "unknown flags {flags:x}");
        let disk_size = r.u64()?;
        ensure!(disk_size <= MAX_DISK, "the disk is too large");
        let (np, n) = (r.u32()? as usize, r.u32()? as usize);
        let meta = r.u32()? as usize;
        ensure!(meta <= MAX_META, "too much beside the disk");
        let meta = r.take(meta)?.to_vec();
        ensure!(np <= n, "packs of nothing");
        let (mut packs, mut seen) = (Vec::with_capacity(np), HashSet::new());
        for _ in 0..np {
            let (task, id) = (r.take(16)?.try_into()?, r.take(16)?.try_into()?);
            ensure!(seen.insert(id), "a pack is listed twice");
            let len = r.u64()?;
            packs.push(Pack { task, id, len });
        }
        let (mut index, mut pack, mut slot) = (r.col(n)?, r.col(n)?, r.col(n)?);
        let (mut off, len) = (r.col(n)?, r.col(n)?);
        for column in [&mut index, &mut pack, &mut slot, &mut off] {
            undo(column);
        }
        let ids = r.take(n * 16)?;
        ensure!(r.0.is_empty(), "trailing bytes");
        let entries = ids.as_chunks::<16>().0.iter().enumerate();
        let entries = entries
            .map(|(i, id)| Entry {
                index: index[i],
                id: *id,
                loc: Loc {
                    pack: pack[i],
                    slot: slot[i],
                    off: off[i],
                    len: len[i],
                },
            })
            .collect();
        let m = Self {
            complete: flags & INCOMPLETE == 0,
            disk_size,
            meta,
            packs,
            entries,
        };
        m.check()?;
        Ok(m)
    }

    fn check(&self) -> Result<()> {
        let mut next = 0u64;
        for e in &self.entries {
            ensure!(e.index as u64 >= next, "entries out of order");
            next = e.index as u64 + 1;
            ensure!(
                disk::chunk_len(self.disk_size, e.index) > 0,
                "entry beyond the disk"
            );
            let (l, p) = (&e.loc, self.packs.get(e.loc.pack as usize));
            ensure!(
                l.len as usize > TAG
                    && l.len as usize <= MAX_SEALED
                    && l.off as u64 + l.len as u64 <= p.context("unknown pack")?.len,
                "chunk outside its pack"
            );
        }
        // Everything at one place is the same chunk. Otherwise one entry's check would pass
        // for another's.
        let at = |i: u32| &self.entries[i as usize];
        let mut all: Vec<u32> = (0..self.entries.len() as u32).collect();
        all.sort_unstable_by_key(|i| (at(*i).loc.pack, at(*i).loc.slot));
        for two in all.windows(2) {
            let (a, b) = (at(two[0]), at(two[1]));
            ensure!(
                (a.loc.pack, a.loc.slot) != (b.loc.pack, b.loc.slot)
                    || (a.loc, a.id) == (b.loc, b.id),
                "two chunks in one place"
            );
        }
        Ok(())
    }

    /// Leaves out the packs that no entry is in.
    pub(crate) fn drop_unused_packs(&mut self) {
        let mut to = vec![u32::MAX; self.packs.len()];
        let mut packs = Vec::new();
        for e in &mut self.entries {
            let new = &mut to[e.loc.pack as usize];
            if *new == u32::MAX {
                *new = packs.len() as u32;
                packs.push(self.packs[e.loc.pack as usize].clone());
            }
            e.loc.pack = *new;
        }
        self.packs = packs;
    }

    /// The object to store as the task's `id`, and what names it.
    pub(crate) fn seal(&self, keys: &ScopeKeys, task: Id, id: Id) -> Result<(Ref, Bytes)> {
        ensure!(self.meta.len() <= MAX_META, "too much beside the disk");
        self.check()?;
        let mut body = zstd::bulk::compress(&self.encode(), 3)?;
        keys.manifest(&id)
            .seal(0, &keys.manifest_aad(&id), &mut body)?;
        let obj = Bytes::from([MAGIC.as_slice(), &id, &body].concat());
        let r = Ref {
            task,
            id,
            bytes: obj.len() as u64,
            hash: blake3::hash(&obj).to_hex().to_string(),
        };
        Ok((r, obj))
    }

    pub(crate) fn open(keys: &ScopeKeys, scope: &str, r: &Ref, obj: &[u8]) -> Result<Self> {
        let open = || {
            ensure!(
                blake3::hash(obj) == blake3::Hash::from_hex(&r.hash)?,
                "not the recorded one (altered or replaced)"
            );
            ensure!(
                obj.len() > HEADER + TAG && &obj[..8] == MAGIC && obj[8..HEADER] == r.id,
                "not a manifest"
            );
            let mut body = obj[HEADER..].to_vec();
            let body = keys
                .manifest(&r.id)
                .open(0, &keys.manifest_aad(&r.id), &mut body)?;
            Self::decode(&zstd::bulk::decompress(body, body_len(body)?)?)
        };
        open()
            .context(Damage)
            .with_context(|| format!("manifest {} of {scope}", hex::encode(r.id)))
    }

    /// Whether an object of this size can be one.
    pub fn plausible(bytes: u64) -> bool {
        (HEADER + TAG) as u64 <= bytes && bytes <= MAX_BODY as u64
    }
}

/// How long the plain body is: what it says, within reason.
fn body_len(b: &[u8]) -> Result<usize> {
    let n = zstd::zstd_safe::get_frame_content_size(b)
        .ok()
        .flatten()
        .context("no content size")? as usize;
    ensure!(n <= MAX_BODY, "a manifest of {n} bytes");
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Manifest {
        let e = |index, pack, slot| Entry {
            index,
            id: [slot as u8 + 10 * pack as u8; 16],
            loc: Loc {
                pack,
                slot,
                off: slot * 90,
                len: 80,
            },
        };
        let pack = |n| Pack {
            task: [9; 16],
            id: [n; 16],
            len: 500,
        };
        Manifest {
            complete: true,
            disk_size: 600 * CHUNK as u64 + 5,
            meta: b"meta".to_vec(),
            packs: vec![pack(1), pack(2)],
            entries: vec![e(0, 0, 0), e(3, 1, 0), e(4, 0, 1), e(5, 0, 0), e(600, 1, 4)],
        }
    }

    #[test]
    fn encodes_and_refuses_nonsense() {
        let m = sample();
        let b = m.encode();
        assert_eq!(Manifest::decode(&b).unwrap(), m);
        for i in 0..b.len() {
            assert!(Manifest::decode(&b[..i]).is_err(), "{i}");
            // Whatever a byte turns into, it does not panic.
            let mut c = b.clone();
            c[i] ^= 0x81;
            let _ = Manifest::decode(&c);
        }
        let bad = |f: &dyn Fn(&mut Manifest)| {
            let mut m = sample();
            f(&mut m);
            assert!(Manifest::decode(&m.encode()).is_err());
        };
        bad(&|m| m.entries.swap(0, 1));
        bad(&|m| m.entries[4].index = 601);
        bad(&|m| m.entries[0].loc.len = 16);
        bad(&|m| m.entries[0].loc.off = 430);
        bad(&|m| m.entries[0].loc.pack = 2);
        bad(&|m| m.entries[3].id = [7; 16]);
        bad(&|m| m.packs[1].id = m.packs[0].id);
        bad(&|m| m.disk_size = MAX_DISK + 1);
    }

    #[test]
    fn is_read_only_as_named() {
        let (keys, m) = (ScopeKeys::new("orb-1", &[3; 32]), sample());
        let (r, obj) = m.seal(&keys, [9; 16], [8; 16]).unwrap();
        assert!(Manifest::plausible(r.bytes));
        assert_eq!(Manifest::open(&keys, "orb-1", &r, &obj).unwrap(), m);
        let mut other = obj.to_vec();
        *other.last_mut().unwrap() ^= 1;
        let e = Manifest::open(&keys, "orb-1", &r, &other).unwrap_err();
        assert!(crate::is_damage(&e), "{e:#}");
        for (scope, key) in [("orb-1", 4), ("orb-2", 3)] {
            let wrong = ScopeKeys::new(scope, &[key; 32]);
            assert!(Manifest::open(&wrong, scope, &r, &obj).is_err());
        }
    }

    #[test]
    fn unused_packs_are_left_out() {
        let mut m = sample();
        m.entries.retain(|e| e.loc.pack == 1);
        m.drop_unused_packs();
        assert_eq!(m.packs.len(), 1);
        assert_eq!(m.packs[0].id, [2; 16]);
        assert!(m.check().is_ok() && m.entries.iter().all(|e| e.loc.pack == 0));
    }
}
