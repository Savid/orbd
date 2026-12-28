//! An exported orb as one stream of bytes: a header naming its files, their data without
//! holes and zeros, and a digest of all of it. Written and read with bounded memory.
//!
//! This module knows nothing about where the bytes go: today they cross the coordinator
//! from one agent to another (`agent::moves`), and another carrier only has to deliver
//! the same bytes. What the files are is the runtime's business
//! ([`crate::runtime::Runtime::export`]).
//!
//! ```text
//! "ORBDORB\0" | version u32 | header length u32 | header (JSON, [`Header`])
//! 1 | file u16 | offset u64 | length u32 | codec u8 | stored length u32 | stored bytes
//! ...                                       (codec 0: as is, 1: an LZ4 block)
//! 0 | SHA-256 of the header and of every record's file, offset, length and data
//! ```
//!
//! Integers are little-endian. Records follow the header's order of files, at increasing
//! offsets; what no record covers reads as zeros and stays a hole. The digest covers the
//! data as the source read it, so it also checks what decompression made of it.
//!
//! The format is internal to orbd and not stable: [`VERSION`] changes with any change to
//! it or to what a runtime puts into it, and only equal versions are read.
//!
//! The reader takes the stream for untrusted: it creates only files the caller's check of
//! the header allowed, in a directory of its own, writes at most the bytes the caller
//! allowed, and nothing is to be used unless it returned Ok (the digest matched).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const VERSION: u32 = 1;
const MAGIC: &[u8; 8] = b"ORBDORB\0";
/// Data per record.
const CHUNK: usize = 1 << 20;
const MAX_HEADER: usize = 1 << 20;
/// Files are flushed to disk this often while written, so that a big orb neither fills
/// the host's page cache with dirty pages nor ends in one long fsync.
const SYNC_EVERY: u64 = 256 << 20;

const DATA: u8 = 1;
const END: u8 = 0;
const RAW: u8 = 0;
const LZ4: u8 = 1;

/// What the stream starts with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub orb: crate::model::OrbId,
    pub runtime: crate::model::RuntimeKind,
    /// The runtime's description of the orb (e.g. its VM recipe).
    pub meta: serde_json::Value,
    pub files: Vec<FileEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
}

/// One file to export.
#[derive(Clone, Debug)]
pub struct Source {
    pub name: String,
    pub path: PathBuf,
}

fn invalid(what: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, what.into())
}

/// The ranges of `f` (of `size` bytes) that may hold data, in order: without holes where
/// the filesystem can tell, else all of it.
fn extents(f: &File, size: u64) -> Vec<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let seek = |at: u64, whence| {
            // SAFETY: a plain syscall on a descriptor `f` keeps open. The file position it
            // moves is not used: all reads are positioned.
            let r = unsafe { nix::libc::lseek(f.as_raw_fd(), at as nix::libc::off_t, whence) };
            if r < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(r as u64)
            }
        };
        let mut out = Vec::new();
        let mut at = 0;
        while at < size {
            let start = match seek(at, nix::libc::SEEK_DATA) {
                Ok(s) => s,
                // No data after `at`.
                Err(e) if e.raw_os_error() == Some(nix::libc::ENXIO) => return out,
                Err(_) => return vec![(0, size)],
            };
            let end = match seek(start, nix::libc::SEEK_HOLE) {
                Ok(e) if e > start => e.min(size),
                _ => return vec![(0, size)],
            };
            if start < end {
                out.push((start, end));
            }
            at = end;
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = f;
        if size == 0 { vec![] } else { vec![(0, size)] }
    }
}

/// Whether `part`, as [`write`] put it out, holds some of a file (for fault injection).
#[cfg(feature = "failpoints")]
pub(crate) fn is_data(part: &[u8]) -> bool {
    part.first() == Some(&DATA)
}

/// How much is read without anything to send before the reader hears that it goes on.
const QUIET: u64 = if cfg!(test) { 2 << 20 } else { 64 << 20 };

/// The most bytes the reader of an export of `files` will write.
pub fn data_bytes(files: &[Source]) -> Result<u64> {
    let mut total = 0u64;
    for s in files {
        let f = File::open(&s.path)?;
        let size = f.metadata()?.len();
        total += extents(&f, size).iter().map(|(a, b)| b - a).sum::<u64>();
    }
    Ok(total)
}

/// Writes `files` as one stream, handing `out` pieces of up to about 1 MiB, and an empty one
/// for every [`QUIET`] bytes of zeros it reads and leaves out. An error from `out` ends it.
pub fn write(
    orb: crate::model::OrbId,
    runtime: crate::model::RuntimeKind,
    meta: serde_json::Value,
    files: &[Source],
    mut out: impl FnMut(Vec<u8>) -> Result<()>,
) -> Result<()> {
    let opened = files
        .iter()
        .map(|s| {
            let f = File::open(&s.path)?;
            let size = f.metadata()?.len();
            Ok((f, size))
        })
        .collect::<Result<Vec<_>>>()?;
    let header = serde_json::to_vec(&Header {
        orb,
        runtime,
        meta,
        files: files
            .iter()
            .zip(&opened)
            .map(|(s, (_, size))| FileEntry {
                name: s.name.clone(),
                size: *size,
            })
            .collect(),
    })?;
    if header.len() > MAX_HEADER || files.len() > usize::from(u16::MAX) {
        return Err(invalid("the orb's description is too big"));
    }
    let mut digest = Sha256::new();
    digest.update(&header);
    let mut first = Vec::with_capacity(16 + header.len());
    first.extend_from_slice(MAGIC);
    first.extend_from_slice(&VERSION.to_le_bytes());
    first.extend_from_slice(&(header.len() as u32).to_le_bytes());
    first.extend_from_slice(&header);
    out(first)?;

    let mut buf = vec![0u8; CHUNK];
    let mut quiet = 0;
    let mut packed = vec![0u8; lz4_flex::block::get_maximum_output_size(CHUNK)];
    for (i, (f, size)) in opened.iter().enumerate() {
        for (mut at, end) in extents(f, *size) {
            while at < end {
                let n = (end - at).min(CHUNK as u64) as usize;
                let data = &mut buf[..n];
                f.read_exact_at(data, at)?;
                if data.iter().any(|b| *b != 0) {
                    let place = place(i as u16, at, n as u32);
                    digest.update(place);
                    digest.update(&*data);
                    let (codec, stored) = match lz4_flex::block::compress_into(data, &mut packed) {
                        Ok(p) if p < n - n / 16 => (LZ4, &packed[..p]),
                        _ => (RAW, &*data),
                    };
                    let mut rec = Vec::with_capacity(20 + stored.len());
                    rec.push(DATA);
                    rec.extend_from_slice(&place);
                    rec.push(codec);
                    rec.extend_from_slice(&(stored.len() as u32).to_le_bytes());
                    rec.extend_from_slice(stored);
                    out(rec)?;
                    quiet = 0;
                } else {
                    quiet += n as u64;
                    if quiet >= QUIET {
                        out(Vec::new())?;
                        quiet = 0;
                    }
                }
                at += n as u64;
            }
        }
        // A file that changed would not be what its size and extents said.
        if f.metadata()?.len() != *size {
            return Err(invalid(format!("{} changed while read", files[i].name)));
        }
    }
    let mut last = vec![END];
    last.extend_from_slice(&digest.finalize());
    out(last)
}

fn place(file: u16, offset: u64, len: u32) -> [u8; 14] {
    let mut b = [0; 14];
    b[..2].copy_from_slice(&file.to_le_bytes());
    b[2..10].copy_from_slice(&offset.to_le_bytes());
    b[10..].copy_from_slice(&len.to_le_bytes());
    b
}

fn array<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)
        .map_err(|e| Error::new(e.kind(), "the stream ended early"))?;
    Ok(b)
}

/// Whether `name` is a plain file name of the kind exports use.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Reads a stream into new files in the empty directory `dir`, all on disk (fsynced) when
/// it returns. `check` judges the header before anything is created; at most `max` bytes
/// are written, counted in `written` as they are.
pub fn read(
    r: &mut impl Read,
    dir: &Path,
    max: u64,
    written: &AtomicU64,
    check: impl FnOnce(&Header) -> std::result::Result<(), String>,
) -> Result<Header> {
    if &array::<8>(r)? != MAGIC {
        return Err(invalid("not an exported orb"));
    }
    let version = u32::from_le_bytes(array(r)?);
    if version != VERSION {
        return Err(invalid(format!(
            "exported orb of version {version}, this orbd reads {VERSION}"
        )));
    }
    let len = u32::from_le_bytes(array(r)?) as usize;
    if len > MAX_HEADER {
        return Err(invalid("header too big"));
    }
    let mut raw = vec![0; len];
    r.read_exact(&mut raw)
        .map_err(|e| Error::new(e.kind(), "the stream ended early"))?;
    let header: Header =
        serde_json::from_slice(&raw).map_err(|e| invalid(format!("bad header: {e}")))?;
    let mut names = std::collections::HashSet::new();
    for f in &header.files {
        if !plain(&f.name) || !names.insert(f.name.as_str()) {
            return Err(invalid("bad file name in the header"));
        }
        if i64::try_from(f.size).is_err() {
            return Err(invalid("bad file size in the header"));
        }
    }
    check(&header).map_err(invalid)?;
    let mut digest = Sha256::new();
    digest.update(&raw);

    let files = header
        .files
        .iter()
        .map(|e| {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(&e.name))?;
            f.set_len(e.size)?;
            Ok(f)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut buf = vec![0u8; CHUNK];
    let mut stored = vec![0u8; CHUNK];
    // Where the next record may start.
    let mut next = (0usize, 0u64);
    let (mut total, mut unsynced) = (0u64, 0u64);
    loop {
        match array::<1>(r)?[0] {
            END => break,
            DATA => {}
            t => return Err(invalid(format!("unknown record {t}"))),
        }
        let place: [u8; 14] = array(r)?;
        let file = usize::from(u16::from_le_bytes([place[0], place[1]]));
        let offset = u64::from_le_bytes(place[2..10].try_into().expect("8 bytes"));
        let n = u32::from_le_bytes(place[10..].try_into().expect("4 bytes")) as usize;
        let [codec] = array(r)?;
        let packed = u32::from_le_bytes(array(r)?) as usize;
        let entry = header
            .files
            .get(file)
            .ok_or_else(|| invalid("record of an unknown file"))?;
        let end = offset
            .checked_add(n as u64)
            .filter(|end| n > 0 && n <= CHUNK && packed <= CHUNK && *end <= entry.size)
            .ok_or_else(|| invalid("record outside its file"))?;
        if (file, offset) < next {
            return Err(invalid("records out of order"));
        }
        if file != next.0 {
            files[next.0].sync_all()?;
            unsynced = 0;
        }
        next = (file, end);
        total += n as u64;
        if total > max {
            return Err(invalid("more data than announced"));
        }
        let stored = &mut stored[..packed];
        r.read_exact(stored)
            .map_err(|e| Error::new(e.kind(), "the stream ended early"))?;
        let data = match codec {
            RAW if packed == n => &*stored,
            LZ4 => match lz4_flex::block::decompress_into(stored, &mut buf[..n]) {
                Ok(got) if got == n => &buf[..n],
                _ => return Err(invalid("a record does not decompress")),
            },
            _ => return Err(invalid("bad record encoding")),
        };
        digest.update(place);
        digest.update(data);
        files[file].write_all_at(data, offset)?;
        written.fetch_add(n as u64, Ordering::Relaxed);
        unsynced += n as u64;
        if unsynced >= SYNC_EVERY {
            files[file].sync_data()?;
            unsynced = 0;
        }
    }
    let want: [u8; 32] = array(r)?;
    if want[..] != digest.finalize()[..] {
        return Err(invalid("the checksum does not match the data"));
    }
    if r.read(&mut [0])? != 0 {
        return Err(invalid("data after the end"));
    }
    for f in &files {
        f.sync_all()?;
    }
    orbd_vm::fsutil::fsync_dir(dir)?;
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{OrbId, RuntimeKind};
    use std::os::unix::fs::MetadataExt;

    const MIB: u64 = 1 << 20;

    /// Bytes that do not compress.
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// A 64 MiB disk holding a few pieces of data, and a small file.
    fn export(dir: &Path) -> Vec<Source> {
        let disk = File::create(dir.join("disk")).unwrap();
        disk.set_len(64 * MIB).unwrap();
        disk.write_all_at(&noise(3 * MIB as usize + 77), 5 * MIB + 4096)
            .unwrap();
        disk.write_all_at(&vec![7; 2 * MIB as usize], 40 * MIB)
            .unwrap();
        disk.write_all_at(b"end", 64 * MIB - 3).unwrap();
        // Allocated, but all zeros.
        disk.write_all_at(&vec![0; 4 * MIB as usize], 20 * MIB)
            .unwrap();
        std::fs::write(dir.join("small"), b"hello").unwrap();
        std::fs::write(dir.join("empty"), b"").unwrap();
        [("disk.raw", "disk"), ("empty", "empty"), ("small", "small")]
            .map(|(name, path)| Source {
                name: name.into(),
                path: dir.join(path),
            })
            .to_vec()
    }

    fn stream(files: &[Source]) -> Vec<u8> {
        let (mut all, mut empty) = (Vec::new(), 0);
        write(
            OrbId(uuid::Uuid::nil()),
            RuntimeKind::Fake,
            serde_json::json!({"a": 1}),
            files,
            |b| {
                assert!(b.len() < 2 * CHUNK);
                empty += u32::from(b.is_empty());
                all.extend(b);
                Ok(())
            },
        )
        .unwrap();
        // The zeros that are allocated: read, and nothing of them sent. Where the holes cannot
        // be told, they are read too.
        assert!(empty >= 2, "says that it goes on");
        assert!(empty == 2 || cfg!(not(target_os = "linux")), "{empty}");
        all
    }

    fn take(bytes: &[u8], max: u64) -> (tempfile::TempDir, Result<Header>) {
        let dir = tempfile::tempdir().unwrap();
        let r = read(
            &mut &*bytes,
            dir.path(),
            max,
            &AtomicU64::new(0),
            |_| Ok(()),
        );
        (dir, r)
    }

    #[test]
    fn round_trip_keeps_contents_and_holes() {
        let src = tempfile::tempdir().unwrap();
        let files = export(src.path());
        let bytes = stream(&files);
        assert!(
            bytes.len() < 4 * MIB as usize,
            "holes and zeros are not sent"
        );
        let max = data_bytes(&files).unwrap();
        let (dir, r) = take(&bytes, max);
        let h = r.unwrap();
        assert_eq!(h.meta, serde_json::json!({"a": 1}));
        for f in &files {
            let got = dir.path().join(&f.name);
            assert!(std::fs::read(&got).unwrap() == std::fs::read(&f.path).unwrap());
            assert_eq!(std::fs::metadata(&got).unwrap().mode() & 0o777, 0o600);
        }
        let blocks = std::fs::metadata(dir.path().join("disk.raw"))
            .unwrap()
            .blocks()
            * 512;
        // APFS allocates holes as it likes; only Linux agents have orbs that move.
        assert!(
            blocks < 12 * MIB || cfg!(target_os = "macos"),
            "{blocks} bytes allocated"
        );
    }

    /// Every way a stream can be cut or changed is refused.
    #[test]
    fn damaged_streams_are_refused() {
        let src = tempfile::tempdir().unwrap();
        let files = export(src.path());
        let bytes = stream(&files);
        for cut in [
            0,
            7,
            12,
            20,
            200,
            MIB as usize,
            bytes.len() - 33,
            bytes.len() - 1,
        ] {
            let (_d, r) = take(&bytes[..cut], u64::MAX);
            assert!(r.is_err(), "cut at {cut}");
        }
        let step = bytes.len() / 97;
        for at in (0..bytes.len()).step_by(step).chain([bytes.len() - 1]) {
            let mut b = bytes.clone();
            b[at] ^= 0x20;
            let (_d, r) = take(&b, u64::MAX);
            assert!(r.is_err(), "changed at {at}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(take(&longer, u64::MAX).1.is_err());
        let e = take(&bytes, MIB).1.unwrap_err();
        assert!(e.to_string().contains("more data than announced"), "{e}");
    }

    fn hand_made(names: &[(&str, u64)], records: &[(u16, u64, &[u8])]) -> Vec<u8> {
        let header = serde_json::to_vec(&Header {
            orb: OrbId(uuid::Uuid::nil()),
            runtime: RuntimeKind::Fake,
            meta: serde_json::Value::Null,
            files: names
                .iter()
                .map(|(n, s)| FileEntry {
                    name: (*n).into(),
                    size: *s,
                })
                .collect(),
        })
        .unwrap();
        let mut d = Sha256::new();
        d.update(&header);
        let mut b = MAGIC.to_vec();
        b.extend(VERSION.to_le_bytes());
        b.extend((header.len() as u32).to_le_bytes());
        b.extend(&header);
        for (f, at, data) in records {
            let p = place(*f, *at, data.len() as u32);
            d.update(p);
            d.update(data);
            b.push(DATA);
            b.extend(p);
            b.push(RAW);
            b.extend((data.len() as u32).to_le_bytes());
            b.extend(*data);
        }
        b.push(END);
        b.extend(d.finalize());
        b
    }

    /// A correct digest does not make names, places or sizes acceptable.
    #[test]
    fn hostile_streams_are_refused() {
        assert!(
            take(&hand_made(&[("a", 4)], &[(0, 1, b"xyz")]), 9)
                .1
                .is_ok()
        );
        for names in [
            &[("../a", 1)][..],
            &[("/etc/a", 1)],
            &[(".a", 1)],
            &[("", 1)],
            &[("a/b", 1)],
            &[("a", 1), ("a", 1)],
            &[("a", u64::MAX)],
        ] {
            assert!(take(&hand_made(names, &[]), 9).1.is_err(), "{names:?}");
        }
        for records in [
            &[(1, 0, &b"x"[..])][..],
            &[(0, 4, b"x")],
            &[(0, u64::MAX, b"x")],
            &[(0, 0, b"")],
            &[(0, 1, b"x"), (0, 0, b"y")],
            &[(0, 0, b"xy"), (0, 1, b"y")],
        ] {
            let e = take(&hand_made(&[("a", 4)], records), 9).1;
            assert!(e.is_err(), "{records:?}");
        }
        let mut refused = hand_made(&[("a", 1)], &[]);
        let dir = tempfile::tempdir().unwrap();
        let r = read(&mut &*refused, dir.path(), 9, &AtomicU64::new(0), |_| {
            Err("no".into())
        });
        assert!(r.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        refused[8] = 9;
        let e = take(&refused, 9).1.unwrap_err();
        assert!(e.to_string().contains("version 9"), "{e}");
    }
}
