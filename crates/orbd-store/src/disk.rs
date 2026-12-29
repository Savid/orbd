//! Raw sparse disk files: allocated ranges, and reads and writes that bypass the page
//! cache where the filesystem allows it (a scan must not push the host's cache out).

use crate::CHUNK;
use anyhow::{Context, Result, bail};
use nix::unistd::{Whence, lseek};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

const ALIGN: usize = 4096;

/// A buffer aligned for direct I/O.
pub struct Buf {
    v: Vec<u8>,
    off: usize,
    len: usize,
}
impl Buf {
    pub fn new(len: usize) -> Self {
        let v = vec![0; len + ALIGN];
        let off = v.as_ptr().align_offset(ALIGN);
        Self { v, off, len }
    }
    pub fn get(&self) -> &[u8] {
        &self.v[self.off..self.off + self.len]
    }
    pub fn get_mut(&mut self) -> &mut [u8] {
        &mut self.v[self.off..self.off + self.len]
    }
}

pub struct Disk {
    buffered: File,
    direct: Option<File>,
    pub size: u64,
}

/// The file again, past the page cache; None where that is not supported.
fn direct(path: &Path, how: &mut OpenOptions) -> Option<File> {
    #[cfg(target_os = "linux")]
    return how.custom_flags(nix::libc::O_DIRECT).open(path).ok();
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, how);
        None
    }
}

impl Disk {
    pub fn open(path: &Path) -> Result<Self> {
        let buffered = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let m = buffered.metadata()?;
        if !m.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        Ok(Self {
            buffered,
            direct: direct(path, OpenOptions::new().read(true)),
            size: m.len(),
        })
    }
    /// Waits for what is still in the page cache.
    pub fn sync(&self) -> Result<()> {
        Ok(self.buffered.sync_all()?)
    }
    pub fn chunk_len(&self, index: u32) -> usize {
        chunk_len(self.size, index)
    }

    /// Indexes of the chunks with any allocated block, in order.
    pub fn allocated(&self) -> Result<Vec<u32>> {
        let mut out: Vec<u32> = Vec::new();
        let mut at = 0i64;
        while (at as u64) < self.size {
            let data = match lseek(&self.buffered, at, Whence::SeekData) {
                Ok(d) => d,
                Err(nix::errno::Errno::ENXIO) => break,
                Err(e) => return Err(e).context("SEEK_DATA"),
            };
            let hole = lseek(&self.buffered, data, Whence::SeekHole).context("SEEK_HOLE")?;
            if hole <= data {
                bail!("the file changed while it was read");
            }
            let first = (data as u64 / CHUNK as u64) as u32;
            let end = (hole as u64).min(self.size).div_ceil(CHUNK as u64) as u32;
            let first = first.max(out.last().map_or(0, |l| l + 1));
            out.extend(first..end);
            at = hole;
        }
        Ok(out)
    }

    /// Reads exactly `len` bytes at `off` into `buf` (from [`Buf`]).
    pub fn read(&self, buf: &mut [u8], off: u64) -> Result<()> {
        if let Some(d) = &self.direct
            && buf.len().is_multiple_of(ALIGN)
            && off.is_multiple_of(ALIGN as u64)
            && d.read_exact_at(buf, off).is_ok()
        {
            return Ok(());
        }
        Ok(self.buffered.read_exact_at(buf, off)?)
    }
}

pub fn chunk_len(size: u64, index: u32) -> usize {
    let at = index as u64 * CHUNK as u64;
    size.saturating_sub(at).min(CHUNK as u64) as usize
}

pub fn is_zero(b: &[u8]) -> bool {
    let (words, rest) = b.as_chunks::<64>();
    words.iter().all(|w| w.iter().fold(0, |a, x| a | x) == 0) && rest.iter().all(|x| *x == 0)
}

/// A new sparse file being filled. Zero blocks stay holes.
pub struct Sink {
    buffered: File,
    direct: Option<File>,
    pub size: u64,
}
impl Sink {
    pub fn create(path: &Path, size: u64) -> Result<Self> {
        let buffered = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        buffered.set_len(size)?;
        Ok(Self {
            direct: direct(path, OpenOptions::new().write(true)),
            buffered,
            size,
        })
    }
    /// Writes one chunk's non-zero 4 KiB blocks. `data` must come from a [`Buf`] to go
    /// past the page cache.
    pub fn write_chunk(&self, index: u32, data: &[u8]) -> Result<()> {
        if data.len() != chunk_len(self.size, index) {
            bail!("chunk {index} has {} bytes", data.len());
        }
        let base = index as u64 * CHUNK as u64;
        let mut at = 0;
        while at < data.len() {
            let block = |i: usize| &data[i..(i + ALIGN).min(data.len())];
            if is_zero(block(at)) {
                at += ALIGN;
                continue;
            }
            let start = at;
            while at < data.len() && !is_zero(block(at)) {
                at += ALIGN;
            }
            let run = &data[start..at.min(data.len())];
            self.write_run(run, base + start as u64)?;
        }
        Ok(())
    }
    fn write_run(&self, run: &[u8], off: u64) -> Result<()> {
        if let Some(d) = &self.direct
            && run.len().is_multiple_of(ALIGN)
            && (run.as_ptr() as usize).is_multiple_of(ALIGN)
            && d.write_all_at(run, off).is_ok()
        {
            return Ok(());
        }
        Ok(self.buffered.write_all_at(run, off)?)
    }
    pub fn sync(&self) -> Result<()> {
        Ok(self.buffered.sync_all()?)
    }
}
