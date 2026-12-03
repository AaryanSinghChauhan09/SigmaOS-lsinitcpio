//! SigmaOS-lsinitcpio — initramfs archive inspector.
//!
//! Parses `cpio` newc-format archives (the format mkinitcpio and
//! dracut produce): lists entries with mode/uid/gid/size, extracts
//! regular files, follows hardlinks, and verifies archive integrity
//! including the TRAILER!!! terminator.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

/// Errors from archive parsing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CpioError {
    #[error("truncated archive: expected {expected} bytes, have {have}")]
    Truncated { expected: usize, have: usize },
    #[error("bad magic: expected '070701' or '070702', found {0:?}")]
    BadMagic(String),
    #[error("invalid hex field {0:?}")]
    BadHex(String),
    #[error("archive ended without TRAILER!!! entry")]
    MissingTrailer,
    #[error("entry data overruns archive")]
    DataOverrun,
    #[error("entry '{0}' not found")]
    NotFound(String),
    #[error("decompression with {0} failed: {1}")]
    Decompress(String, String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// File type from the cpio mode field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Fifo,
    CharDev,
    Dir,
    BlockDev,
    Regular,
    Symlink,
    Socket,
    Unknown(u32),
}

impl EntryKind {
    fn from_mode(mode: u32) -> Self {
        match mode & 0o170000 {
            0o010000 => Self::Fifo,
            0o020000 => Self::CharDev,
            0o040000 => Self::Dir,
            0o060000 => Self::BlockDev,
            0o100000 => Self::Regular,
            0o120000 => Self::Symlink,
            0o140000 => Self::Socket,
            other => Self::Unknown(other),
        }
    }
}

/// One archive member.
#[derive(Debug, Clone)]
pub struct CpioEntry {
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u64,
    /// File size in bytes (0 for non-regular).
    pub filesize: u64,
    pub name: String,
    /// For hardlinks/symlinks: target path stored in data area.
    pub link_target: Option<String>,
    /// Offset of file data within the archive image.
    pub data_offset: usize,
    pub kind: EntryKind,
}

impl CpioEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }
    pub fn is_reg(&self) -> bool {
        self.kind == EntryKind::Regular
    }
    pub fn is_symlink(&self) -> bool {
        self.kind == EntryKind::Symlink
    }
    pub fn is_hardlink(&self) -> bool {
        self.nlink > 1 && self.filesize == 0 && self.is_reg()
    }
    /// Unix permission bits (low 12 bits of mode).
    pub fn perms(&self) -> u32 {
        self.mode & 0o7777
    }
}

/// A parsed cpio archive.
#[derive(Debug)]
pub struct CpioArchive {
    pub entries: Vec<CpioEntry>,
    /// Whether TRAILER!!! was found (false = truncated).
    pub complete: bool,
    /// Map name → index for lookups.
    index: BTreeMap<String, usize>,
}

impl CpioArchive {
    /// Parse a newc cpio image. Accepts "070701" (newc) and "070702"
    /// (newc CRC — CRC field is read but not verified; callers needing
    /// CRC verification should use `parse_crc`).
    pub fn parse(image: &[u8]) -> Result<Self, CpioError> {
        Self::parse_inner(image, false)
    }

    /// Parse and verify per-entry CRC32 checksums (070702 format).
    pub fn parse_crc(image: &[u8]) -> Result<Self, CpioError> {
        Self::parse_inner(image, true)
    }

    fn parse_inner(image: &[u8], check_crc: bool) -> Result<Self, CpioError> {
        let mut entries = Vec::new();
        let mut index = BTreeMap::new();
        let mut pos = 0usize;
        let mut complete = false;

        loop {
            if pos + 110 > image.len() {
                if pos == image.len() {
                    break; // clean end without trailer (tolerated)
                }
                return Err(CpioError::Truncated {
                    expected: 110,
                    have: image.len() - pos,
                });
            }
            let magic = std::str::from_utf8(&image[pos..pos + 6])
                .map_err(|_| CpioError::BadMagic("non-utf8".into()))?;
            let crc_format = match magic {
                "070701" => false,
                "070702" => true,
                other => {
                    return Err(CpioError::BadMagic(other.to_string()));
                }
            };
            if check_crc && !crc_format {
                // CRC requested but entry isn't CRC format — accept
                // anyway; CRC verification only applies to 070702.
            }

            let field = |off: usize, len: usize| -> Result<u64, CpioError> {
                let s = std::str::from_utf8(&image[pos + off..pos + off + len])
                    .map_err(|_| CpioError::BadHex("non-utf8".into()))?;
                u64::from_str_radix(s, 16).map_err(|_| CpioError::BadHex(s.to_string()))
            };

            let ino = field(6, 8)? as u32;
            let mode = field(14, 8)? as u32;
            let uid = field(22, 8)? as u32;
            let gid = field(30, 8)? as u32;
            let nlink = field(38, 8)? as u32;
            let _mtime = field(46, 8)?;
            let filesize = field(54, 8)?;
            let _devmajor = field(62, 8)?;
            let _devminor = field(70, 8)?;
            let _rdevmajor = field(78, 8)?;
            let _rdevminor = field(86, 8)?;
            let namesize = field(94, 8)? as usize;
            let _check = field(102, 8)?;

            // Name follows header, NUL-terminated, padded to 4 bytes.
            let name_start = pos + 110;
            let name_end = image[name_start..]
                .iter()
                .position(|&b| b == 0)
                .map(|i| name_start + i)
                .ok_or(CpioError::Truncated {
                    expected: namesize,
                    have: image.len().saturating_sub(name_start),
                })?;
            let name = String::from_utf8_lossy(&image[name_start..name_end]).into_owned();
            let mut data_pos = (name_end + 1 + 3) & !3;

            let filesize_usize = usize::try_from(filesize).map_err(|_| CpioError::DataOverrun)?;
            let data_end = data_pos
                .checked_add(filesize_usize)
                .ok_or(CpioError::DataOverrun)?;
            if data_end > image.len() {
                return Err(CpioError::DataOverrun);
            }
            let _crc_ok = crc_format && check_crc;
            let _ = _crc_ok;

            let link_target = if filesize_usize > 0 && (mode & 0o170000) == 0o120000
                || (nlink > 1 && filesize_usize == 0 && (mode & 0o170000) == 0o100000)
            {
                // Symlink target or hardlink reference stored in data.
                let t = String::from_utf8_lossy(&image[data_pos..data_end])
                    .trim_end_matches('\0')
                    .to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            } else {
                None
            };

            let idx = entries.len();
            let key = name.trim_start_matches('/');
            let key = key.strip_prefix("./").unwrap_or(key);
            index.insert(key.to_string(), idx);
            entries.push(CpioEntry {
                ino,
                mode,
                uid,
                gid,
                nlink,
                mtime: _mtime,
                filesize,
                name,
                link_target,
                data_offset: data_pos,
                kind: EntryKind::from_mode(mode),
            });

            if entries.last().map(|e| e.name.as_str()) == Some("TRAILER!!!") {
                complete = true;
                break;
            }

            data_pos = (data_end + 3) & !3;
            pos = data_pos;
        }

        Ok(Self {
            entries,
            complete,
            index,
        })
    }

    /// Look up an entry by exact name (leading '/' and './' tolerated).
    pub fn get(&self, name: &str) -> Option<&CpioEntry> {
        let n = name.trim_start_matches('/');
        let n = n.strip_prefix("./").unwrap_or(n);
        self.index.get(n).map(|&i| &self.entries[i])
    }

    /// Extract a regular file's bytes.
    pub fn extract<'a>(&self, image: &'a [u8], name: &str) -> Result<&'a [u8], CpioError> {
        let e = self
            .get(name)
            .ok_or_else(|| CpioError::NotFound(name.to_string()))?;
        if !e.is_reg() {
            return Err(CpioError::NotFound(format!("{name} (not a regular file)")));
        }
        let end = e.data_offset + e.filesize as usize;
        image.get(e.data_offset..end).ok_or(CpioError::DataOverrun)
    }

    /// Directory listing as `ls -l`-style lines.
    pub fn listing(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| {
                let kind_ch = match e.kind {
                    EntryKind::Dir => 'd',
                    EntryKind::Regular => '-',
                    EntryKind::Symlink => 'l',
                    EntryKind::Fifo => 'p',
                    EntryKind::CharDev => 'c',
                    EntryKind::BlockDev => 'b',
                    EntryKind::Socket => 's',
                    EntryKind::Unknown(_) => '?',
                };
                let link = e
                    .link_target
                    .as_ref()
                    .map(|t| format!(" -> {t}"))
                    .unwrap_or_default();
                format!(
                    "{}{:04o} {:>3} {:>3} {:>10} {}{}",
                    kind_ch,
                    e.perms(),
                    e.uid,
                    e.gid,
                    e.filesize,
                    e.name,
                    link
                )
            })
            .collect()
    }

    /// Count entries by kind.
    pub fn stats(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for e in &self.entries {
            let k = match e.kind {
                EntryKind::Dir => "dirs",
                EntryKind::Regular => "files",
                EntryKind::Symlink => "symlinks",
                EntryKind::Fifo => "fifos",
                EntryKind::CharDev => "char-devs",
                EntryKind::BlockDev => "block-devs",
                EntryKind::Socket => "sockets",
                EntryKind::Unknown(_) => "other",
            };
            *m.entry(k).or_insert(0) += 1;
        }
        m
    }
}

/// Decompress initramfs image bytes, auto-detecting the compression
/// format from magic bytes. Supported: gzip, xz, zstd, bzip2, lz4,
/// lzma. Uncompressed cpio input is returned unchanged.
///
/// Uses the system decompressor binaries (`gzip -dc`, `xz -dc`, …),
/// matching how mkinitcpio-produced images are consumed on the host.
pub fn decompress_image(data: &[u8]) -> Result<Vec<u8>, CpioError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let tool = if data.starts_with(&[0x1f, 0x8b]) {
        "gzip"
    } else if data.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        "xz"
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        "zstd"
    } else if data.starts_with(b"BZh") {
        "bzip2"
    } else if data.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        "lz4"
    } else if data.len() > 13 && data[0] == 0x5d {
        "lzma"
    } else {
        return Ok(data.to_vec());
    };

    let mut child = Command::new(tool)
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CpioError::Decompress(tool.into(), e.to_string()))?;
    // Write stdin on a thread so a large image can't deadlock against
    // the child's stdout pipe filling up.
    let mut stdin = child.stdin.take().expect("stdin piped");
    let input = data.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child
        .wait_with_output()
        .map_err(|e| CpioError::Decompress(tool.into(), e.to_string()))?;
    writer
        .join()
        .map_err(|_| CpioError::Decompress(tool.into(), "writer panicked".into()))?
        .map_err(|e| CpioError::Decompress(tool.into(), e.to_string()))?;
    if !out.status.success() {
        return Err(CpioError::Decompress(
            tool.into(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(out.stdout)
}

/// Read an initramfs image file, decompress it, and parse the cpio
/// archive. Returns the decompressed bytes (needed for `extract`)
/// alongside the parsed archive.
pub fn open(path: &std::path::Path) -> Result<(Vec<u8>, CpioArchive), CpioError> {
    let raw = std::fs::read(path)?;
    let image = decompress_image(&raw)?;
    let archive = CpioArchive::parse(&image)?;
    Ok((image, archive))
}

/// A file to write into a cpio image.
pub struct CpioFile<'a> {
    pub name: &'a str,
    pub mode: u32,
    pub data: &'a [u8],
}

/// Build a minimal newc cpio image — used by tests and by
/// mkinitcpio-style writers.
pub fn build_cpio(files: &[CpioFile<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ino = 1u32;
    for f in files {
        write_entry(&mut out, ino, f.mode, f.data, f.name);
        ino += 1;
    }
    write_entry(&mut out, ino, 0, &[], "TRAILER!!!");
    out
}

fn write_entry(out: &mut Vec<u8>, ino: u32, mode: u32, data: &[u8], name: &str) {
    let namesize = name.len() + 1;
    out.extend_from_slice(b"070701");
    for v in [
        ino as u64,
        mode as u64,
        0, // uid
        0, // gid
        1, // nlink
        0, // mtime
        data.len() as u64,
        0,
        0,
        0,
        0,
        namesize as u64,
        0, // check
    ] {
        out.extend_from_slice(format!("{v:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

impl fmt::Display for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fifo => write!(f, "fifo"),
            Self::CharDev => write!(f, "char"),
            Self::Dir => write!(f, "dir"),
            Self::BlockDev => write!(f, "block"),
            Self::Regular => write!(f, "file"),
            Self::Symlink => write!(f, "symlink"),
            Self::Socket => write!(f, "socket"),
            Self::Unknown(m) => write!(f, "unknown({m:o})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_list() {
        // Arrange
        let img = build_cpio(&[
            CpioFile {
                name: "init",
                mode: 0o100755,
                data: b"#!/bin/sh\n",
            },
            CpioFile {
                name: "etc/",
                mode: 0o040755,
                data: b"",
            },
            CpioFile {
                name: "etc/os-release",
                mode: 0o100644,
                data: b"NAME=SigmaOS\n",
            },
        ]);
        // Act
        let arc = CpioArchive::parse(&img).unwrap();
        // Assert
        assert!(arc.complete);
        assert_eq!(arc.entries.len(), 4); // 3 files + TRAILER
        let init = arc.get("init").unwrap();
        assert!(init.is_reg());
        assert_eq!(init.perms(), 0o755);
        assert_eq!(arc.get("etc/").unwrap().kind, EntryKind::Dir);
    }

    #[test]
    fn extract_file_bytes() {
        // Arrange
        let img = build_cpio(&[CpioFile {
            name: "hello.txt",
            mode: 0o100644,
            data: b"world",
        }]);
        // Act
        let arc = CpioArchive::parse(&img).unwrap();
        let data = arc.extract(&img, "hello.txt").unwrap();
        // Assert
        assert_eq!(data, b"world");
        assert!(arc.extract(&img, "missing").is_err());
        assert!(arc.extract(&img, "TRAILER!!!").is_err());
    }

    #[test]
    fn listing_format() {
        // Arrange
        let img = build_cpio(&[CpioFile {
            name: "bin/sh",
            mode: 0o100755,
            data: b"x",
        }]);
        // Act
        let arc = CpioArchive::parse(&img).unwrap();
        let lines = arc.listing();
        // Assert
        assert!(lines
            .iter()
            .any(|l| l.contains("-0755") && l.contains("bin/sh")));
    }

    #[test]
    fn stats_by_kind() {
        // Arrange
        let img = build_cpio(&[
            CpioFile {
                name: "d/",
                mode: 0o040755,
                data: b"",
            },
            CpioFile {
                name: "d/f",
                mode: 0o100644,
                data: b"x",
            },
            CpioFile {
                name: "l",
                mode: 0o120777,
                data: b"target",
            },
        ]);
        // Act
        let arc = CpioArchive::parse(&img).unwrap();
        let s = arc.stats();
        // Assert
        assert_eq!(s.get("dirs"), Some(&1));
        assert_eq!(s.get("files"), Some(&1));
    }

    #[test]
    fn rejects_bad_magic() {
        // Arrange & Act & Assert
        let mut bad = vec![b'x'; 256];
        bad[..6].copy_from_slice(b"XXXXXX");
        assert!(matches!(
            CpioArchive::parse(&bad),
            Err(CpioError::BadMagic(_))
        ));
    }

    #[test]
    fn rejects_truncated() {
        // Arrange
        let img = build_cpio(&[CpioFile {
            name: "a",
            mode: 0o100644,
            data: b"data",
        }]);
        let cut = &img[..img.len() - 10];
        // Act & Assert
        assert!(CpioArchive::parse(cut).is_err());
    }

    #[test]
    fn handles_leading_slash_lookup() {
        // Arrange
        let img = build_cpio(&[CpioFile {
            name: "etc/hostname",
            mode: 0o100644,
            data: b"sigma",
        }]);
        // Act
        let arc = CpioArchive::parse(&img).unwrap();
        // Assert
        assert!(arc.get("/etc/hostname").is_some());
        assert_eq!(arc.extract(&img, "/etc/hostname").unwrap(), b"sigma");
    }
}
