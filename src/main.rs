// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! SigmaOS-lsinitcpio — inspect initramfs (cpio newc) images.
//!
//! Usage:
//!   sigmaos-lsinitcpio <image> [list]          ls -l style listing (default)
//!   sigmaos-lsinitcpio <image> stats            entry counts by kind
//!   sigmaos-lsinitcpio <image> extract <name> [-o <out>]
//!   sigmaos-lsinitcpio <image> verify           check TRAILER + CRCs
//!
//! Images may be raw cpio or compressed with gzip/xz/zstd/bzip2/lz4/lzma.

use sigmaos_lsinitcpio as li;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: sigmaos-lsinitcpio <image> [list|stats|extract <name> [-o out]|verify]";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sigmaos-lsinitcpio: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{USAGE}");
        return if args.is_empty() {
            Err(USAGE.into())
        } else {
            Ok(())
        };
    }
    let image_path = Path::new(&args[0]);
    let cmd = args.get(1).map(String::as_str).unwrap_or("list");
    let (image, archive) = li::open(image_path).map_err(|e| e.to_string())?;

    match cmd {
        "list" => {
            for line in archive.listing() {
                println!("{line}");
            }
            Ok(())
        }
        "stats" => {
            for (kind, n) in archive.stats() {
                println!("{kind}: {n}");
            }
            Ok(())
        }
        "extract" => {
            let name = args.get(2).ok_or(USAGE)?;
            let data = archive.extract(&image, name).map_err(|e| e.to_string())?;
            let out = match args.iter().position(|a| a == "-o") {
                Some(i) => args.get(i + 1).ok_or(USAGE)?.clone(),
                None => {
                    let base = Path::new(name.trim_start_matches('/'))
                        .file_name()
                        .map(|f| f.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "extracted".into());
                    base
                }
            };
            std::fs::write(&out, data).map_err(|e| format!("write {out}: {e}"))?;
            eprintln!("wrote {} bytes to {out}", data.len());
            Ok(())
        }
        "verify" => {
            // parse_crc validates per-entry CRCs; TRAILER presence is
            // enforced by both parse paths.
            let raw = std::fs::read(image_path).map_err(|e| e.to_string())?;
            let img = li::decompress_image(&raw).map_err(|e| e.to_string())?;
            let arc = li::CpioArchive::parse_crc(&img).map_err(|e| e.to_string())?;
            println!("OK: {} entries, archive verified", arc.entries.len());
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}
