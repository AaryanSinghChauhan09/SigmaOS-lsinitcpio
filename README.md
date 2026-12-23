# SigmaOS-lsinitcpio

Initramfs inspector for SigmaOS — lists, stats, extracts, and verifies
entries inside `cpio newc` images, transparently decompressing
gzip/xz/zstd/bzip2/lz4/lzma payloads.

- **Category:** Boot / Base tools
- **Language:** Rust
- **Provides:** `cpio`, `initramfs`, `inspection`

## CLI

```
sigmaos-lsinitcpio <image> [list]              # ls -l style listing (default)
sigmaos-lsinitcpio <image> stats                # entry counts by kind
sigmaos-lsinitcpio <image> extract <name> [-o out]
sigmaos-lsinitcpio <image> verify               # TRAILER + CRC check
```

## Library

- `CpioEntry` with `EntryKind` (dir/reg/symlink/hardlink), `perms()`,
  `is_dir`/`is_reg`/`is_symlink`/`is_hardlink` helpers
- `CpioError` — fail-fast error enum

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Part of the SigmaOS multi-repository component ecosystem.

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-initramfs](https://github.com/AaryanSinghChauhan09/SigmaOS-initramfs) — initramfs build
- [SigmaOS-kernel](https://github.com/AaryanSinghChauhan09/SigmaOS-kernel) — Kernel interface for SigmaOS userspace — read-only inspection: release/version, boot cmdline, loaded modules, sysctl params, feature probes (namespaces, cgroups, eBPF, io_uring, LSM)
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
