// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use sigmaos_lsinitcpio::{build_cpio, CpioArchive, CpioFile};

#[test]
fn build_and_parse_cpio_archive_roundtrip() {
    // Arrange
    let payload = b"sigmaos-init";
    let image = build_cpio(&[CpioFile {
        name: "init",
        mode: 0o100755,
        data: payload,
    }]);

    // Act
    let archive = CpioArchive::parse(&image).expect("parse cpio");

    // Assert
    assert!(archive.entries.iter().any(|e| e.name == "init"));
}
