# FirmwareLens report: dump_z43q.bin

**Image:** 16,777,216 bytes (16.0 MiB)  
**SHA-256:** `b95db3addcb9751fad03e1d208f0fd6b95c3aeabf11572cc86585105491f9ac9`  
**Entropy:** 6.5311 bits/byte  
**Mode:** offline, read-only, evidence-based static analysis.

## Executive findings

### FW-01: Partition map established
**Status:** confirmed; **Priority:** Informational
- Evidence: 7 region(s) recognized from boot log.
- Interpretation: Flash layout is an input to deeper component analysis.
- Suggested validation: Cross-check with /proc/mtd or DTS on an authorized device.

### FW-02: FIT payload signature verification succeeded
**Status:** confirmed; **Priority:** Informational
- Evidence: 2 image payload signature(s) validate with an embedded public key.
- Interpretation: Verifies signatures on these payload bytes only; not hardware root-of-trust enforcement.
- Suggested validation: Inspect boot policy and key provisioning on a lab device.

### FW-04: Encrypted filesystem initialization observed
**Status:** confirmed_from_log; **Priority:** Informational
- Evidence: Boot log reports dm-crypt for: root, app.
- Interpretation: A high-entropy region alone would not prove encryption; boot log supports the claim.
- Suggested validation: Inspect mapper configuration on an authorized device if needed.

### FW-05: CRC-valid obsolete JFFS2 records survive
**Status:** confirmed; **Priority:** Research opportunity
- Evidence: 341 obsolete inode/dirent node(s) have validated CRCs.
- Interpretation: Raw flash data-remanence is measurable; no sensitive content was extracted here.
- Suggested validation: Compare reproducible pre/post-reset flash images using synthetic test data.

### FW-06: Persistent JFFS2 directory metadata recovered
**Status:** confirmed; **Priority:** Review
- Evidence: 7 active directory path(s), 5 with security-relevant names.
- Interpretation: Names alone do not establish plaintext secrets or an exploit.
- Suggested validation: Audit whether sensitive persistent files are encrypted and integrity-protected independently.

### FW-11: Distinct configuration storage protection boundary
**Status:** confirmed_from_log; **Priority:** Research opportunity
- Evidence: Boot log mounts configuration as JFFS2 while root/application mount through dm-crypt and dm-verity; JFFS2 names are recovered directly.
- Interpretation: This establishes a different storage path, not that key-named contents are unencrypted or tamperable.
- Suggested validation: Test reset/OTA data lifecycle and application-layer protection using synthetic information.

### FW-12: Kernel FIT signature matches serial boot log
**Status:** confirmed; **Priority:** Informational
- Evidence: Boot log signature bytes have the same SHA-256 fingerprint as a signature contained in the flash FIT.
- Interpretation: Strong artifact-to-boot-trace linkage, but still not proof of complete device trust-policy enforcement.
- Suggested validation: Capture a clean baseline boot to confirm signature and environment repeatability.

### FW-13: FIT timestamp and U-Boot created date differ
**Status:** confirmed; **Priority:** Research opportunity
- Evidence: FIT root timestamp is 2025-09-06 01:27:05 UTC; U-Boot printed 2025-10-09   7:54:59 UTC; kernel signature fingerprint matches.
- Interpretation: These fields can have different provenance. No tampering or bypass has been established.
- Suggested validation: Inspect the U-Boot FIT parsing path and capture a second trusted boot transcript.

### FW-14: Opaque high-entropy device-tree payload
**Status:** confirmed; **Priority:** Review
- Evidence: A FIT subimage named for the device tree does not begin with native FDT magic and has high sample entropy.
- Interpretation: Compression, encryption, or a proprietary wrapper may explain this; high entropy alone is insufficient.
- Suggested validation: Analyze boot-time payload transformation or vendor image format without assuming decryption keys.

### FW-07: Interactive serial boot commands appear in boot log
**Status:** confirmed_from_log; **Priority:** Review
- Evidence: Operator-entered U-Boot commands are visible.
- Interpretation: UART access is not proof of the runtime-memory-disclosure CVE or a secure-boot bypass.
- Suggested validation: Correlate actual firmware version and perform authorized device-level access-control tests.

### FW-08: Early entropy-readiness warnings
**Status:** confirmed_from_log; **Priority:** Review
- Evidence: Boot log contains uninitialized urandom reads.
- Interpretation: No conclusion about predictable keys can be drawn without runtime entropy testing.
- Suggested validation: Check random initialization chronology on a test device.

### FW-09: RTC-derived boot timestamp recorded
**Status:** confirmed_from_log; **Priority:** Informational
- Evidence: System clock was initialized from RTC at 2023-06-25T07:36:09.
- Interpretation: Clock correctness and security consequences cannot be inferred from one boot log.
- Suggested validation: Compare with trusted NTP and persistent event logs.

### FW-10: Decompiler text inventory completed
**Status:** confirmed; **Priority:** Informational
- Evidence: 787 distinct Ghidra-style FUN symbols in supplied text.
- Interpretation: Textual decompilation does not prove full application coverage.
- Suggested validation: Determine which executable was decompiled, its load address, and segment boundaries.

## Partitions

From supplied boot log; the global partition may overlap subpartitions.

| Name | Start | End (exclusive) | KiB | Entropy | Evidence |
|---|---|---|---:|---:|---|
| global | `0x00000000` | `0x01000000` | 16384.0 | 6.5311 | boot log (kernel MTD) |
| boot | `0x00000000` | `0x00050000` | 320.0 | 6.2775 | boot log (kernel MTD) |
| dtb | `0x00050000` | `0x00060000` | 64.0 | 3.6757 | boot log (kernel MTD) |
| kernel | `0x00060000` | `0x00370000` | 3136.0 | 7.9118 | boot log (kernel MTD) |
| rootfs | `0x00370000` | `0x00500000` | 1600.0 | 7.9932 | boot log (kernel MTD) |
| app | `0x00500000` | `0x00FA0000` | 10880.0 | 5.8179 | boot log (kernel MTD) |
| config | `0x00FA0000` | `0x01000000` | 384.0 | 2.4707 | boot log (kernel MTD) |

## FIT signatures and public keys

- Public RSA key at 0x0004E850: 2048 bits, exponent 65041, fingerprint `17eb93cc41bdfa8421ee`.
- FIT at 0x00050000, timestamp 2025-09-06 01:27:05 UTC:
  - `fdt-1`: 21,200 bytes; SHA-256 `ff650f6d445e9a20707dc8cf72579f8578e262bb2374a83f2966988d0c26ed90`; signature **verified**; entropy 7.990.
- FIT at 0x00060000, timestamp 2025-09-06 01:27:05 UTC:
  - `kernel-1`: 3,088,416 bytes; SHA-256 `810f3d6edc23724c82343f1af7c35f9e69250c5169b5ccc99351c55e60d3272b`; signature **verified**; entropy 7.999.

## JFFS2 persistent-state forensics

- Validated nodes: **394**.
- CRC-valid nodes: **394**.
- CRC-valid obsolete inode/directory records: **341**.

| Node kind | Obsolete | Count |
|---|---|---:|
| cleanmarker | No | 4 |
| cleanmarker | Yes | 2 |
| dirent | No | 7 |
| dirent | Yes | 7 |
| inode | No | 40 |
| inode | Yes | 334 |

### Active directory metadata

| Path | Approx. file size | Name indicators |
|---|---:|---|
| `/conf_key_1` | 64 | key |
| `/cpplus` | 0 | - |
| `/cpplus/cpplus_config.json` | 251 | config |
| `/cpplus/thing_enckey.db` | 16 | key, db |
| `/cpplus/thing_user.db` | 30576 | user, db |
| `/factory.json` | 1281 | factory |
| `/gv.json` | 61 | - |

### Obsolete directory names (metadata only)

`conf_key_2`, `cpty_register_success`

## Boot log facts

- **soc_board:** IPCAM RTS3917
- **machine_model:** RTS3917N EVB
- **cpu:** ARM Cortex-A @ 800M
- **u_boot:** 2020.04 (Aug 27 2025 - 09:54:23 +0800)
- **linux:** 5.4.289
- **spi_flash:** W25Q128FV with page size 256 Bytes, erase size 64 KiB, total 16 MiB
- **memory:** 64 MiB @ 1200 MHz
- **kernel_cmdline:** console=ttyS1,57600 init=/bin/sh earlyprintk psci=enable root=/dev/mtdblock4 rootfstype=squashfs user_debug=31
- **rtc_time:** 2023-06-25T07:36:09
- **rom_secure_boot_reported:** True
- **trusted_firmware_reported:** True
- **fit_signature_verified_log:** True
- **dm_crypt_root:** True
- **dm_verity_root:** True
- **dm_crypt_app:** True
- **dm_verity_app:** True
- **jffs2_config_mount:** True
- **early_urandom_warning:** True
- **uart_boot_interaction:** True
- **flash_environment_bad_crc:** True
- **sd_mmc_error:** True
- **wireless_regdb_failed:** True
- **u_boot_reported_kernel_created:** 2025-10-09   7:54:59 UTC
- **u_boot_kernel_signature_sha256:** d3fb42f85df37868fff9e589d1675f0f74324f8ca2886277c8b7d18b604d1e22

## Raw format-signature candidates

- FDT / FIT: 5 hit(s); first offsets 0x0002CEEC, 0x0002DCA8, 0x0004E850, 0x00050000, 0x00060000.
- ELF executable: 1 hit(s); first offsets 0x00006F20.

## Decompiled-code inventory

- Ghidra-style distinct named functions: 787.
- low_level_arm: 52 textual hits.
- cryptography_terms: 0 textual hits.
- network_terms: 0 textual hits.
- memory_operations: 0 textual hits.

## Explicit limitations

- Offline static analysis only: no live hardware, network interaction, exploit, or dynamic behavioral testing.
- Encrypted/compressed components are not automatically decrypted or unpacked; entropy is not encryption proof.
- CRC-valid obsolete flash records are not proof that credentials or keys are exposed.
- Recognizing UART / bootloader commands does not reproduce any CVE.
- Unknown partition layouts and vendor versions are not guessed. Partition heuristics are explicitly labeled.
- FIT verification covers the extracted image payload signature under recovered public keys, not all trust-chain stages.
- No LLM or external intelligence is used: novel CVEs and remediation effectiveness cannot be inferred.

## Reproducibility

All evidence is calculated from the supplied bytes and optional text inputs, using FirmwareLens 1.0.0.
Sensitive file payloads and cryptographic key contents are not included in this report.
