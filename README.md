# FirmwareLens

A **local web application** for reproducible, read-only analysis of embedded-device firmware images. Designed for cameras, routers, IoT devices, and raw SPI-NOR flash dumps. Built from the provided CP PLUS Z43Q research sample, but usable with other firmware. No cloud API or AI subscription required.

## Quick start — **no installation needed** (recommended)

Requires **Python 3.10+**. **The built-in web application runs without pip, Streamlit, or internet access.**

```bash
cd FirmwareLens
python3 webapp.py
```

Then open **http://127.0.0.1:8765** in your browser. On Windows, use `py webapp.py` or double-click `start_windows.bat` if Python is installed. On Linux/macOS you may run `bash start_linux.sh`. The application binds to `127.0.0.1` only, so uploads stay on your local machine.

The optional Streamlit interface below uses the same backend. You can ignore it if you are using `webapp.py`.

## Alternative: Streamlit interface (optional)

Requires **Python 3.10+** and internet access to install third-party packages.

```bash
cd FirmwareLens
python3 -m venv .venv
source .venv/bin/activate                 # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local address shown in the terminal (usually `http://localhost:8501`). Upload your `firmware.bin`, optionally the UART/kernel boot log and decompiled C file, and click **Analyze firmware**. Expand findings and technical details; download the Markdown, JSON, or ZIP reports. The dependency-free web interface provides the same report exports.

**Important privacy detail:** Streamlit normally serves files to the machine hosting the server. Run `streamlit` on your own laptop to keep the dump local. If you run this on an external server, uploads go to that server. Do not expose port 8501 to the public internet.

## Also works as a command-line program

The core analysis module has **no third-party dependencies**.

```bash
python3 cli.py ./firmware.bin --bootlog ./bootlog.txt --decompiled ./decompiled.c --output ./my_report
```

For binary-only analysis:

```bash
python3 cli.py ./firmware.bin --output ./my_report
```

Outputs: `findings_report.md` and `results.json`.

## Interface

The browser interface is intentionally minimal: upload the firmware, optionally add a boot log or decompiled C file, press **Analyze firmware**, review findings, and download the report. Detailed partition, FIT, JFFS2 and boot-log data is available in expandable sections. All analysis is performed by `engine.py`; the interface does not change the verification logic.

## Features

| Module | Analysis | Evidence strength |
|---|---|---|
| File identity | Image size, SHA-256, Shannon entropy | Confirmed for supplied bytes |
| Flash layout | MTD partitions parsed from log; Z43Q-family layout heuristic when no log provided | From log, or labeled heuristic |
| Format scanning | FIT/FDT, SquashFS, UBI, ELF, uImage, XZ, gzip, ZIP and CRAMFS magic | Candidate offsets (may be false positives) |
| FIT verification | Strict RSA PKCS#1 v1.5 SHA-256 checks using embedded public modulus/exponent | Cryptographically verified payload only |
| JFFS2 | Node types, accurate CRCs, obsolete markers, directory metadata, approximate file sizes | Structurally verified |
| Boot-log correlation | SoC/bootloader/Linux details, dm-crypt/verity, boot warnings, UART commands | Log observations, not exploits |
| Decompiled C | Count distinct Ghidra `FUN_` names, count high-level code terms | Textual inventory only |
| Reporting | Human-readable Markdown, machine-readable JSON, bundled ZIP | Read-only, offline |

### Sample validated results: CP-Z43Q

When run with the example 16 MiB image and boot log used to create this application, FirmwareLens produces:

- SHA-256: `b95db3addcb9751fad03e1d208f0fd6b95c3aeabf11572cc86585105491f9ac9`
- FIT payload signatures independently verified: **2**
- JFFS2 validated nodes: **394**
- CRC-valid obsolete JFFS2 inode/directory records: **341**
- Reconstructed active paths including `factory.json`, `gv.json`, and `cpplus/thing_enckey.db` (filename metadata only)
- Boot-log-observed encryption/integrity for root and application filesystems

Reproducible **sample output** is under `sample_reports/` (generated from the supplied camera image; payload bytes and private identifiers are excluded).

## Supported formats and limits

- Raw image input: `.bin`, `.img`, `.rom`, `.fw`, `.dump`. Other extensions can be scanned from CLI.
- Boot logs: `.log` or `.txt`; text outputs: `.c` or `.txt`.
- Maximum raw image: **512 MiB**; typical 16 MiB camera images scan in seconds. Huge dumps may need significant RAM.
- FIT signature verification is implemented for supported RSA PKCS#1 v1.5 SHA-256 **subimage** signatures. FIT configuration signatures, ECDSA, other hash algorithms, and hardware root-of-trust enforcement are not currently verified.
- JFFS2 parsing covers structural metadata and obsolete record checksums; it does **not** export sensitive file contents or solve arbitrary JFFS2 decompression.
- UBI/UBIFS, SquashFS, encrypted filesystems, vendor-specific compressed blocks, and application binaries are **recognized** but not automatically fully unpacked/decrypted.
- The fallback layout heuristic applies only when a specific **16 MiB RTS3917-family signature** is present (FIT at `0x50000` and `0x60000` plus configuration JFFS2 near `0xFA0000`). It is explicitly a *hypothesis* until corroborated.
- No auto-CVE claims. Firmware versions and applicability require outside validation, and embedded credentials are not revealed.

## How to extend for new camera families

1. Add platform-specific layout discovery to `get_partitions()` in `engine.py` with strict signature requirements.
2. Add a validated filesystem detector/unpacker as a separate *opt-in* module rather than interpreting entropy as encryption.
3. Add a second-stage vulnerability intelligence module, with timestamped source links and explicit affected-version matching. Do not label raw strings as proven vulnerabilities.
4. Add optional hardware-in-the-loop tests in an isolated authorized lab, separate from this offline static tool.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## Safety and research ethics

This application is intentionally read-only. It never executes the firmware, patches the image, extracts/reveals credentials, or accesses cameras over a network. Use it on images you own or are authorized to examine. Your findings must distinguish **observed data**, **hypotheses**, and **confirmed security vulnerabilities**. FIT verification success does not establish that every secure-boot stage is enforced. CRC-valid deleted records do not demonstrate exposure of a real credential.

## Project files

- `webapp.py`: local HTTP server and report endpoints using Python standard library
- `index.html`: simple single-page interface, with no external scripts or styles
- `start_linux.sh` and `start_windows.bat`: shortcut launchers
- `app.py`: optional Streamlit interface
- `engine.py`: pure-Python scanning/verification/reporting engine
- `cli.py`: headless command-line interface
- `requirements.txt`: UI dependencies
- `tests/`: repeatable unit tests
- `sample_reports/`: metadata-only example results

Version: 1.0.0. License: MIT (see LICENSE).
