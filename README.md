# Binary Triage

[![Release](https://img.shields.io/github/v/release/myaiagenticos-stack/binary-triage?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/binary-triage/releases/latest) [![Stars](https://img.shields.io/github/stars/myaiagenticos-stack/binary-triage?color=16A34A&labelColor=07120D)](https://github.com/myaiagenticos-stack/binary-triage/stargazers) [![License](https://img.shields.io/github/license/myaiagenticos-stack/binary-triage?color=16A34A&labelColor=07120D)](LICENSE) [![CI](https://github.com/myaiagenticos-stack/binary-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/myaiagenticos-stack/binary-triage/actions/workflows/ci.yml)

![Binary Triage demo](docs/demo.png)

⬇️ [Download v1.0.0](https://github.com/myaiagenticos-stack/binary-triage/releases/latest) · `pipx install git+https://github.com/myaiagenticos-stack/binary-triage`


Fast, dependency-free **static triage** for unknown binaries — the first five
minutes of analysis, automated. It never executes the target.

By **Mirza CyberHub** — offensive security research tooling.

## Features

- **File magic detection** — ELF, PE (vs plain DOS MZ), Mach-O, ZIP/gzip/xz/7z/RAR,
  PDF, PNG/JPEG, WebAssembly, shebang scripts, text; plus `file(1)` output when available
- **Hashes** — MD5, SHA-1, SHA-256
- **Entropy** — overall Shannon entropy and per-section entropy
- **Strings** — ASCII and UTF-16LE extraction with offsets (`--min-len`, `--strings`)
- **ELF parsing** (pure Python) — class, endianness, type, machine, entry point,
  sections with W/X flags, `DT_NEEDED` libraries, dynamic symbols
- **PE parsing** (pure Python) — PE32/PE32+, machine, timestamp, subsystem, DLL flag,
  sections, and the full import table (DLLs + functions, incl. ordinal imports)
- **External tools when present** — `readelf` (imported symbols, needed libraries)
  and `objdump -p` (PE import DLLs) enrich the report; everything still works without them
- **Suspicious indicators** — URLs, IP addresses, emails, shell/download command
  patterns (`curl …`, `powershell`, `bash -i`, `/dev/tcp/`, `certutil -urlcache`, …),
  packer signatures (UPX, VMProtect, Themida, ASPack, MPRESS, …),
  high-entropy sections (≥ 7.2), writable+executable sections, and risky APIs
  (`VirtualAllocEx`, `CreateRemoteThread`, `IsDebuggerPresent`, …)
- **Risk score** 0–100 with a plain-language verdict and findings list
- **Output** — human summary, JSON, and Markdown reports

> Heuristics indicate suspicion, not proof of malice. Packed legitimate software
> and installers will score points too — use the findings as triage leads.

## Install

No dependencies; Python 3.10+.

```bash
git clone https://github.com/myaiagenticos-stack/binary-triage.git
cd binary-triage
pip install .            # optional: provides the `binary-triage` command
```

Or run straight from the checkout: `python3 -m binary_triage <file>`.

## Usage

```bash
binary-triage /bin/ls
binary-triage sample.exe --format json --strings
binary-triage sample.elf --json-out report.json --md-out report.md
binary-triage sample.bin --format markdown > report.md
binary-triage sample.bin --min-len 6
```

Example:

```text
$ binary-triage sample.exe
file:    sample.exe (1024 bytes)
type:    PE executable
sha256:  9f2c…
entropy: 5.431 bits/byte   strings: 87
risk:    46/100 — moderate suspicion
  ! writable+executable sections: .text
  ! embedded URLs: 1
  ! suspicious APIs: VirtualAllocEx
```

## Library use

```python
from binary_triage import triage_file, render_markdown
report = triage_file("sample.exe", include_strings=True)
print(report["indicators"]["verdict"], report["hashes"]["sha256"])
open("report.md", "w").write(render_markdown(report))
```

## Tests

Tests generate their own ELF/PE fixtures — no sample binaries needed:

```bash
python3 -m unittest discover -s tests -v
# or, if pytest is installed:
python3 -m pytest
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Mirza CyberHub.
---
## 🧬 MirzaCyberHub Ecosystem
[GRIM](https://github.com/myaiagenticos-stack/grim) · [GRIM Network](https://github.com/myaiagenticos-stack/grim-network) · [Binary Triage](https://github.com/myaiagenticos-stack/binary-triage) · [RouterSploit 2026](https://github.com/myaiagenticos-stack/routersploit-2026) · [GRIM OSINT Hunter](https://github.com/myaiagenticos-stack/grim-osint-hunter) · [👤 Profile](https://github.com/myaiagenticos-stack)

⭐ If this tool helps you, a star helps other researchers find it.
