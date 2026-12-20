"""Core static triage: magic, hashes, entropy, strings, ELF/PE parsing,
imports/symbols (readelf/objdump when present, pure-Python fallback),
and suspicious-indicator heuristics. Never executes the target."""
from __future__ import annotations

import hashlib
import math
import re
import shutil
import struct
import subprocess
from collections import Counter
from pathlib import Path

# ---------------------------------------------------------------- magic
_SIGNATURES = [
    (b"\x7fELF", "ELF executable/object"),
    (b"MZ", "PE/COFF executable (MZ)"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit (BE)"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit (LE)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit (BE)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit (LE)"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip archive"),
    (b"BZh", "bzip2 archive"),
    (b"\xfd7zXZ\x00", "xz archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!", "RAR archive"),
    (b"%PDF", "PDF document"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"#!", "script (shebang)"),
    (b"\x00asm", "WebAssembly module"),
]


def detect_magic(data: bytes) -> str:
    for sig, name in _SIGNATURES:
        if data.startswith(sig):
            if sig == b"MZ":
                return "PE executable" if _pe_offset(data) is not None else "DOS MZ executable"
            return name
    if data and all(9 <= b <= 13 or 32 <= b < 127 for b in data[:512]):
        return "ASCII/UTF-8 text"
    return "unknown binary data"


def file_command(path: Path) -> str | None:
    exe = shutil.which("file")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "-b", "--", str(path)], capture_output=True,
                             text=True, timeout=10)
        return out.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


# ---------------------------------------------------------------- basics
def hashes(data: bytes) -> dict:
    return {a: hashlib.new(a, data).hexdigest() for a in ("md5", "sha1", "sha256")}


def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0.0 .. 8.0)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
# lookbehind stops the match sliding onto the last char of a preceding ASCII string
_UTF16_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){4,}")


def extract_strings(data: bytes, min_len: int = 4) -> list[dict]:
    out = []
    for m in _ASCII_RE.finditer(data):
        s = m.group().decode("ascii")
        if len(s) >= min_len:
            out.append({"offset": m.start(), "encoding": "ascii", "value": s})
    for m in _UTF16_RE.finditer(data):
        s = m.group().decode("utf-16le", errors="ignore")
        if len(s) >= min_len:
            out.append({"offset": m.start(), "encoding": "utf-16le", "value": s})
    out.sort(key=lambda x: x["offset"])
    return out


# ---------------------------------------------------------------- ELF
_ELF_MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64",
                 243: "RISC-V", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64"}
_ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}


def parse_elf(data: bytes) -> dict | None:
    if not data.startswith(b"\x7fELF") or len(data) < 64:
        return None
    cls, endian = data[4], "<" if data[5] == 1 else ">"
    is64 = cls == 2
    try:
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        if is64:
            e_entry, e_phoff, e_shoff = struct.unpack_from(endian + "QQQ", data, 24)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
                struct.unpack_from(endian + "HHHHH", data, 54)
        else:
            e_entry, e_phoff, e_shoff = struct.unpack_from(endian + "III", data, 24)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
                struct.unpack_from(endian + "HHHHH", data, 42)
    except struct.error:
        return {"error": "truncated ELF header"}
    info = {"class": "ELF64" if is64 else "ELF32",
            "endianness": "little" if endian == "<" else "big",
            "type": _ELF_TYPES.get(e_type, str(e_type)),
            "machine": _ELF_MACHINES.get(e_machine, str(e_machine)),
            "entry_point": hex(e_entry), "sections": [], "needed_libraries": [],
            "dynamic_symbols": []}
    # sections
    raw_sections = []
    for i in range(min(e_shnum, 512)):
        off = e_shoff + i * e_shentsize
        try:
            if is64:
                name, typ, flags, _addr, offset, size = struct.unpack_from(
                    endian + "IIQQQQ", data, off)
            else:
                name, typ, flags, _addr, offset, size = struct.unpack_from(
                    endian + "IIIIII", data, off)
        except struct.error:
            break
        raw_sections.append((name, typ, flags, offset, size))
    strtab = b""
    if 0 <= e_shstrndx < len(raw_sections):
        _, _, _, o, s = raw_sections[e_shstrndx]
        strtab = data[o:o + s]
    for name_off, typ, flags, offset, size in raw_sections:
        name = _cstr(strtab, name_off) if strtab else ""
        body = data[offset:offset + size] if typ != 8 else b""  # 8 = NOBITS
        info["sections"].append({
            "name": name, "type": typ, "offset": offset, "size": size,
            "entropy": round(entropy(body), 3) if body else 0.0,
            "writable": bool(flags & 0x1), "executable": bool(flags & 0x4)})
    # dynamic segment -> DT_NEEDED + dynsym names (pure-Python fallback)
    dyn = next((s for s in raw_sections if s[1] == 6), None)  # SHT_DYNAMIC
    dynstr_sec = next((s for s in info["sections"] if s["name"] == ".dynstr"), None)
    dynstr = data[dynstr_sec["offset"]:dynstr_sec["offset"] + dynstr_sec["size"]] \
        if dynstr_sec else b""
    if dyn and dynstr:
        _, _, _, o, size = dyn
        step = 16 if is64 else 8
        for p in range(o, min(o + size, len(data)), step):
            try:
                tag, val = struct.unpack_from(endian + ("qQ" if is64 else "iI"), data, p)
            except struct.error:
                break
            if tag == 0:
                break
            if tag == 1:  # DT_NEEDED
                info["needed_libraries"].append(_cstr(dynstr, val))
    dynsym = next((s for s in raw_sections if s[1] == 11), None)  # SHT_DYNSYM
    if dynsym and dynstr:
        _, _, _, o, size = dynsym
        step = 24 if is64 else 16
        for p in range(o, min(o + size, len(data)), step):
            try:
                name_off = struct.unpack_from(endian + "I", data, p)[0]
            except struct.error:
                break
            name = _cstr(dynstr, name_off)
            if name:
                info["dynamic_symbols"].append(name)
    return info


def _cstr(buf: bytes, off: int) -> str:
    if off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    return buf[off:end if end != -1 else len(buf)].decode("utf-8", "replace")


# ---------------------------------------------------------------- PE
_PE_MACHINES = {0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64"}


def _pe_offset(data: bytes) -> int | None:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return None
    off = struct.unpack_from("<I", data, 0x3C)[0]
    if off + 24 <= len(data) and data[off:off + 4] == b"PE\x00\x00":
        return off
    return None


def parse_pe(data: bytes) -> dict | None:
    pe = _pe_offset(data)
    if pe is None:
        return None
    try:
        machine, nsections, timestamp, _, _, opt_size, chars = \
            struct.unpack_from("<HHIIIHH", data, pe + 4)
        opt = pe + 24
        opt_magic = struct.unpack_from("<H", data, opt)[0]
        is64 = opt_magic == 0x20B
        entry = struct.unpack_from("<I", data, opt + 16)[0]
        subsystem = struct.unpack_from("<H", data, opt + (108 if is64 else 92))[0] \
            if opt_size >= (112 if is64 else 96) else None
        dd = opt + (112 if is64 else 96)
        import_rva, import_size = struct.unpack_from("<II", data, dd + 8) \
            if opt_size >= (112 if is64 else 96) + 16 else (0, 0)
    except struct.error:
        return {"error": "truncated PE header"}
    info = {"machine": _PE_MACHINES.get(machine, hex(machine)),
            "format": "PE32+" if is64 else "PE32",
            "timestamp": timestamp, "entry_point_rva": hex(entry),
            "subsystem": subsystem, "characteristics": hex(chars),
            "is_dll": bool(chars & 0x2000), "sections": [], "imports": {}}
    sec_off = opt + opt_size
    sections = []
    for i in range(min(nsections, 96)):
        o = sec_off + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].split(b"\x00")[0].decode("utf-8", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
        s_chars = struct.unpack_from("<I", data, o + 36)[0]
        body = data[raw_ptr:raw_ptr + raw_size]
        sections.append((vaddr, max(vsize, raw_size), raw_ptr))
        info["sections"].append({
            "name": name, "virtual_address": hex(vaddr), "virtual_size": vsize,
            "raw_size": raw_size, "entropy": round(entropy(body), 3) if body else 0.0,
            "writable": bool(s_chars & 0x80000000),
            "executable": bool(s_chars & 0x20000000)})

    def rva2off(rva: int) -> int | None:
        for vaddr, span, raw_ptr in sections:
            if vaddr <= rva < vaddr + span:
                return raw_ptr + (rva - vaddr)
        return rva if rva < len(data) else None

    # import directory walk
    if import_rva:
        base = rva2off(import_rva)
        thunk_size, fmt = (8, "<Q") if is64 else (4, "<I")
        ordinal_flag = 1 << (63 if is64 else 31)
        for i in range(256):
            if base is None or base + i * 20 + 20 > len(data):
                break
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, base + i * 20)
            if not (oft or name_rva or ft):
                break
            noff = rva2off(name_rva)
            dll = _cstr(data, noff) if noff is not None else "?"
            funcs, thunk_off = [], rva2off(oft or ft)
            for j in range(4096):
                if thunk_off is None or thunk_off + j * thunk_size + thunk_size > len(data):
                    break
                val = struct.unpack_from(fmt, data, thunk_off + j * thunk_size)[0]
                if val == 0:
                    break
                if val & ordinal_flag:
                    funcs.append(f"ordinal_{val & 0xFFFF}")
                else:
                    foff = rva2off(val & 0x7FFFFFFF)
                    funcs.append(_cstr(data, foff + 2) if foff is not None else "?")
            info["imports"][dll] = funcs
    return info


# ---------------------------------------------------------------- external tools
def external_symbols(path: Path, kind: str) -> dict:
    """Imports/symbols via readelf/objdump when present; {} otherwise."""
    out: dict = {}
    try:
        if kind.startswith("ELF") and shutil.which("readelf"):
            r = subprocess.run(["readelf", "--dyn-syms", "-W", "--", str(path)],
                               capture_output=True, text=True, timeout=15)
            syms = []
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 8 and parts[0].rstrip(":").isdigit() and "@" not in parts[-1]:
                    if parts[-1] not in ("UND",) and parts[6] == "UND":
                        syms.append(parts[-1])
            if syms:
                out["readelf_imported_symbols"] = sorted(set(syms))
            r = subprocess.run(["readelf", "-d", "-W", "--", str(path)],
                               capture_output=True, text=True, timeout=15)
            needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", r.stdout)
            if needed:
                out["readelf_needed_libraries"] = needed
        if kind.startswith("PE") and shutil.which("objdump"):
            r = subprocess.run(["objdump", "-p", "--", str(path)],
                               capture_output=True, text=True, timeout=15)
            dlls = re.findall(r"DLL Name:\s*(\S+)", r.stdout)
            if dlls:
                out["objdump_import_dlls"] = dlls
    except (OSError, subprocess.TimeoutExpired):
        pass
    return out


# ---------------------------------------------------------------- indicators
_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
_SHELL_PATTERNS = [
    r"/bin/(?:ba)?sh\b", r"\bcmd(?:\.exe)?\s*/c\b", r"\bpowershell(?:\.exe)?\b",
    r"\bcurl\s+https?://", r"\bwget\s+https?://", r"\bchmod\s+\+x\b",
    r"\bnc\s+-[a-z]*e\b", r"\bbash\s+-i\b", r"/dev/tcp/", r"\brm\s+-rf\s+/",
    r"\bcertutil\b.*-urlcache", r"\bbitsadmin\b", r"\bmshta\b", r"\brundll32\b",
    r"\breg\s+add\b", r"\bschtasks\b", r"\bcrontab\b",
]
_PACKERS = ["UPX!", "UPX0", "UPX1", ".upx", "VMProtect", "Themida", "ASPack",
            "MPRESS", "Petite", "PECompact", "FSG!", "MEW", "Obsidium",
            "Enigma", "Armadillo", ".vmp", ".themida"]
_SUSPICIOUS_APIS = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                    "NtUnmapViewOfSection", "SetWindowsHookEx", "GetAsyncKeyState",
                    "IsDebuggerPresent", "ptrace", "process_vm_writev",
                    "URLDownloadToFile", "InternetOpen", "WinExec", "ShellExecute",
                    "CryptEncrypt", "mprotect"]


def find_indicators(strings: list[dict], sections: list[dict],
                    imports_flat: list[str], overall_entropy: float) -> dict:
    values = [s["value"] for s in strings]
    blob = "\n".join(values)
    urls = sorted(set(_URL_RE.findall(blob)))
    ips = sorted({ip for ip in _IP_RE.findall(blob)
                  if all(int(o) <= 255 for o in ip.split(".")) and ip != "0.0.0.0"})
    shell = sorted({p for p in _SHELL_PATTERNS if re.search(p, blob, re.I)})
    packers = sorted({p for p in _PACKERS if p in blob or
                      any(p.lower() in s.get("name", "").lower() for s in sections)})
    apis = sorted({a for a in _SUSPICIOUS_APIS
                   if a in blob or a in imports_flat})
    high = [s["name"] for s in sections if s.get("entropy", 0) >= 7.2 and s.get("size", s.get("raw_size", 0)) > 0]
    wx = [s["name"] for s in sections if s.get("writable") and s.get("executable")]
    findings = []
    if packers:
        findings.append(f"packer signatures: {', '.join(packers)}")
    if high:
        findings.append(f"high-entropy sections (>=7.2, likely packed/encrypted): {', '.join(high)}")
    if overall_entropy >= 7.5:
        findings.append(f"very high overall entropy ({overall_entropy:.2f})")
    if wx:
        findings.append(f"writable+executable sections: {', '.join(wx)}")
    if shell:
        findings.append(f"shell/download command patterns: {len(shell)}")
    if urls:
        findings.append(f"embedded URLs: {len(urls)}")
    if ips:
        findings.append(f"embedded IP addresses: {len(ips)}")
    if apis:
        findings.append(f"suspicious APIs: {', '.join(apis)}")
    score = min(100, len(packers) * 25 + len(high) * 20 + len(wx) * 15 +
                len(shell) * 10 + min(len(urls), 5) * 4 + min(len(ips), 5) * 4 +
                len(apis) * 6 + (15 if overall_entropy >= 7.5 else 0))
    verdict = ("high suspicion" if score >= 50 else
               "moderate suspicion" if score >= 25 else
               "low suspicion" if score > 0 else "no indicators found")
    return {"urls": urls, "ip_addresses": ips,
            "emails": sorted(set(_EMAIL_RE.findall(blob))),
            "shell_command_patterns": shell, "packer_signatures": packers,
            "suspicious_apis": apis, "high_entropy_sections": high,
            "writable_executable_sections": wx,
            "findings": findings, "risk_score": score, "verdict": verdict}


# ---------------------------------------------------------------- top level
def triage_file(path: str | Path, min_string_len: int = 4,
                include_strings: bool = False) -> dict:
    p = Path(path)
    data = p.read_bytes()
    kind = detect_magic(data)
    elf = parse_elf(data) if kind.startswith("ELF") else None
    pe = parse_pe(data) if kind.startswith("PE") else None
    parsed = elf or pe or {}
    sections = parsed.get("sections", [])
    strings = extract_strings(data, min_string_len)
    imports_flat: list[str] = []
    if elf:
        imports_flat = elf.get("dynamic_symbols", [])
    if pe:
        imports_flat = [f for funcs in pe.get("imports", {}).values() for f in funcs]
    ent = entropy(data)
    report = {
        "file": str(p), "size_bytes": len(data), "magic": kind,
        "file_command": file_command(p), "hashes": hashes(data),
        "entropy": round(ent, 3),
        "string_count": len(strings),
        "elf": elf, "pe": pe,
        "external_tools": external_symbols(p, kind),
        "indicators": find_indicators(strings, sections, imports_flat, ent),
        "note": "Static triage only; the target was not executed. "
                "Heuristics indicate suspicion, not proof of malice.",
    }
    if include_strings:
        report["strings"] = strings
    return report


def render_markdown(r: dict) -> str:
    ind = r["indicators"]
    lines = [f"# Binary Triage: `{Path(r['file']).name}`", "",
             f"- **Type:** {r['magic']}" + (f" (`file`: {r['file_command']})" if r["file_command"] else ""),
             f"- **Size:** {r['size_bytes']} bytes",
             f"- **Entropy:** {r['entropy']} bits/byte",
             f"- **Strings:** {r['string_count']}",
             f"- **Risk score:** {ind['risk_score']}/100 — {ind['verdict']}", "",
             "## Hashes", ""]
    lines += [f"- `{k}`: `{v}`" for k, v in r["hashes"].items()]
    for key, title in (("elf", "ELF"), ("pe", "PE")):
        info = r.get(key)
        if info:
            lines += ["", f"## {title}", ""]
            for k, v in info.items():
                if k not in ("sections", "imports", "dynamic_symbols"):
                    lines.append(f"- **{k}:** {v}")
            if info.get("sections"):
                lines += ["", "| Section | Size | Entropy | W | X |",
                          "|---|---:|---:|---|---|"]
                for s in info["sections"]:
                    size = s.get("size", s.get("raw_size", 0))
                    lines.append(f"| {s['name'] or '(none)'} | {size} | {s['entropy']} "
                                 f"| {'yes' if s['writable'] else ''} "
                                 f"| {'yes' if s['executable'] else ''} |")
            if info.get("imports"):
                lines += ["", "### Imports", ""]
                for dll, funcs in info["imports"].items():
                    lines.append(f"- `{dll}`: {', '.join(funcs[:40])}"
                                 + (" …" if len(funcs) > 40 else ""))
            if info.get("dynamic_symbols"):
                lines += ["", "### Dynamic symbols", "",
                          ", ".join(f"`{s}`" for s in info["dynamic_symbols"][:80])]
    lines += ["", "## Suspicious indicators", ""]
    lines += [f"- {f}" for f in ind["findings"]] or ["- none"]
    for key in ("urls", "ip_addresses", "emails", "packer_signatures", "suspicious_apis"):
        if ind[key]:
            lines += ["", f"### {key.replace('_', ' ').title()}", ""]
            lines += [f"- `{v}`" for v in ind[key][:50]]
    lines += ["", f"> {r['note']}", ""]
    return "\n".join(lines)
