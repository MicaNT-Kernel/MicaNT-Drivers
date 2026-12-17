#!/usr/bin/env python3
"""
MicaNT-Drivers: PE32+ Native Kernel Driver (.sys) Binary Verifier

Inspects compiled freestanding PE32+ .sys kernel drivers and verifies:
  1. Valid DOS header ('MZ') and PE signature ('PE\\0\\0')
  2. COFF Machine == IMAGE_FILE_MACHINE_AMD64 (0x8664)
  3. PE32+ Optional Header Magic == 0x20B
  4. Subsystem == IMAGE_SUBSYSTEM_NATIVE (1)
  5. IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040) set
  6. Non-zero AddressOfEntryPoint (DriverEntry)
  7. For IAT-bound drivers, authentic ntoskrnl.exe Import Directory entry
"""

import struct
import sys
from pathlib import Path

IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32PLUS_MAGIC = 0x20B
IMAGE_SUBSYSTEM_NATIVE = 1
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040


def rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    return None


def read_cstr(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end == -1:
        return ""
    return data[offset:end].decode("ascii", errors="replace")


def verify_sys(path: Path, expect_ntoskrnl_iat: bool) -> list[str]:
    errors: list[str] = []
    if not path.is_file():
        return [f"{path.name}: file not found"]

    data = path.read_bytes()
    if len(data) < 0x100:
        return [f"{path.name}: file too small ({len(data)} bytes)"]

    if data[:2] != b"MZ":
        return [f"{path.name}: missing MZ signature"]

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return [f"{path.name}: missing PE\\0\\0 signature"]

    machine, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        errors.append(f"{path.name}: unexpected machine 0x{machine:04X} (expected 0x8664)")

    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != PE32PLUS_MAGIC:
        errors.append(f"{path.name}: unexpected PE optional header magic 0x{magic:04X} (expected 0x20B)")
        return errors

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]

    if entry_rva == 0:
        errors.append(f"{path.name}: AddressOfEntryPoint is 0")
    if subsystem != IMAGE_SUBSYSTEM_NATIVE:
        errors.append(f"{path.name}: Subsystem is {subsystem} (expected {IMAGE_SUBSYSTEM_NATIVE} NATIVE)")
    if (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) == 0:
        errors.append(f"{path.name}: DYNAMIC_BASE flag (0x0040) not set")

    sections: list[tuple[int, int, int, int]] = []
    sec_off = opt_off + opt_hdr_size
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))

    imported_dlls: list[str] = []
    if num_rva_and_sizes > 1:
        imp_rva, imp_size = struct.unpack_from("<II", data, opt_off + 112 + 8)
        if imp_rva != 0 and imp_size > 0:
            imp_off = rva_to_offset(imp_rva, sections)
            if imp_off is None:
                errors.append(f"{path.name}: invalid import directory RVA 0x{imp_rva:X}")
            else:
                idx = 0
                while imp_off + (idx + 1) * 20 <= len(data):
                    ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, imp_off + idx * 20)
                    if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                        break
                    name_off = rva_to_offset(name_rva, sections)
                    if name_off is not None:
                        imported_dlls.append(read_cstr(data, name_off).lower())
                    idx += 1

    if expect_ntoskrnl_iat and "ntoskrnl.exe" not in imported_dlls:
        errors.append(f"{path.name}: missing ntoskrnl.exe PE32+ IAT import (found: {imported_dlls})")

    if not errors:
        iat_str = ", ".join(imported_dlls) if imported_dlls else "none (standalone)"
        print(
            f"[PASS] {path.name:<20} {len(data):>6} bytes | PE32+ AMD64 NATIVE | "
            f"EP=0x{entry_rva:04X} | IAT=[{iat_str}]"
        )
    return errors


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <sys-output-dir>", file=sys.stderr)
        return 2

    out_dir = Path(sys.argv[1])
    expected = [
        ("driver_template.sys", False),
        ("null.sys", True),
        ("beep.sys", True),
        ("micadiag.sys", True),
        ("micacrypto.sys", True),
        ("prismx.sys", True),
        ("ext4fs.sys", True),
        ("fltmgr.sys", True),
        ("tcpip.sys", True),
        ("win32k.sys", True),
        ("storport.sys", True),
        ("partmgr.sys", True),
        ("mountmgr.sys", True),
        ("ntfs.sys", True),
        ("hdaudio.sys", True),
        ("xhci.sys", True),
        ("usbhub.sys", True),
        ("etwdrv.sys", True),
        ("ksecdd.sys", True),
        ("ci.sys", True),
    ]

    all_errors: list[str] = []
    for name, need_iat in expected:
        all_errors.extend(verify_sys(out_dir / name, need_iat))

    if all_errors:
        for err in all_errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print(f"\nVerified {len(expected)}/{len(expected)} freestanding PE32+ .sys kernel drivers cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
