#!/usr/bin/env python3
"""
MicaNT-Drivers: Freestanding PE32+ Kernel Driver (.sys) Builder

Builds the canonical Milestone 21 ntoskrnl.exe import library from ddk/ntoskrnl.def
and compiles + links all 6 freestanding PE32+ IMAGE_SUBSYSTEM_NATIVE .sys sample
drivers with -Wall -Wextra -Wpedantic -Werror (0 warnings, 0 errors):
  - driver_template.sys (standalone)
  - null.sys            (ntoskrnl.exe IAT)
  - beep.sys            (ntoskrnl.exe IAT)
  - micadiag.sys        (ntoskrnl.exe IAT, 7/7 exports)
  - micacrypto.sys      (ntoskrnl.exe IAT + DriverUnload)
  - prismx.sys          (ntoskrnl.exe IAT + DriverUnload + prismx_rt.hpp)

Supports both:
  1. MinGW/LLVM cross-linking (clang++ -target x86_64-w64-mingw32 -fuse-ld=lld + llvm-dlltool)
  2. Windows MSVC-target LLVM linking (clang++ -target x86_64-pc-windows-msvc + lld-link + llvm-dlltool/lib)
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SAMPLES = [
    ("driver_template.cpp", "driver_template.sys", False, False),
    ("null_driver.cpp",     "null.sys",            True,  False),
    ("beep_driver.cpp",     "beep.sys",            True,  False),
    ("micadiag_driver.cpp", "micadiag.sys",        True,  False),
    ("crypto_driver.cpp",   "micacrypto.sys",      True,  False),
    ("prismx_driver.cpp",   "prismx.sys",          True,  True),
    ("ext4fs_driver.cpp",   "ext4fs.sys",          True,  False),
    ("fltmgr_driver.cpp",   "fltmgr.sys",          True,  False),
    ("tcpip_driver.cpp",    "tcpip.sys",           True,  False),
    ("win32k_driver.cpp",   "win32k.sys",          True,  False),
    ("storport_driver.cpp", "storport.sys",        True,  False),
    ("partmgr_driver.cpp",  "partmgr.sys",         True,  False),
    ("mountmgr_driver.cpp", "mountmgr.sys",        True,  False),
    ("ntfs_driver.cpp",     "ntfs.sys",            True,  False),
    ("hdaudio_driver.cpp",  "hdaudio.sys",         True,  False),
    ("xhci_driver.cpp",     "xhci.sys",            True,  False),
    ("usbhub_driver.cpp",   "usbhub.sys",          True,  False),
    ("etwdrv_driver.cpp",   "etwdrv.sys",          True,  False),
    ("ksecdd_driver.cpp",   "ksecdd.sys",          True,  False),
    ("ci_driver.cpp",       "ci.sys",              True,  False),
]


def find_tool(names: list[str], hint_dir: Path | None = None) -> str | None:
    search_dirs: list[Path] = []
    if hint_dir is not None:
        search_dirs.append(hint_dir)
    if os.name == "nt":
        llvm_default = Path(r"C:\Program Files\LLVM\bin")
        if llvm_default.is_dir():
            search_dirs.append(llvm_default)
    for d in search_dirs:
        for name in names:
            cand = d / (name + (".exe" if os.name == "nt" else ""))
            if cand.is_file():
                return str(cand)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def probe_mingw_mode(clangxx: str, include_dir: Path) -> bool:
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "probe.cpp"
        out = Path(td) / "probe.sys"
        src.write_text(
            '#include <cstdint>\n#include <cstddef>\n'
            'extern "C" int32_t DriverEntry(void*, const char*) noexcept { return 0; }\n',
            encoding="utf-8",
        )
        cmd = [
            clangxx,
            "-target", "x86_64-w64-mingw32",
            "-fuse-ld=lld",
            "-std=c++23",
            "-ffreestanding",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-mno-stack-arg-probe",
            "-nostdlib",
            "-Wl,-e,DriverEntry",
            "-Wl,--subsystem,native",
            "-Wl,--dynamicbase",
            "-O2",
            f"-I{include_dir}",
            str(src),
            "-o", str(out),
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return res.returncode == 0 and out.is_file()


def run_checked(cmd: list[str], label: str) -> None:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.returncode != 0:
        print(f"[ERROR] {label} failed (exit {res.returncode}): {' '.join(cmd)}", file=sys.stderr)
        sys.exit(res.returncode)


def build_mingw(clangxx: str, dlltool: str, repo_root: Path, out_dir: Path) -> None:
    include_dir = repo_root / "include"
    ntos_def = repo_root / "ddk" / "ntoskrnl.def"
    implib = out_dir / "libntoskrnl.a"

    run_checked(
        [dlltool, "-m", "i386:x86-64", "-d", str(ntos_def), "-l", str(implib)],
        "llvm-dlltool libntoskrnl.a",
    )

    for src_name, out_name, link_ntos, _ in SAMPLES:
        src_path = repo_root / "ddk" / "samples" / src_name
        out_path = out_dir / out_name
        cmd = [
            clangxx,
            "-target", "x86_64-w64-mingw32",
            "-fuse-ld=lld",
            "-std=c++23",
            "-ffreestanding",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-mno-stack-arg-probe",
            "-nostdlib",
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            "-Wl,-e,DriverEntry",
            "-Wl,--subsystem,native",
            "-Wl,--dynamicbase",
            "-O2",
            f"-I{include_dir}",
            str(src_path),
        ]
        if link_ntos:
            cmd.append(str(implib))
        cmd.extend(["-o", str(out_path)])
        run_checked(cmd, out_name)
        print(f"[PE32+ .sys] Built {out_name} ({out_path.stat().st_size:,} bytes) [mingw-lld]")


def build_msvc_lld(
    clangxx: str,
    lld_link: str,
    dlltool: str | None,
    lib_exe: str | None,
    repo_root: Path,
    out_dir: Path,
) -> None:
    include_dir = repo_root / "include"
    ntos_def = repo_root / "ddk" / "ntoskrnl.def"
    implib = out_dir / "ntoskrnl.lib"

    if dlltool:
        run_checked(
            [dlltool, "-m", "i386:x86-64", "-d", str(ntos_def), "-l", str(implib)],
            "llvm-dlltool ntoskrnl.lib",
        )
    elif lib_exe:
        run_checked(
            [lib_exe, "/NOLOGO", "/MACHINE:X64", f"/DEF:{ntos_def}", f"/OUT:{implib}"],
            "lib.exe ntoskrnl.lib",
        )
    else:
        print("[ERROR] Neither llvm-dlltool nor lib.exe found to build ntoskrnl.lib", file=sys.stderr)
        sys.exit(1)

    # Compile minimal _fltused symbol for MSVC COFF freestanding FP drivers (prismx.sys)
    fltused_src = out_dir / "_fltused_stub.c"
    fltused_obj = out_dir / "_fltused_stub.obj"
    fltused_src.write_text("int _fltused = 0;\n", encoding="utf-8")
    run_checked(
        [
            clangxx, "-x", "c", "-target", "x86_64-pc-windows-msvc",
            "-ffreestanding", "-O2", "-c", str(fltused_src), "-o", str(fltused_obj),
        ],
        "_fltused_stub.obj",
    )

    for src_name, out_name, link_ntos, needs_fp in SAMPLES:
        src_path = repo_root / "ddk" / "samples" / src_name
        obj_path = out_dir / (Path(src_name).stem + ".obj")
        out_path = out_dir / out_name

        compile_cmd = [
            clangxx,
            "-target", "x86_64-pc-windows-msvc",
            "-std=c++23",
            "-ffreestanding",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-mno-stack-arg-probe",
            "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            "-D_HAS_EXCEPTIONS=0",
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            "-O2",
            f"-I{include_dir}",
            "-c", str(src_path),
            "-o", str(obj_path),
        ]
        run_checked(compile_cmd, f"compile {src_name}")

        link_cmd = [
            lld_link,
            "/SUBSYSTEM:NATIVE",
            "/ENTRY:DriverEntry",
            "/NODEFAULTLIB",
            "/DYNAMICBASE",
            "/NXCOMPAT",
            "/MANIFEST:NO",
            f"/OUT:{out_path}",
            str(obj_path),
        ]
        if needs_fp:
            link_cmd.append(str(fltused_obj))
        if link_ntos:
            link_cmd.append(str(implib))
        run_checked(link_cmd, f"link {out_name}")
        print(f"[PE32+ .sys] Built {out_name} ({out_path.stat().st_size:,} bytes) [msvc-lld]")


def build_mingw_gcc(mingw_gxx: str, dlltool: str, repo_root: Path, out_dir: Path) -> None:
    include_dir = repo_root / "include"
    ntos_def = repo_root / "ddk" / "ntoskrnl.def"
    implib = out_dir / "libntoskrnl.a"

    run_checked(
        [dlltool, "-m", "i386:x86-64", "-d", str(ntos_def), "-l", str(implib)],
        "dlltool libntoskrnl.a",
    )

    for src_name, out_name, link_ntos, _ in SAMPLES:
        src_path = repo_root / "ddk" / "samples" / src_name
        out_path = out_dir / out_name
        cmd = [
            mingw_gxx,
            "-std=c++23",
            "-ffreestanding",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-mno-stack-arg-probe",
            "-nostdlib",
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            "-Wl,-e,DriverEntry",
            "-Wl,--subsystem,native",
            "-Wl,--dynamicbase",
            "-O2",
            f"-I{include_dir}",
            str(src_path),
        ]
        if link_ntos:
            cmd.append(str(implib))
        cmd.extend(["-o", str(out_path)])
        run_checked(cmd, out_name)
        print(f"[PE32+ .sys] Built {out_name} ({out_path.stat().st_size:,} bytes) [mingw-gcc]")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build freestanding PE32+ .sys sample drivers")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--clangxx", type=str, default=None)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    args.out_dir.mkdir(parents=True, exist_ok=True)

    clangxx = args.clangxx or find_tool(["clang++", "clang++-19", "clang++-18", "clang++-17"])
    hint_dir = Path(clangxx).resolve().parent if clangxx else None
    dlltool = find_tool(
        ["llvm-dlltool", "llvm-dlltool-19", "llvm-dlltool-18", "llvm-dlltool-17", "x86_64-w64-mingw32-dlltool"],
        hint_dir,
    )
    lld_link = find_tool(["lld-link", "lld-link-19", "lld-link-18", "lld-link-17"], hint_dir)
    lib_exe = find_tool(["lib"]) if os.name == "nt" else None
    mingw_gxx = find_tool(["x86_64-w64-mingw32-g++"])

    if clangxx and dlltool and probe_mingw_mode(clangxx, repo_root / "include"):
        build_mingw(clangxx, dlltool, repo_root, args.out_dir)
        return 0

    if mingw_gxx and dlltool:
        build_mingw_gcc(mingw_gxx, dlltool, repo_root, args.out_dir)
        return 0

    if clangxx and lld_link and (dlltool or lib_exe):
        build_msvc_lld(clangxx, lld_link, dlltool, lib_exe, repo_root, args.out_dir)
        return 0

    print(
        f"[ERROR] Unable to link PE32+ .sys drivers (clang++={clangxx}, mingw_gxx={mingw_gxx}, dlltool={dlltool}, lld-link={lld_link})",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
