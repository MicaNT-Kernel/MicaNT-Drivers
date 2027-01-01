#!/usr/bin/env python3
"""
MicaNT-Drivers: Zero-Duplication & Zero-Drift Architecture Verifier

Enforces:
  1. Zero duplicate .hpp/.h headers or nested include/ trees inside drivers/
  2. Zero loose headers inside include/micant/ (strict canonical shared/, km/, um/ layout)
  3. All Milestone 21 canonical DDK, hardened bare-metal driver headers, and .sys samples exist
  4. Optional --micant-dir <repo>: verifies byte-for-byte SHA-256 identity (0 drift)
     against MicaNT's committed git HEAD across every synced header and DDK file.
"""

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

REQUIRED_CANONICAL_FILES = [
    "include/micant/shared/abi/ddk.hpp",
    "include/micant/shared/abi/net_stack.hpp",
    "include/micant/shared/abi/win32k_dwm.hpp",
    "include/micant/shared/abi/storage_stack.hpp",
    "include/micant/shared/abi/audio_usb.hpp",
    "include/micant/shared/abi/dbg_etw.hpp",
    "include/micant/shared/abi/cng_ci.hpp",
    "include/micant/shared/abi/apiset.hpp",
    "include/micant/shared/abi/wow64.hpp",
    "include/micant/shared/abi/threadpool.hpp",
    "include/micant/shared/abi/hal_full.hpp",
    "include/micant/shared/abi/fs_notify.hpp",
    "include/micant/shared/abi/net_ext.hpp",
    "include/micant/shared/abi/sysinfo_ext.hpp",
    "include/micant/shared/abi/scm_diag.hpp",
    "include/micant/shared/abi/proc_env.hpp",
    "include/micant/shared/abi/rpc_evtlog.hpp",
    "include/micant/shared/abi/sspi_ole.hpp",
    "include/micant/shared/abi/kernel_scale74.hpp",
    "include/micant/shared/abi/net_wts.hpp",
    "include/micant/shared/abi/pnp_power76.hpp",
    "include/micant/shared/abi/dns_trust77.hpp",
    "include/micant/shared/abi/com_runtime78.hpp",
    "include/micant/shared/abi/dwm_dxgi79.hpp",
    "include/micant/shared/abi/d3d_d2d80.hpp",
    "include/micant/shared/abi/d3d12_dwrite81.hpp",
    "include/micant/shared/abi/ktm_wnf_ksp82.hpp",
    "include/micant/shared/abi/ioring_vm_theme83.hpp",
    "include/micant/shared/abi/cfg_hid_authz_pdh84.hpp",
    "include/micant/shared/abi/wininet_avrt_imm_msimg85.hpp",
    "include/micant/shared/abi/cab_mpr_xinput_dsound86.hpp",
    "include/micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp",
    "include/micant/shared/abi/net_wlan_bth88.hpp",
    "include/micant/shared/abi/http_url_cred_scard89.hpp",
    "include/micant/shared/abi/ras_norm_cms_vhd90.hpp",
    "include/micant/shared/abi/gl_d3d9_di_img91.hpp",
    "include/micant/shared/abi/mf_msi_tapi_snmp92.hpp",
    "include/micant/shared/abi/d3dc_xml_flt_wfp93.hpp",
    "include/micant/shared/abi/xa2_ldap_odbc_wusb94.hpp",
    "include/micant/shared/abi/acm_glu_d3d10_clfs95.hpp",
    "include/micant/shared/abi/usp_vfw_ntds_lz96.hpp",
    "include/micant/shared/abi/rm_slc_sfc_sens97.hpp",
    "include/micant/shared/abi/ese_tdh_dxva_wic98.hpp",
    "include/micant/shared/abi/gdip_cui_t2e_frep99.hpp",
    "include/micant/shared/abi/oledlg_rt_mgmt_sr100.hpp",
    "include/micant/shared/abi/tbs_wsc_dav_csc101.hpp",
    "include/micant/shared/abi/ndev_lperf_odbcc_pt102.hpp",
    "include/micant/shared/abi/dmo_dd_dc_dci103.hpp",
    "include/micant/shared/abi/hlink_icm_txf_gp104.hpp",
    "include/micant/shared/abi/avicap_shf_url_ras105.hpp",
    "include/micant/shared/abi/scard_mq_qos_ndf106.hpp",
    "include/micant/shared/abi/acl_ads_clus_tc107.hpp",
    "include/micant/shared/abi/ws_cps_wsk_mfrw108.hpp",
    "include/micant/shared/abi/wds_evr_p2p_sch109.hpp",
    "include/micant/shared/abi/mf_lan_sti_sam110.hpp",
    "include/micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp",
    "include/micant/shared/abi/ks_dbg_avi_rns112.hpp",
    "include/micant/shared/abi/rtm_pat_mapi_xi9_113.hpp",
    "include/micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp",
    "include/micant/shared/abi/mi_uia_di_qtz115.hpp",
    "include/micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp",
    "include/micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp",
    "include/micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp",
    "include/micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp",
    "include/micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp",
    "include/micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp",
    "include/micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp",
    "include/micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp",
    "include/micant/shared/abi/dx940_whve_drm_dism124.hpp",
    "include/micant/shared/abi/dx939_wsl_xapo_x3d125.hpp",
    "include/micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp",
    "include/micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp",
    "include/micant/shared/abi/uefi_hardening128.hpp",
    "include/micant/shared/abi/hal_hardening129.hpp",
    "include/micant/shared/abi/cpusec_hardening130.hpp",
    "include/micant/shared/abi/uefi_closure131.hpp",
    "include/micant/shared/abi/hal_closure132.hpp",
    "include/micant/shared/abi/cpusec_closure133.hpp",
    "include/micant/shared/abi/sched_closure134.hpp",
    "include/micant/shared/abi/mm_closure135.hpp",
    "include/micant/shared/abi/ob_srm_closure136.hpp",
    "include/micant/shared/abi/io_fs_closure137.hpp",
    "include/micant/shared/abi/mm_hotpath138.hpp",
    "include/micant/shared/abi/io_hotpath139.hpp",
    "include/micant/shared/abi/ob_hotpath140.hpp",
    "include/micant/shared/abi/sched_hotpath141.hpp",
    "include/micant/shared/abi/cpusec_hotpath142.hpp",
    "include/micant/shared/prismx_rt.hpp",
    "include/micant/shared/ntdef.hpp",
    "include/micant/shared/ntstatus.hpp",
    "include/micant/km/drivers/storage/nvme_baremetal.hpp",
    "include/micant/km/drivers/storage/ahci_baremetal.hpp",
    "include/micant/km/drivers/storage/storage_stack_baremetal.hpp",
    "include/micant/km/drivers/net/e1000_baremetal.hpp",
    "include/micant/km/drivers/net/ndis_afd_baremetal.hpp",
    "include/micant/km/drivers/usb/xhci_baremetal.hpp",
    "include/micant/km/drivers/audio/ac97_baremetal.hpp",
    "include/micant/km/drivers/audio/hdaudio_baremetal.hpp",
    "include/micant/km/drivers/fs/ntfs_baremetal.hpp",
    "ddk/ntoskrnl.def",
    "ddk/samples/driver_template.cpp",
    "ddk/samples/null_driver.cpp",
    "ddk/samples/beep_driver.cpp",
    "ddk/samples/micadiag_driver.cpp",
    "ddk/samples/crypto_driver.cpp",
    "ddk/samples/prismx_driver.cpp",
    "ddk/samples/ext4fs_driver.cpp",
    "ddk/samples/fltmgr_driver.cpp",
    "ddk/samples/tcpip_driver.cpp",
    "ddk/samples/win32k_driver.cpp",
    "ddk/samples/storport_driver.cpp",
    "ddk/samples/partmgr_driver.cpp",
    "ddk/samples/mountmgr_driver.cpp",
    "ddk/samples/ntfs_driver.cpp",
    "ddk/samples/hdaudio_driver.cpp",
    "ddk/samples/xhci_driver.cpp",
    "ddk/samples/usbhub_driver.cpp",
    "ddk/samples/etwdrv_driver.cpp",
    "ddk/samples/ksecdd_driver.cpp",
    "ddk/samples/ci_driver.cpp",
]

DDK_UPSTREAM_MAP = {
    "ddk/ntoskrnl.def": "tools/drivers/ntoskrnl.def",
    "ddk/samples/driver_template.cpp": "tools/drivers/driver_template.cpp",
    "ddk/samples/null_driver.cpp": "tools/drivers/null_driver.cpp",
    "ddk/samples/beep_driver.cpp": "tools/drivers/beep_driver.cpp",
    "ddk/samples/micadiag_driver.cpp": "tools/drivers/micadiag_driver.cpp",
    "ddk/samples/crypto_driver.cpp": "tools/drivers/crypto_driver.cpp",
    "ddk/samples/prismx_driver.cpp": "tools/drivers/prismx_driver.cpp",
    "ddk/samples/ext4fs_driver.cpp": "tools/drivers/ext4fs_driver.cpp",
    "ddk/samples/fltmgr_driver.cpp": "tools/drivers/fltmgr_driver.cpp",
    "ddk/samples/tcpip_driver.cpp": "tools/drivers/tcpip_driver.cpp",
    "ddk/samples/win32k_driver.cpp": "tools/drivers/win32k_driver.cpp",
    "ddk/samples/storport_driver.cpp": "tools/drivers/storport_driver.cpp",
    "ddk/samples/partmgr_driver.cpp": "tools/drivers/partmgr_driver.cpp",
    "ddk/samples/mountmgr_driver.cpp": "tools/drivers/mountmgr_driver.cpp",
    "ddk/samples/ntfs_driver.cpp": "tools/drivers/ntfs_driver.cpp",
    "ddk/samples/hdaudio_driver.cpp": "tools/drivers/hdaudio_driver.cpp",
    "ddk/samples/xhci_driver.cpp": "tools/drivers/xhci_driver.cpp",
    "ddk/samples/usbhub_driver.cpp": "tools/drivers/usbhub_driver.cpp",
    "ddk/samples/etwdrv_driver.cpp": "tools/drivers/etwdrv_driver.cpp",
    "ddk/samples/ksecdd_driver.cpp": "tools/drivers/ksecdd_driver.cpp",
    "ddk/samples/ci_driver.cpp": "tools/drivers/ci_driver.cpp",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify MicaNT-Drivers zero-duplication and zero-drift invariants")
    parser.add_argument("--micant-dir", type=Path, default=None, help="Optional path to canonical MicaNT repo for SHA-256 comparison against HEAD")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    errors: list[str] = []

    # 1. Verify zero duplicate headers or nested include/ dirs in drivers/
    drivers_dir = repo_root / "drivers"
    for hpp in sorted(drivers_dir.rglob("*.hpp")):
        errors.append(f"Duplicate driver header found under drivers/: {hpp.relative_to(repo_root)}")
    for h in sorted(drivers_dir.rglob("*.h")):
        errors.append(f"Duplicate driver header found under drivers/: {h.relative_to(repo_root)}")
    for sub_inc in sorted(drivers_dir.glob("*/include")):
        errors.append(f"Stale nested include/ directory found: {sub_inc.relative_to(repo_root)}")

    # 2. Verify zero loose headers inside include/micant/
    inc_micant = repo_root / "include" / "micant"
    allowed_top = {"shared", "km", "um", "ucrt", "shell"}
    for entry in sorted(inc_micant.iterdir()):
        if entry.is_file():
            errors.append(f"Loose file in include/micant/: {entry.name}")
        elif entry.is_dir() and entry.name not in allowed_top:
            errors.append(f"Non-canonical directory in include/micant/: {entry.name}/")

    # 3. Verify required Milestone 21 files exist
    for rel in REQUIRED_CANONICAL_FILES:
        if not (repo_root / rel).is_file():
            errors.append(f"Missing required canonical Milestone 21 file: {rel}")

    # 4. Optional zero-drift check against MicaNT HEAD
    checked_upstream = 0
    if args.micant_dir is not None and (args.micant_dir / ".git").exists():
        head_sha = subprocess.check_output(
            ["git", "-C", str(args.micant_dir), "rev-parse", "--short", "HEAD"], text=True
        ).strip()
        for hdr in sorted(inc_micant.rglob("*.hpp")):
            rel = hdr.relative_to(repo_root).as_posix()
            local_hash = sha256_bytes(hdr.read_bytes())
            try:
                upstream_bytes = subprocess.check_output(
                    ["git", "-C", str(args.micant_dir), "show", f"HEAD:{rel}"]
                )
            except subprocess.CalledProcessError:
                errors.append(f"Header not found in MicaNT HEAD ({head_sha}): {rel}")
                continue
            if local_hash != sha256_bytes(upstream_bytes):
                errors.append(f"Header drift detected vs MicaNT HEAD ({head_sha}): {rel}")
            checked_upstream += 1

        for local_rel, upstream_rel in DDK_UPSTREAM_MAP.items():
            local_bytes = (repo_root / local_rel).read_bytes()
            upstream_bytes = subprocess.check_output(
                ["git", "-C", str(args.micant_dir), "show", f"HEAD:{upstream_rel}"]
            )
            if sha256_bytes(local_bytes) != sha256_bytes(upstream_bytes):
                errors.append(f"DDK file drift detected vs MicaNT HEAD ({head_sha}): {local_rel}")
            checked_upstream += 1

    if errors:
        print("[FAIL] Zero-drift architecture audit failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    hdr_count = sum(1 for _ in inc_micant.rglob("*.hpp"))
    print(f"[PASS] Zero duplicate headers in drivers/, 0 loose headers in include/micant/ ({hdr_count} canonical headers).")
    if checked_upstream > 0:
        print(f"[PASS] Verified 0-byte SHA-256 drift across all {checked_upstream} synced headers & DDK files against MicaNT HEAD.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
