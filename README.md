# MicaNT-Drivers

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-purple.svg)](https://en.cppreference.com/w/cpp/23)
[![MicaNT ABI](https://img.shields.io/badge/MicaNT%20DDK-Milestone%2021-blue.svg)](ddk/README.md)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Bare--Metal%20x86__64-green.svg)](https://github.com/MicaNT-Kernel)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero%20(100%25%20Offline)-brightgreen.svg)](https://github.com/MicaNT-Kernel)

**Clean-room, modern ISO C++23 NT-compatible hardware, bare-metal, bus, and accelerator drivers & freestanding PE32+ `.sys` DDK.**  
*Single-source-of-truth canonical headers synchronized with zero drift against [MicaNT](https://github.com/MicaNT-Kernel/MicaNT) Milestone 21.*

</div>

---

## 1. Overview & Sovereign Architecture

**MicaNT-Drivers** provides the canonical, standalone driver SDK, hardened Milestone 21 bare-metal Ring-0 drivers, freestanding PE32+ `.sys` DDK, and 26 decoupled sovereign driver verification packages from the [MicaNT operating system executive](https://github.com/MicaNT-Kernel/MicaNT).

Every driver adheres strictly to:
- **Zero Header Drift & Zero Duplication:** Every header lives once under the canonical NT hierarchy `include/micant/{shared,km,um}/...`, verified byte-for-byte against `MicaNT` Milestone 21 with automated zero-drift checks (`scripts/check_zero_drift.py` & `scripts/clean_room_sentinel.js`).
- **Clean-Room Provenance:** Authored 100% offline from public processor manuals, PCI-SIG, USB-IF, ACPI, IEEE standards, and `microsoft/win32metadata`.
- **Freestanding Ring-0 Parity:** Hardened bare-metal drivers and `.sys` DDK samples compile cleanly under `-ffreestanding -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Werror` with **0 warnings and 0 errors**.
- **Zero Telemetry:** 100% offline execution with deterministic ABI layouts.

---

## 2. Hardened Milestone 21 Bare-Metal Drivers & PE32+ `.sys` DDK

| Subsystem | Canonical Header / Artifact | Architecture & Capabilities |
| :--- | :--- | :--- |
| **Canonical PE32+ `.sys` DDK ABI** | [`include/micant/shared/abi/ddk.hpp`](include/micant/shared/abi/ddk.hpp) & [`ddk/ntoskrnl.def`](ddk/ntoskrnl.def) | Zero-STL `MicaDriverObject`, `MicaDeviceObject`, `MicaIrp`, IOCTLs, `MicaSystemModuleSnapshot`, 9-export `ntoskrnl.exe` IAT |
| **NVMe 1.4 PCIe MSI-X DMA** | [`include/micant/km/drivers/storage/nvme_baremetal.hpp`](include/micant/km/drivers/storage/nvme_baremetal.hpp) | PCIe Class `01:08:02` scan, 64-entry ASQ/ACQ, PRP1/PRP2 DMA, PCIe MSI-X IRQ `0x42` |
| **Intel AHCI 1.3.1 SATA DMA** | [`include/micant/km/drivers/storage/ahci_baremetal.hpp`](include/micant/km/drivers/storage/ahci_baremetal.hpp) | BAR5 ABAR MMIO, IRQ-safe SMP spinlock, 48-bit LBA `READ_DMA_EXT`/`WRITE_DMA_EXT`, PRDT multi-sector DMA |
| **Intel PRO/1000 e1000 + TCP/IP** | [`include/micant/km/drivers/net/e1000_baremetal.hpp`](include/micant/km/drivers/net/e1000_baremetal.hpp) | 32-entry RX/TX DMA rings, ARP, IPv4, ICMP, UDP/DHCP/DNS, RFC 793 client & server TCP |
| **Intel xHCI USB 3.0 + HID** | [`include/micant/km/drivers/usb/xhci_baremetal.hpp`](include/micant/km/drivers/usb/xhci_baremetal.hpp) | USBLEGSUP handoff, DCBAA, Command/Event TRB rings, HID keyboard polling |
| **Intel ICH AC'97 DMA Audio** | [`include/micant/km/drivers/audio/ac97_baremetal.hpp`](include/micant/km/drivers/audio/ac97_baremetal.hpp) | BAR0 NAMBAR / BAR1 NABMBAR, 32-entry BDL, 48 kHz 16-bit stereo PCM DMA |
| **On-Disk NTFS 3.1 Driver** | [`include/micant/km/drivers/fs/ntfs_baremetal.hpp`](include/micant/km/drivers/fs/ntfs_baremetal.hpp) | GPT/MBR, NTFS BPB, USA fixup, MFT runlists, `$INDEX_ROOT`/`INDX`, chunked non-resident reads |
| **PE32+ `.sys` Sample Drivers** | [`ddk/samples/`](ddk/README.md) | `driver_template.sys`, `null.sys`, `beep.sys`, `micadiag.sys`, `micacrypto.sys`, `prismx.sys`, `ext4fs.sys` |

---

## 3. Sovereign Driver Catalog (26 Decoupled Packages)

| Driver / Folder | Sovereign Codename | Driver Binary | Canonical Header |
| :--- | :--- | :--- | :--- |
| [**`acpi`**](drivers/acpi) | **TitanACPI / AegisACPI** | `acpi.sys` | `include/micant/km/hal/acpi.hpp` |
| [**`amx`**](drivers/amx) | **TitanMatrix / NexusAMX** | `intel_amx.sys` | `include/micant/km/drivers/compute/amx.hpp` |
| [**`bluetooth`**](drivers/bluetooth) | **TitanBTH / NexusBTH** | `bthport.sys` | `include/micant/km/drivers/input/bthport.hpp` |
| [**`bypassio`**](drivers/bypassio) | **TitanBypassIO / NexusBypassIO** | `bypassio.sys` | `include/micant/km/drivers/storage/bypassio.hpp` |
| [**`cet`**](drivers/cet) | **TitanCET / AegisCET** | `kshadowstack.sys` | `include/micant/km/drivers/security/cet.hpp` |
| [**`cxl`**](drivers/cxl) | **TitanCXL / NexusCXL** | `cxlhost.sys` | `include/micant/km/drivers/bus/cxl.hpp` |
| [**`dsa`**](drivers/dsa) | **TitanDSA / NexusDSA** | `intel_dsa.sys` | `include/micant/km/drivers/compute/dsa.hpp` |
| [**`graphics`**](drivers/graphics) | **TitanWDDM / NexusWDDM** | `dxgkrnl.sys` | `include/micant/km/drivers/video/wddm.hpp` |
| [**`hdaudio`**](drivers/hdaudio) | **TitanHDA / NexusHDA** | `hdaudio.sys` | `include/micant/km/drivers/audio/hdaudio.hpp` |
| [**`hfi`**](drivers/hfi) | **TitanDirector / AegisScheduler** | `intel_hfi.sys` | `include/micant/km/drivers/compute/hfi.hpp` |
| [**`iommu`**](drivers/iommu) | **TitanIOMMU / AegisIOMMU** | `dmar.sys` | `include/micant/km/hal/iommu.hpp` |
| [**`ndis`**](drivers/ndis) | **TitanNDIS / RazzleNet** | `ndis.sys` | `include/micant/km/drivers/net/ndis.hpp` |
| [**`npu`**](drivers/npu) | **TitanNPU / NexusNPU** | `mcdm.sys` | `include/micant/km/drivers/compute/npu.hpp` |
| [**`nvme`**](drivers/nvme) | **TitanNVMe / TitanFlash** | `stornvme.sys` | `include/micant/km/drivers/storage/nvme.hpp` |
| [**`pci`**](drivers/pci) | **TitanPCI / NexusPCI** | `pci.sys` | `include/micant/km/hal/pci.hpp` |
| [**`pluton`**](drivers/pluton) | **TitanPluton / AegisPluton** | `pluton.sys` | `include/micant/km/drivers/security/pluton.hpp` |
| [**`pmem`**](drivers/pmem) | **TitanPMEM / NexusPMEM** | `pmem.sys` | `include/micant/km/drivers/storage/pmem.hpp` |
| [**`qat`**](drivers/qat) | **TitanQAT / NexusQAT** | `intel_qat.sys` | `include/micant/km/drivers/compute/qat.hpp` |
| [**`rdma`**](drivers/rdma) | **TitanRDMA / NexusSMB** | `ndisrdma.sys` | `include/micant/km/drivers/net/rdma.hpp` |
| [**`sriov`**](drivers/sriov) | **TitanSRIOV / NexusSVA** | `pci_sriov.sys` | `include/micant/km/drivers/bus/sriov.hpp` |
| [**`tee`**](drivers/tee) | **TitanTEE / AegisTEE** | `virtenclave.sys` | `include/micant/km/drivers/security/tee.hpp` |
| [**`ucsi`**](drivers/ucsi) | **TitanUCSI / NexusUCSI** | `ucsi.sys` | `include/micant/km/drivers/usb/ucsi.hpp` |
| [**`usb`**](drivers/usb) | **TitanUSB / NexusUSB** | `usbxhci.sys` | `include/micant/km/drivers/usb/usb.hpp` |
| [**`usb4`**](drivers/usb4) | **TitanUSB4 / NexusUSB4** | `usb4host.sys` | `include/micant/km/drivers/usb/usb4.hpp` |
| [**`wdf`**](drivers/wdf) | **TitanWDF / AegisWDF** | `Wdf01000.sys` | `include/micant/km/executive/wdf.hpp` |
| [**`wifi`**](drivers/wifi) | **TitanWiFi / NexusWiFi** | `wdiwifi.sys` | `include/micant/km/drivers/net/wdiwifi.hpp` |

---

## 4. Directory Layout

```
MicaNT-Drivers/
├── .github/workflows/ci.yml              # CI: Clean-Room Sentinel + Windows Clang + Ubuntu GCC
├── CMakeLists.txt                        # Self-contained C++23 build, freestanding & PE32+ .sys verifier
├── ddk/
│   ├── ntoskrnl.def                      # Canonical 7-export PE32+ ntoskrnl.exe import table
│   ├── README.md                         # PE32+ .sys DDK documentation
│   └── samples/                          # 6 freestanding PE32+ .sys sample drivers
├── include/micant/                       # Canonical single-source-of-truth headers (0 drift vs MicaNT)
│   ├── shared/                           # Canonical ABI (ddk.hpp), prismx_rt.hpp, ntdef/ntstatus
│   ├── km/                               # Hardened bare-metal drivers, HAL, executive & WDK classes
│   └── um/                               # Minimal executive-referenced support headers
├── drivers/<name>/                       # 26 decoupled INF + CMake + standalone test packages
├── scripts/
│   ├── build_sys_samples.py              # Cross-platform PE32+ .sys builder (MinGW-LLD & MSVC-LLD)
│   ├── check_zero_drift.py               # Zero-duplication & zero-drift SHA-256 verifier
│   ├── clean_room_sentinel.js            # Clean-Room Sentinel & NT Directory Architecture audit
│   └── verify_sys_pe.py                  # PE32+ AMD64 IMAGE_SUBSYSTEM_NATIVE & IAT validator
└── tests/
    ├── test_all_drivers.cpp              # Combined 26-subsystem master test runner
    ├── test_ddk_abi.cpp                  # Milestone 21 DDK ABI & bare-metal hardware structure suite
    └── test_freestanding_headers.cpp     # Strict -ffreestanding -fno-exceptions -fno-rtti verifier
```

---

## 5. Building & Testing

### Full Build, Freestanding Verification & PE32+ `.sys` Suite
```bash
# Configure with CMake + Ninja + Clang (or GCC on Linux)
cmake -B build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release

# Build all 26 standalone drivers, Milestone 21 DDK tests, freestanding checks & 6 PE32+ .sys binaries
cmake --build build

# Execute all 30 CTest verification suites
ctest --test-dir build --output-on-failure

# Run Clean-Room Sentinel & Zero-Drift Architecture checks
node scripts/clean_room_sentinel.js --local
python3 scripts/check_zero_drift.py
```

### Building an Individual Driver Package
```bash
cd drivers/nvme
cmake -B build -G Ninja -DCMAKE_CXX_COMPILER=clang++
cmake --build build
./build/test_nvme
```

---

## 6. Legal & Clean-Room Provenance

MicaNT-Drivers is an independent clean-room engineering effort created strictly for software and hardware interoperability under *Google LLC v. Oracle America, Inc.* (593 U.S. 1, 2021). All trademarks belong to their respective holders and are used solely for nominative compatibility identification.

---

## 7. License

Licensed under the **MIT License**. Copyright (c) 2026 MicaNT Clean-Room Foundation.
