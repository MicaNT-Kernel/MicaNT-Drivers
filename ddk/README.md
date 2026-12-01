# MicaNT Freestanding PE32+ Kernel Driver DDK (`ddk/`)

Canonical Milestone 21 Driver Development Kit synchronized with `MicaNT` (`include/micant/shared/abi/ddk.hpp` and `tools/drivers/ntoskrnl.def`).

## 1. Canonical Ring-0 ABI & Kernel Import Library

- **ABI Header:** [`include/micant/shared/abi/ddk.hpp`](../include/micant/shared/abi/ddk.hpp)
  - Zero host STL dependencies (`-ffreestanding -fno-exceptions -fno-rtti`)
  - Canonical `MicaDriverObject`, `MicaDeviceObject`, `MicaIrp`, `MicaIoStackLocation`, `MicaIoStatusBlock`
  - IOCTL contract: `MICA_IOCTL_BEEP_SET`, `MICA_IOCTL_DIAG_PING`, `MICA_IOCTL_CRYPTO_HASH`, `MICA_IOCTL_PRISMX_RENDER3D`
  - Live `MicaSystemModuleSnapshot` telemetry (SMEP/SMAP masks, W^X pages, NVMe MSI-X IRQ vector/counters, runtime driver unload PFN reclamation & TLB shootdowns)
- **Kernel Export Table:** [`ddk/ntoskrnl.def`](ntoskrnl.def) (9 canonical Ring-0 exports)
  - `DbgPrint`
  - `IoCreateDevice`
  - `IoCompleteRequest`
  - `ExAllocatePoolWithTag`
  - `ExFreePool`
  - `KeQuerySystemTime`
  - `MmGetPhysicalAddress`
  - `IoReadDiskSectors`
  - `IoGetDiskGeometry`

## 2. Freestanding PE32+ `.sys` Sample Drivers

| Sample Source | Output Binary | ntoskrnl.exe IAT | Capabilities |
| :--- | :--- | :--- | :--- |
| [`samples/driver_template.cpp`](samples/driver_template.cpp) | `driver_template.sys` | Standalone | Minimal `DriverEntry` template returning `STATUS_SUCCESS` |
| [`samples/null_driver.cpp`](samples/null_driver.cpp) | `null.sys` | Yes | Registers `\Device\Null`, handles `CREATE`/`CLOSE`/`READ`/`WRITE` |
| [`samples/beep_driver.cpp`](samples/beep_driver.cpp) | `beep.sys` | Yes | Registers `\Device\Beep`, handles `MICA_IOCTL_BEEP_SET` |
| [`samples/micadiag_driver.cpp`](samples/micadiag_driver.cpp) | `micadiag.sys` | Yes | Registers `\Device\MicaDiag`, exercises core `ntoskrnl.exe` IAT |
| [`samples/crypto_driver.cpp`](samples/crypto_driver.cpp) | `micacrypto.sys` | Yes + Unload | Runtime-loadable FNV-1a64 + CRC32 digest driver (`NtLoadDriver`/`NtUnloadDriver`) |
| [`samples/prismx_driver.cpp`](samples/prismx_driver.cpp) | `prismx.sys` | Yes + Unload | Freestanding Ring-0 PrismX 3D Blinn-Phong Z-buffered rasterizer (`prismx_rt.hpp`) |
| [`samples/ext4fs_driver.cpp`](samples/ext4fs_driver.cpp) | `ext4fs.sys` | Yes + Unload | Runtime-loadable Ring-0 Ext4 filesystem driver (`\Device\Ext4Vol`, CRC32C superblock & extent trees) |

## 3. Hardened Milestone 21 Bare-Metal Kernel Drivers

All six freestanding bare-metal hardware drivers are synchronized with zero drift in `include/micant/km/drivers/`:

- **NVMe 1.4 PCIe Bus-Master DMA + MSI-X IRQ 0x42:** [`include/micant/km/drivers/storage/nvme_baremetal.hpp`](../include/micant/km/drivers/storage/nvme_baremetal.hpp)
- **Intel AHCI 1.3.1 SATA Bus-Master DMA:** [`include/micant/km/drivers/storage/ahci_baremetal.hpp`](../include/micant/km/drivers/storage/ahci_baremetal.hpp)
- **Intel PRO/1000 e1000 PCIe DMA + RFC TCP/IP:** [`include/micant/km/drivers/net/e1000_baremetal.hpp`](../include/micant/km/drivers/net/e1000_baremetal.hpp)
- **Intel xHCI USB 3.0 + HID Keyboard:** [`include/micant/km/drivers/usb/xhci_baremetal.hpp`](../include/micant/km/drivers/usb/xhci_baremetal.hpp)
- **Intel ICH AC'97 PCIe DMA PCM Audio:** [`include/micant/km/drivers/audio/ac97_baremetal.hpp`](../include/micant/km/drivers/audio/ac97_baremetal.hpp)
- **On-Disk NTFS 3.1 Freestanding Driver:** [`include/micant/km/drivers/fs/ntfs_baremetal.hpp`](../include/micant/km/drivers/fs/ntfs_baremetal.hpp)

## 4. Building Freestanding PE32+ `.sys` Drivers

CMake automatically builds `libntoskrnl.a` (via `llvm-dlltool`), links all 6 PE32+ `IMAGE_SUBSYSTEM_NATIVE` `.sys` binaries into `build/sys/`, and verifies them with [`scripts/verify_sys_pe.py`](../scripts/verify_sys_pe.py):

```bash
cmake -B build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```
