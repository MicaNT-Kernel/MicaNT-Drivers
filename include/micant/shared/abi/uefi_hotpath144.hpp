// ============================================================================
// MicaNT: Milestone 144 — Pillar 1 (UEFI Boot & Firmware)
//         True 100% Live Hot-Path Shared ABI
// (include/micant/shared/abi/uefi_hotpath144.hpp)
//
// Description:
//   Canonical BOOTX64.EFI <-> Ring-0 <-> Ring-3 <-> WDK Driver shared ABI:
//     - Persistent UEFI SPI PFlash NVRAM across real QEMU cold power-cycle
//       (OVMF_VARS.fd pflash unit 1: MicaBootEpoch 1 -> 2, Ring-3 runtime
//       SetVariable MicaNvramCookie144 persisted across cold reboot, and
//       one-shot MicaBcdNextEntry144 multi-entry BCD selection!)
//     - Real BOOTX64.EFI cold-boot S4 Resume directly off NVMe NTFS 3.1
//       C:\hiberfil.sys via EFI_BLOCK_IO_PROTOCOL (MFT scan + USA fixup +
//       non-resident runlist read + IEEE CRC32 & SHA-256 verification +
//       on-disk 'hibr' -> 'wake' transition handed to ntoskrnl.exe -> 'rstr'!)
//     - +8 Unique UEFI/HAL/PoFx WDK Exports (776 -> 784) + micadiag.sys Audit
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

inline constexpr uint32_t MICA_M144_UEFIHP_MAGIC            = 0x3434314Du;           // 'M144'
inline constexpr uint32_t MICA_M144_UEFIHP_VERSION          = 1u;
inline constexpr uint64_t MICA_UEFI_HANDOVER144_MAGIC       = 0x5545464931343430ULL; // "UEFI1440"
inline constexpr uint32_t MICA_IOCTL_DIAG_M144_UEFIHP_AUDIT = 0x00220208u;

inline constexpr uint64_t MICA_M144_DEFAULT_NVRAM_COOKIE    = 0x4D49434131343455ULL; // "MICA144U"
inline constexpr uint32_t MICA_PO_MEM_IMG_SHA256_OFFSET     = 100u;

#pragma pack(push, 1)

struct MicaUefiHandover144 {
    uint64_t magic;                 // MICA_UEFI_HANDOVER144_MAGIC
    uint32_t version;               // 1
    uint32_t nvramEpochReadOk;
    uint32_t nvramEpochWriteOk;
    uint32_t bootEpoch;             // Monotonic SPI-flash NVRAM boot epoch (1 on Boot 1, 2 on Boot 2!)
    uint32_t nvramCookieFound;      // 1 if Ring-3's MicaNvramCookie144 survived cold reboot
    uint32_t bcdNextEntryFound;     // 1 if one-shot MicaBcdNextEntry144 was observed & consumed
    uint32_t bcdNextEntryValue;     // Selected BCD entry index (0..2)
    uint32_t bootNextObserved;      // Standard UEFI Global BootNext value if present
    uint64_t nvramCookieVal;        // Exact 64-bit cookie read back from SPI-flash NVRAM
    uint32_t s4NtfsPartitionFound;  // 1 if BOOTX64.EFI located live NVMe NTFS 3.1 partition via BlockIo
    uint32_t s4HiberFileFound;      // 1 if BOOTX64.EFI located \hiberfil.sys MFT entry on NVMe NTFS 3.1
    uint32_t s4ColdResumed;         // 1 if BOOTX64.EFI verified 'hibr' + CRC32 + SHA-256 on cold boot!
    uint32_t s4WakeWritten;         // 1 if BOOTX64.EFI transitioned on-disk 'hibr' -> 'wake' via BlockIo!
    uint32_t s4HeaderCrc32;         // Verified IEEE CRC32 of PO_MEMORY_IMAGE
    uint32_t reserved0;
    uint64_t s4DiskLba;             // Exact NVMe NTFS LBA of \hiberfil.sys page 0
    uint64_t s4PayloadShaPrefix;    // First 64 bits of SHA-256(pages 1..3) verified in BOOTX64.EFI
};
static_assert(sizeof(MicaUefiHandover144) == 88u, "MicaUefiHandover144 ABI size");

struct MicaUefiArmColdReboot144Req {
    uint64_t cookieVal;             // Input: 64-bit cookie to persist in SPI-flash UEFI NVRAM
    uint32_t bcdNextEntry;          // Input: BCD entry index (0..2) to persist as one-shot override
    uint32_t writePersistentHiber;  // Input: 1 = write persistent C:\hiberfil.sys ('hibr') for next cold boot
    uint32_t nvramCookieSetOk;      // Output
    uint32_t nvramBcdNextSetOk;     // Output
    uint32_t hiberImagePersistedOk; // Output
    uint32_t hiberImageCrc32;       // Output
    uint32_t nvramSetStatusLo;      // Output
    uint32_t reserved0;
    uint64_t hiberPayloadShaPrefix; // Output
};
static_assert(sizeof(MicaUefiArmColdReboot144Req) == 48u, "MicaUefiArmColdReboot144Req ABI size");

struct MicaUefiHotPath144Telemetry {
    uint32_t magic;
    uint32_t version;
    uint32_t handoverValid;
    uint32_t bootEpoch;
    uint32_t nvramEpochWriteOk;
    uint32_t nvramCookieFound;
    uint32_t bcdNextEntryFound;
    uint32_t bcdNextEntryValue;
    uint32_t bootNextObserved;
    uint32_t s4NtfsPartitionFound;
    uint32_t s4BootColdResumed;
    uint32_t s4BootWakeWritten;
    uint32_t s4BootHeaderCrc32;
    uint32_t s4KernelWakeObserved;
    uint32_t s4KernelRstrCompleted;
    uint32_t s4KernelCleanedUp;
    uint32_t s4KernelCrcMatched;
    uint32_t s4KernelShaMatched;
    uint32_t s4KernelLastSig;
    uint32_t wdkExportCount;
    uint64_t nvramCookieVal;
    uint64_t s4BootDiskLba;
    uint64_t s4BootPayloadShaPrefix;
    uint32_t apQueryCalls;
    uint32_t wdk784Calls;
};
static_assert(sizeof(MicaUefiHotPath144Telemetry) == 112u, "MicaUefiHotPath144Telemetry ABI size");

struct MicaM144WdkAuditReply {
    uint32_t magic;
    uint32_t version;
    uint32_t halSysInfoOk;
    uint32_t bugCheckTfAndDispOk;
    uint32_t lastChanceShutOk;
    uint32_t poFxIdleActivateOk;
    uint32_t wdkCallCount;
    uint32_t wdkExportCount;
    uint64_t sysInfoQueryLen;
    uint64_t poFxTransitions;
};
static_assert(sizeof(MicaM144WdkAuditReply) == 48u, "MicaM144WdkAuditReply ABI size");

#pragma pack(pop)

} // namespace micant::abi
