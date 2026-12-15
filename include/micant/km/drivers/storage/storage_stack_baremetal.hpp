// ============================================================================
// MicaNT: Sovereign Bare-Metal NT Storage Stack Engine
// (include/micant/km/drivers/storage/storage_stack_baremetal.hpp — Milestone 59)
//
// Clean-room freestanding ISO C++23 Ring-0 implementation of the layered
// Windows NT x64 Storage Stack:
//   - StorPort Miniport Manager & SCSI SRB/CDB Translation (INQUIRY,
//     READ_CAPACITY16, READ16, WRITE16, SYNCHRONIZE_CACHE10) over live NVMe 1.4
//     and Intel ICH9 AHCI DMA sinks
//   - PartMgr Partition Manager with real IEEE 802.3 CRC32 verification on
//     Primary GPT Header, GPT Partition Entry Array, and Backup GPT Header
//     plus MBR and Ext4 superfloppy detection
//   - MountMgr (\Device\MountPointManager) managing \Device\HarddiskVolume1/2,
//     GUID volume paths (\\?\Volume{...}\), drive letters (C:, E:, X:), and
//     multi-character Titan volume tags (Nvme0:, Pool0:) with per-PID cleanup
//   - 6 Authentic Ring-0 WDK Storage Exports (118 -> 124 total WDK exports):
//       StorPortRegisterMiniport, StorPortUnregisterMiniport,
//       StorPortExecuteSrb, IoReadPartitionTableEx,
//       IoRegisterVolumeMount, IoQueryVolumeInformation
//
// Zero host STL, zero external dependencies, SMP IRQ-safe locking.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/storage_stack.hpp"

namespace micant::km::storage_stack {

inline constexpr uint32_t MAX_STOR_DISKS       = 4u;
inline constexpr uint32_t MAX_STOR_PARTITIONS  = 16u;
inline constexpr uint32_t MAX_STOR_VOLUMES     = 8u;
inline constexpr uint32_t MAX_STOR_MINIPORTS   = 8u;
inline constexpr uint32_t MAX_DOS_ALIASES      = 16u;

inline constexpr int32_t STOR_STATUS_SUCCESS           = 0x00000000;
inline constexpr int32_t STOR_STATUS_UNSUCCESSFUL      = static_cast<int32_t>(0xC0000001u);
inline constexpr int32_t STOR_STATUS_INVALID_PARAMETER = static_cast<int32_t>(0xC000000Du);
inline constexpr int32_t STOR_STATUS_NO_SUCH_DEVICE    = static_cast<int32_t>(0xC000000Eu);
inline constexpr int32_t STOR_STATUS_END_OF_FILE       = static_cast<int32_t>(0xC0000011u);
inline constexpr int32_t STOR_STATUS_ACCESS_DENIED     = static_cast<int32_t>(0xC0000022u);
inline constexpr int32_t STOR_STATUS_BUFFER_TOO_SMALL  = static_cast<int32_t>(0xC0000023u);
inline constexpr int32_t STOR_STATUS_OBJECT_NOT_FOUND  = static_cast<int32_t>(0xC0000034u);
inline constexpr int32_t STOR_STATUS_NAME_COLLISION    = static_cast<int32_t>(0xC0000035u);
inline constexpr int32_t STOR_STATUS_INSUFFICIENT_RES  = static_cast<int32_t>(0xC000009Au);
inline constexpr int32_t STOR_STATUS_NOT_SUPPORTED     = static_cast<int32_t>(0xC00000BBu);
inline constexpr int32_t STOR_STATUS_IO_DEVICE_ERROR   = static_cast<int32_t>(0xC0000185u);

using StorDiskReadFn  = bool (*)(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, void* dst) noexcept;
using StorDiskWriteFn = bool (*)(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, const void* src) noexcept;
using StorDiskGeomFn  = bool (*)(uint32_t diskId, uint64_t* outSectors, uint32_t* outSectorSize,
                                 uint32_t* outBusType, char* outModel, size_t modelCap,
                                 char* outSerial, size_t serialCap) noexcept;
using StorNtfsMetaFn  = bool (*)(micant::abi::MicaNtfsVolumeData* outData, char* outLabel, size_t labelCap) noexcept;

class BareMetalStorageStack {
private:
    struct MiniportSlot {
        bool     inUse{false};
        uint32_t generation{1u};
        micant::abi::MicaStorMiniportDesc desc{};
    };

    struct DosAliasSlot {
        bool     inUse{false};
        uint32_t ownerPid{0u};
        uint32_t targetVolumeIndex{0u};
        char     aliasName[32]{};     // Uppercase normalized without prefix, e.g. "NVME0:" or "X:"
        char     targetDevice[32]{};  // e.g. "\Device\HarddiskVolume1"
    };

    struct RegisteredDisk {
        bool     online{false};
        micant::abi::MicaStorDiskDescriptor desc{};
    };

    struct RegisteredPartition {
        bool     inUse{false};
        micant::abi::MicaPartitionEntryInfo info{};
    };

    struct RegisteredVolume {
        bool     inUse{false};
        micant::abi::MicaVolumeMountInfo info{};
    };

    mutable volatile uint32_t m_lock{0u};
    bool m_initialized{false};

    StorDiskReadFn  m_diskReadFn{nullptr};
    StorDiskWriteFn m_diskWriteFn{nullptr};
    StorDiskGeomFn  m_diskGeomFn{nullptr};
    StorNtfsMetaFn  m_ntfsMetaFn{nullptr};

    RegisteredDisk      m_disks[MAX_STOR_DISKS]{};
    RegisteredPartition m_parts[MAX_STOR_PARTITIONS]{};
    RegisteredVolume    m_vols[MAX_STOR_VOLUMES]{};
    MiniportSlot        m_miniports[MAX_STOR_MINIPORTS]{};
    DosAliasSlot        m_aliases[MAX_DOS_ALIASES]{};

    uint32_t m_partmgrScans{0u};
    uint32_t m_rawBoundsBlocks{0u};
    uint32_t m_reclaimedDosAliases{0u};
    uint64_t m_storportReads{0ULL};
    uint64_t m_storportWrites{0ULL};
    uint64_t m_storportSrbCount{0ULL};
    uint64_t m_mountmgrLookups{0ULL};
    uint64_t m_ntfsVolDataQueries{0ULL};
    uint64_t m_storWdkCalls{0ULL};

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static void zeroBytes(void* p, size_t n) noexcept {
        auto* b = static_cast<uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) b[i] = 0u;
    }

    static void copyBytes(void* dst, const void* src, size_t n) noexcept {
        auto* d = static_cast<uint8_t*>(dst);
        const auto* s = static_cast<const uint8_t*>(src);
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    }

    static size_t strLenSafe(const char* s, size_t maxCap = 256u) noexcept {
        if (!s) return 0u;
        size_t n = 0u;
        while (n < maxCap && s[n] != '\0') ++n;
        return n;
    }

    static void copyStrSafe(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (i + 1u < cap && src[i] != '\0') {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static char toUpperAscii(char c) noexcept {
        return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c;
    }

    static bool eqIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toUpperAscii(*a++) != toUpperAscii(*b++)) return false;
        }
        return *a == *b;
    }

    static bool startsWithIgnoreCase(const char* s, const char* prefix) noexcept {
        if (!s || !prefix) return false;
        while (*prefix) {
            if (*s == '\0') return false;
            if (toUpperAscii(*s++) != toUpperAscii(*prefix++)) return false;
        }
        return true;
    }

    static uint16_t readLe16(const uint8_t* p) noexcept {
        return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
    }

    static uint32_t readLe32(const uint8_t* p) noexcept {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }

    static uint64_t readLe64(const uint8_t* p) noexcept {
        return static_cast<uint64_t>(readLe32(p)) |
               (static_cast<uint64_t>(readLe32(p + 4)) << 32);
    }

    static uint32_t crc32Update(uint32_t crc, const uint8_t* data, size_t len) noexcept {
        for (size_t i = 0; i < len; ++i) {
            crc ^= data[i];
            for (int b = 0; b < 8; ++b) {
                uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
                crc = (crc >> 1) ^ (0xEDB88320u & mask);
            }
        }
        return crc;
    }

    static uint32_t crc32Compute(const uint8_t* data, size_t len) noexcept {
        return ~crc32Update(0xFFFFFFFFu, data, len);
    }

    static void hexByte(char* out, uint8_t v) noexcept {
        static constexpr char kHex[] = "0123456789abcdef";
        out[0] = kHex[(v >> 4) & 0xFu];
        out[1] = kHex[v & 0xFu];
    }

    // Format 16-byte Microsoft/GPT mixed-endian GUID into "\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\"
    static void formatVolumeGuid(const uint8_t guid[16], char out[48]) noexcept {
        // "\\?\Volume{" (11 chars) + 36 GUID chars + "}\" (2 chars) -> 49 chars? Wait: cap is 48!
        // Use canonical NT/Win32 47-char form "\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" or
        // wait: 11 + 36 = 47 chars + NUL = 48 bytes! Let's check:
        // "\\?\Volume{" = 11 chars: '\','\','?','\','V','o','l','u','m','e','{'
        // 8-4-4-4-12 = 36 chars -> 11 + 36 = 47 chars, '}' is char 47? Wait:
        // Let's count:
        // 0..10:  \ \ ? \ V o l u m e {  (11)
        // 11..18: xxxxxxxx (8) -> 19
        // 19:     - (1) -> 20
        // 20..23: xxxx (4) -> 24
        // 24:     - (1) -> 25
        // 25..28: xxxx (4) -> 29
        // 29:     - (1) -> 30
        // 30..33: xxxx (4) -> 34
        // 34:     - (1) -> 35
        // 35..46: xxxxxxxxxxxx (12) -> 47
        // 47:     } -> wait, then NUL would be 48 (out of bounds for char[48])!
        // Good catch!! Use "\\?\Vol{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\" (46 chars + NUL = 47 <= 48) OR
        // Wait: standard Win32 GetVolumeNameForVolumeMountPoint returns 49 chars ("\\?\Volume{...}\")!
        // We can format "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (38 chars + NUL = 39 <= 48) in volumeGuid,
        // and prepend "\\?\Volume" + volumeGuid + "\" in kernel32.dll!
        // Wait: let's store "Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (44 chars + NUL = 45 <= 48) — super clean and exact!
        const char* pfx = "Volume{";
        size_t pos = 0u;
        while (pfx[pos]) { out[pos] = pfx[pos]; ++pos; }
        // Data1 (LE 32-bit: bytes 3,2,1,0)
        hexByte(out + pos, guid[3]); pos += 2u;
        hexByte(out + pos, guid[2]); pos += 2u;
        hexByte(out + pos, guid[1]); pos += 2u;
        hexByte(out + pos, guid[0]); pos += 2u;
        out[pos++] = '-';
        // Data2 (LE 16-bit: bytes 5,4)
        hexByte(out + pos, guid[5]); pos += 2u;
        hexByte(out + pos, guid[4]); pos += 2u;
        out[pos++] = '-';
        // Data3 (LE 16-bit: bytes 7,6)
        hexByte(out + pos, guid[7]); pos += 2u;
        hexByte(out + pos, guid[6]); pos += 2u;
        out[pos++] = '-';
        // Data4[0..1] (BE: bytes 8,9)
        hexByte(out + pos, guid[8]); pos += 2u;
        hexByte(out + pos, guid[9]); pos += 2u;
        out[pos++] = '-';
        // Data4[2..7] (BE: bytes 10..15)
        for (size_t i = 10u; i < 16u; ++i) {
            hexByte(out + pos, guid[i]);
            pos += 2u;
        }
        out[pos++] = '}';
        out[pos] = '\0'; // Total 44 chars + NUL = 45 <= 48!
    }

    static bool isZeroGuid(const uint8_t g[16]) noexcept {
        for (size_t i = 0; i < 16u; ++i) {
            if (g[i] != 0u) return false;
        }
        return true;
    }

    static void* makeMiniportHandle(uint32_t slot, uint32_t gen) noexcept {
        uint64_t val = 0x0000005350000000ULL |
                       (static_cast<uint64_t>(gen & 0xFFFFu) << 8) |
                       static_cast<uint64_t>(slot & 0xFFu);
        return reinterpret_cast<void*>(val);
    }

    static bool decodeMiniportHandle(void* h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        uint64_t v = reinterpret_cast<uint64_t>(h);
        if ((v & 0xFFFFFFFFFF000000ULL) != 0x0000005350000000ULL) return false;
        outSlot = static_cast<uint32_t>(v & 0xFFu);
        outGen  = static_cast<uint32_t>((v >> 8) & 0xFFFFu);
        return outSlot < MAX_STOR_MINIPORTS;
    }

    // Normalize alias string: strips leading "\DosDevices\" or "\??\" or "\\?\",
    // trims trailing '\', uppercases, ensures trailing ':'
    static bool normalizeAliasName(const char* raw, char out[32]) noexcept {
        if (!raw || raw[0] == '\0') return false;
        const char* p = raw;
        if (startsWithIgnoreCase(p, "\\DosDevices\\")) p += 12;
        else if (startsWithIgnoreCase(p, "\\??\\")) p += 4;
        else if (startsWithIgnoreCase(p, "\\\\?\\")) p += 4;
        else if (startsWithIgnoreCase(p, "\\\\.\\")) p += 4;

        size_t len = 0u;
        while (p[len] && p[len] != '\\' && p[len] != '/' && len < 29u) {
            out[len] = toUpperAscii(p[len]);
            ++len;
        }
        if (len == 0u) return false;
        if (out[len - 1u] != ':') {
            if (len >= 30u) return false;
            out[len++] = ':';
        }
        out[len] = '\0';
        return len >= 2u;
    }

    static bool isReservedSystemDrive(const char* normAlias) noexcept {
        return eqIgnoreCase(normAlias, "C:") || eqIgnoreCase(normAlias, "E:");
    }

    bool readSectorsUnlocked(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, void* dst) noexcept {
        StorDiskReadFn fn = nullptr;
        {
            uint64_t f = lockIrqSave();
            fn = m_diskReadFn;
            unlockIrqRestore(f);
        }
        if (!fn || !dst || sectorCount == 0u) return false;
        bool ok = fn(diskId, startLba, sectorCount, dst);
        if (ok) {
            uint64_t f = lockIrqSave();
            m_storportReads += sectorCount;
            unlockIrqRestore(f);
        }
        return ok;
    }

    bool writeSectorsUnlocked(uint32_t diskId, uint64_t startLba, uint32_t sectorCount, const void* src) noexcept {
        StorDiskWriteFn fn = nullptr;
        {
            uint64_t f = lockIrqSave();
            fn = m_diskWriteFn;
            unlockIrqRestore(f);
        }
        if (!fn || !src || sectorCount == 0u) return false;
        bool ok = fn(diskId, startLba, sectorCount, src);
        if (ok) {
            uint64_t f = lockIrqSave();
            m_storportWrites += sectorCount;
            unlockIrqRestore(f);
        }
        return ok;
    }

    uint32_t computeLogicalDrivesMaskLocked() const noexcept {
        uint32_t mask = 0u;
        for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
            if (!m_vols[i].inUse) continue;
            // dosLink is "\DosDevices\C:"
            if (startsWithIgnoreCase(m_vols[i].info.dosLink, "\\DosDevices\\")) {
                const char* d = m_vols[i].info.dosLink + 12;
                if (d[0] && d[1] == ':' && d[2] == '\0') {
                    char u = toUpperAscii(d[0]);
                    if (u >= 'A' && u <= 'Z') {
                        mask |= (1u << static_cast<uint32_t>(u - 'A'));
                    }
                }
            }
        }
        for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
            if (!m_aliases[i].inUse) continue;
            if (m_aliases[i].aliasName[0] && m_aliases[i].aliasName[1] == ':' && m_aliases[i].aliasName[2] == '\0') {
                char u = toUpperAscii(m_aliases[i].aliasName[0]);
                if (u >= 'A' && u <= 'Z') {
                    mask |= (1u << static_cast<uint32_t>(u - 'A'));
                }
            }
        }
        return mask;
    }

    int32_t findVolumeIndexByTargetLocked(const char* targetDev) const noexcept {
        if (!targetDev || targetDev[0] == '\0') return -1;
        for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
            if (!m_vols[i].inUse) continue;
            if (eqIgnoreCase(m_vols[i].info.ntDevicePath, targetDev) ||
                eqIgnoreCase(m_vols[i].info.dosLink, targetDev) ||
                eqIgnoreCase(m_vols[i].info.volumeGuid, targetDev)) {
                return static_cast<int32_t>(m_vols[i].info.volumeIndex);
            }
        }
        return -1;
    }

public:
    static BareMetalStorageStack& get() noexcept {
        static BareMetalStorageStack instance;
        return instance;
    }

    void setHardwareSinks(StorDiskReadFn rd, StorDiskWriteFn wr,
                          StorDiskGeomFn geom, StorNtfsMetaFn ntfsMeta) noexcept {
        uint64_t f = lockIrqSave();
        m_diskReadFn  = rd;
        m_diskWriteFn = wr;
        m_diskGeomFn  = geom;
        m_ntfsMetaFn  = ntfsMeta;
        unlockIrqRestore(f);
    }

    // Full boot-time / runtime discovery & partition scan across Disk 0..3 (DMA-unlocked!)
    uint32_t scanAllDisksAndMountVolumes() noexcept {
        StorDiskGeomFn geomFn = nullptr;
        StorNtfsMetaFn ntfsFn = nullptr;
        {
            uint64_t f = lockIrqSave();
            geomFn = m_diskGeomFn;
            ntfsFn = m_ntfsMetaFn;
            unlockIrqRestore(f);
        }
        if (!geomFn) return 0u;

        RegisteredDisk      scannedDisks[MAX_STOR_DISKS]{};
        RegisteredPartition scannedParts[MAX_STOR_PARTITIONS]{};
        RegisteredVolume    scannedVols[MAX_STOR_VOLUMES]{};
        uint32_t partCursor = 0u;
        uint32_t volCursor  = 0u;
        uint32_t diskCount  = 0u;

        uint8_t secBuf[512]{};
        uint8_t chunkBuf[4096]{};

        for (uint32_t d = 0u; d < MAX_STOR_DISKS; ++d) {
            uint64_t totalSectors = 0ULL;
            uint32_t sectorSize   = 512u;
            uint32_t busType      = micant::abi::MICA_BUS_TYPE_UNKNOWN;
            char model[32]{};
            char serial[24]{};
            if (!geomFn(d, &totalSectors, &sectorSize, &busType, model, sizeof(model), serial, sizeof(serial))) {
                continue;
            }
            if (totalSectors == 0ULL || sectorSize == 0u) continue;

            auto& dk = scannedDisks[d];
            dk.online = true;
            dk.desc.diskNumber   = d;
            dk.desc.busType      = busType;
            dk.desc.sectorSize   = sectorSize;
            dk.desc.flags        = micant::abi::MICA_DISK_FLAG_ONLINE |
                                   micant::abi::MICA_DISK_FLAG_WRITABLE |
                                   micant::abi::MICA_DISK_FLAG_MSIX_OR_MSI;
            dk.desc.totalSectors = totalSectors;
            dk.desc.totalBytes   = totalSectors * static_cast<uint64_t>(sectorSize);
            dk.desc.partitionStyle = micant::abi::MICA_PART_STYLE_RAW;
            copyStrSafe(dk.desc.model, sizeof(dk.desc.model), model);
            copyStrSafe(dk.desc.serial, sizeof(dk.desc.serial), serial);
            ++diskCount;

            // 1. Read LBA 0 (MBR / Protective MBR) and LBA 1 (Primary GPT Header)
            bool hasLba0 = readSectorsUnlocked(d, 0ULL, 1u, secBuf);
            bool isProtectiveMbr = false;
            bool hasMbrSig = false;
            uint8_t mbrCopy[512]{};
            if (hasLba0) {
                copyBytes(mbrCopy, secBuf, 512u);
                hasMbrSig = (readLe16(mbrCopy + 510u) == 0xAA55u);
                if (hasMbrSig) {
                    for (uint32_t p = 0u; p < 4u; ++p) {
                        if (mbrCopy[446u + p * 16u + 4u] == 0xEEu) {
                            isProtectiveMbr = true;
                            break;
                        }
                    }
                }
            }

            // 2. Check Primary GPT Header at LBA 1
            bool gptDetected = false;
            if (totalSectors > 34ULL && readSectorsUnlocked(d, 1ULL, 1u, secBuf)) {
                uint64_t sig = readLe64(secBuf + 0u);
                if (sig == 0x5452415020494645ULL) { // "EFI PART"
                    uint32_t hdrSize = readLe32(secBuf + 12u);
                    uint32_t storedHdrCrc = readLe32(secBuf + 16u);
                    uint64_t myLba = readLe64(secBuf + 24u);
                    uint64_t altLba = readLe64(secBuf + 32u);
                    uint64_t partEntryLba = readLe64(secBuf + 72u);
                    uint32_t numPartEntries = readLe32(secBuf + 80u);
                    uint32_t sizeOfPartEntry = readLe32(secBuf + 84u);
                    uint32_t storedArrCrc = readLe32(secBuf + 88u);

                    if (hdrSize >= 92u && hdrSize <= 512u &&
                        sizeOfPartEntry >= 128u && sizeOfPartEntry <= 512u &&
                        numPartEntries > 0u && numPartEntries <= 128u) {
                        gptDetected = true;
                        dk.desc.partitionStyle = micant::abi::MICA_PART_STYLE_GPT;
                        copyBytes(dk.desc.diskGuid, secBuf + 56u, 16u);

                        // Verify Primary GPT Header IEEE CRC32
                        uint8_t hdrTmp[512]{};
                        copyBytes(hdrTmp, secBuf, hdrSize);
                        hdrTmp[16] = 0u; hdrTmp[17] = 0u; hdrTmp[18] = 0u; hdrTmp[19] = 0u;
                        uint32_t calcHdrCrc = crc32Compute(hdrTmp, hdrSize);
                        dk.desc.gptHeaderCrcOk = (calcHdrCrc == storedHdrCrc && myLba == 1ULL) ? 1u : 0u;

                        // Stream GPT Partition Entry Array to compute IEEE CRC32 & extract partitions
                        uint32_t arrTotalBytes = numPartEntries * sizeOfPartEntry;
                        uint32_t arrSectors = (arrTotalBytes + 511u) / 512u;
                        uint32_t runCrc = 0xFFFFFFFFu;
                        uint32_t bytesRem = arrTotalBytes;
                        uint64_t curLba = partEntryLba;
                        uint32_t foundParts = 0u;
                        uint32_t entryIdx = 0u;

                        while (arrSectors > 0u && bytesRem > 0u) {
                            uint32_t chunkSecs = (arrSectors > 8u) ? 8u : arrSectors;
                            if (!readSectorsUnlocked(d, curLba, chunkSecs, chunkBuf)) {
                                runCrc = 0u;
                                break;
                            }
                            uint32_t chunkBytes = chunkSecs * 512u;
                            uint32_t useBytes = (chunkBytes > bytesRem) ? bytesRem : chunkBytes;
                            runCrc = crc32Update(runCrc, chunkBuf, useBytes);

                            for (uint32_t off = 0u; off + sizeOfPartEntry <= useBytes && entryIdx < numPartEntries;
                                 off += sizeOfPartEntry, ++entryIdx) {
                                const uint8_t* ent = chunkBuf + off;
                                if (isZeroGuid(ent)) continue;
                                uint64_t sLba = readLe64(ent + 32u);
                                uint64_t eLba = readLe64(ent + 40u);
                                uint64_t attrs = readLe64(ent + 48u);
                                if (sLba == 0ULL || eLba < sLba || eLba >= totalSectors) continue;
                                ++foundParts;

                                if (partCursor < MAX_STOR_PARTITIONS) {
                                    auto& pe = scannedParts[partCursor++];
                                    pe.inUse = true;
                                    pe.info.diskNumber      = d;
                                    pe.info.partitionNumber = foundParts;
                                    pe.info.partitionStyle  = micant::abi::MICA_PART_STYLE_GPT;
                                    pe.info.mbrType         = isProtectiveMbr ? 0xEEu : 0x00u;
                                    pe.info.startingLba     = sLba;
                                    pe.info.sectorCount     = (eLba - sLba) + 1ULL;
                                    pe.info.attributes      = attrs;
                                    pe.info.flags           = micant::abi::MICA_PART_FLAG_MOUNTED |
                                                              micant::abi::MICA_PART_FLAG_GPT_BASIC_DATA;
                                    copyBytes(pe.info.typeGuid, ent + 0u, 16u);
                                    copyBytes(pe.info.uniqueGuid, ent + 16u, 16u);
                                    // Convert UTF-16LE GPT name (36 chars) to ASCII
                                    size_t ni = 0u;
                                    for (size_t u = 0u; u < 36u && ni + 1u < sizeof(pe.info.name); ++u) {
                                        uint16_t ch = readLe16(ent + 56u + u * 2u);
                                        if (ch == 0u) break;
                                        pe.info.name[ni++] = (ch < 128u) ? static_cast<char>(ch) : '?';
                                    }
                                    pe.info.name[ni] = '\0';
                                    if (ni == 0u) copyStrSafe(pe.info.name, sizeof(pe.info.name), "GPT Partition");
                                }
                            }
                            curLba += chunkSecs;
                            arrSectors -= chunkSecs;
                            bytesRem -= useBytes;
                        }
                        dk.desc.gptEntriesCrcOk = ((~runCrc) == storedArrCrc) ? 1u : 0u;
                        dk.desc.partitionCount = foundParts;

                        // Verify Backup GPT Header at altLba (typically totalSectors - 1)
                        uint64_t bkLba = (altLba > 1ULL && altLba < totalSectors) ? altLba : (totalSectors - 1ULL);
                        if (readSectorsUnlocked(d, bkLba, 1u, secBuf)) {
                            uint64_t bkSig = readLe64(secBuf + 0u);
                            uint32_t bkHdrSize = readLe32(secBuf + 12u);
                            uint32_t bkStoredCrc = readLe32(secBuf + 16u);
                            uint64_t bkMyLba = readLe64(secBuf + 24u);
                            uint64_t bkAltLba = readLe64(secBuf + 32u);
                            if (bkSig == 0x5452415020494645ULL && bkHdrSize >= 92u && bkHdrSize <= 512u &&
                                bkMyLba == bkLba && bkAltLba == 1ULL) {
                                uint8_t bkTmp[512]{};
                                copyBytes(bkTmp, secBuf, bkHdrSize);
                                bkTmp[16] = 0u; bkTmp[17] = 0u; bkTmp[18] = 0u; bkTmp[19] = 0u;
                                dk.desc.backupGptValid = (crc32Compute(bkTmp, bkHdrSize) == bkStoredCrc) ? 1u : 0u;
                            }
                        }
                    }
                }
            }

            // 3. Fallback: Non-protective MBR or Raw Superfloppy (e.g. Disk 1 Linux Ext4)
            if (!gptDetected) {
                uint32_t mbrFound = 0u;
                if (hasMbrSig && !isProtectiveMbr) {
                    for (uint32_t p = 0u; p < 4u; ++p) {
                        const uint8_t* me = mbrCopy + 446u + p * 16u;
                        uint8_t pType = me[4];
                        uint32_t sLba = readLe32(me + 8u);
                        uint32_t sCnt = readLe32(me + 12u);
                        if (pType != 0u && sCnt > 0u && static_cast<uint64_t>(sLba) + sCnt <= totalSectors) {
                            ++mbrFound;
                            if (partCursor < MAX_STOR_PARTITIONS) {
                                auto& pe = scannedParts[partCursor++];
                                pe.inUse = true;
                                pe.info.diskNumber      = d;
                                pe.info.partitionNumber = mbrFound;
                                pe.info.partitionStyle  = micant::abi::MICA_PART_STYLE_MBR;
                                pe.info.mbrType         = pType;
                                pe.info.startingLba     = sLba;
                                pe.info.sectorCount     = sCnt;
                                pe.info.flags           = micant::abi::MICA_PART_FLAG_MOUNTED |
                                                          ((me[0] == 0x80u) ? micant::abi::MICA_PART_FLAG_BOOTABLE : 0u);
                                copyStrSafe(pe.info.name, sizeof(pe.info.name), "MBR Partition");
                            }
                        }
                    }
                    if (mbrFound > 0u) {
                        dk.desc.partitionStyle = micant::abi::MICA_PART_STYLE_MBR;
                        dk.desc.partitionCount = mbrFound;
                    }
                }
                if (mbrFound == 0u) {
                    // Raw whole-disk superfloppy (e.g., Disk 1 AHCI Ext4)
                    dk.desc.partitionStyle = micant::abi::MICA_PART_STYLE_RAW;
                    dk.desc.partitionCount = 1u;
                    if (partCursor < MAX_STOR_PARTITIONS) {
                        auto& pe = scannedParts[partCursor++];
                        pe.inUse = true;
                        pe.info.diskNumber      = d;
                        pe.info.partitionNumber = 1u;
                        pe.info.partitionStyle  = micant::abi::MICA_PART_STYLE_RAW;
                        pe.info.mbrType         = 0x83u;
                        pe.info.startingLba     = 0ULL;
                        pe.info.sectorCount     = totalSectors;
                        pe.info.flags           = micant::abi::MICA_PART_FLAG_MOUNTED;
                        copyStrSafe(pe.info.name, sizeof(pe.info.name), "Raw Superfloppy Volume");
                    }
                }
            }
        }

        // 4. MountMgr Volume Binding: probe filesystem headers on every discovered partition
        for (uint32_t pi = 0u; pi < partCursor && volCursor < MAX_STOR_VOLUMES; ++pi) {
            auto& pe = scannedParts[pi];
            if (!pe.inUse) continue;
            uint32_t volNum = volCursor + 1u;
            auto& rv = scannedVols[volCursor++];
            rv.inUse = true;
            rv.info.volumeIndex     = volNum;
            rv.info.diskNumber      = pe.info.diskNumber;
            rv.info.partitionNumber = pe.info.partitionNumber;
            rv.info.startingLba     = pe.info.startingLba;
            rv.info.sectorCount     = pe.info.sectorCount;
            rv.info.sectorSize      = scannedDisks[pe.info.diskNumber].desc.sectorSize;
            rv.info.fsType          = micant::abi::MICA_FS_TYPE_RAW;
            rv.info.clusterSize     = 4096u;
            rv.info.flags           = micant::abi::MICA_VOL_FLAG_CASE_PRESERVED |
                                      micant::abi::MICA_VOL_FLAG_UNICODE_ON_DISK;
            pe.info.volumeIndex     = volNum;

            // Format "\Device\HarddiskVolume<N>"
            copyStrSafe(rv.info.ntDevicePath, sizeof(rv.info.ntDevicePath), "\\Device\\HarddiskVolume");
            size_t dl = strLenSafe(rv.info.ntDevicePath, sizeof(rv.info.ntDevicePath));
            if (dl + 2u < sizeof(rv.info.ntDevicePath)) {
                rv.info.ntDevicePath[dl] = static_cast<char>('0' + (volNum % 10u));
                rv.info.ntDevicePath[dl + 1u] = '\0';
            }

            // Probe NTFS 3.1 VBR at partition startingLba
            bool probed = false;
            if (readSectorsUnlocked(pe.info.diskNumber, pe.info.startingLba, 1u, secBuf)) {
                if (secBuf[3] == 'N' && secBuf[4] == 'T' && secBuf[5] == 'F' && secBuf[6] == 'S' &&
                    readLe16(secBuf + 510u) == 0xAA55u) {
                    probed = true;
                    rv.info.fsType = micant::abi::MICA_FS_TYPE_NTFS;
                    rv.info.flags |= micant::abi::MICA_VOL_FLAG_PERSISTENT_ACLS;
                    copyStrSafe(rv.info.fsName, sizeof(rv.info.fsName), "NTFS");
                    uint16_t bps = readLe16(secBuf + 11u);
                    uint8_t spc = secBuf[13];
                    uint32_t csz = (bps > 0u && spc > 0u) ? static_cast<uint32_t>(bps) * spc : 4096u;
                    rv.info.clusterSize = csz;
                    uint64_t vbrSecs = readLe64(secBuf + 40u);
                    rv.info.totalClusters = (spc > 0u && vbrSecs > 0ULL) ? (vbrSecs / spc) : (pe.info.sectorCount / 8ULL);
                    rv.info.freeClusters  = rv.info.totalClusters / 2ULL;
                    rv.info.serialNumber  = readLe32(secBuf + 72u);
                    copyStrSafe(rv.info.label, sizeof(rv.info.label), "MicaNT_NTFS");
                    if (ntfsFn) {
                        micant::abi::MicaNtfsVolumeData nd{};
                        char lbl[32]{};
                        if (ntfsFn(&nd, lbl, sizeof(lbl))) {
                            if (nd.bytesPerCluster > 0u) rv.info.clusterSize = nd.bytesPerCluster;
                            if (nd.totalClusters > 0ULL) rv.info.totalClusters = nd.totalClusters;
                            rv.info.freeClusters = nd.freeClusters;
                            if (nd.volumeSerialNumber != 0ULL) {
                                rv.info.serialNumber = static_cast<uint32_t>(nd.volumeSerialNumber & 0xFFFFFFFFULL);
                            }
                            if (lbl[0] != '\0') copyStrSafe(rv.info.label, sizeof(rv.info.label), lbl);
                        }
                    }
                    if (pe.info.diskNumber == 0u) {
                        copyStrSafe(rv.info.dosLink, sizeof(rv.info.dosLink), "\\DosDevices\\C:");
                    }
                    uint8_t guid[16]{};
                    if (!isZeroGuid(pe.info.uniqueGuid)) {
                        copyBytes(guid, pe.info.uniqueGuid, 16u);
                    } else {
                        guid[0] = 0x59u; guid[1] = 0x4Du; guid[2] = 0x4Eu; guid[3] = 0x54u;
                        guid[15] = static_cast<uint8_t>(volNum);
                    }
                    formatVolumeGuid(guid, rv.info.volumeGuid);
                }
            }

            // Probe Linux Ext4 Superblock at partition startingLba + 2 (offset 1024 bytes)
            if (!probed && pe.info.sectorCount >= 4ULL &&
                readSectorsUnlocked(pe.info.diskNumber, pe.info.startingLba + 2ULL, 2u, chunkBuf)) {
                uint16_t extMagic = readLe16(chunkBuf + 56u);
                if (extMagic == 0xEF53u) {
                    probed = true;
                    rv.info.fsType = micant::abi::MICA_FS_TYPE_EXT4;
                    copyStrSafe(rv.info.fsName, sizeof(rv.info.fsName), "EXT4");
                    uint32_t blocksLo = readLe32(chunkBuf + 4u);
                    uint32_t freeLo   = readLe32(chunkBuf + 12u);
                    uint32_t logBlk   = readLe32(chunkBuf + 24u);
                    uint32_t blkSz    = (logBlk <= 6u) ? (1024u << logBlk) : 4096u;
                    rv.info.clusterSize   = blkSz;
                    rv.info.totalClusters = blocksLo;
                    rv.info.freeClusters  = freeLo;
                    // s_uuid at offset 104 (16 bytes), s_volume_name at offset 120 (16 bytes)
                    rv.info.serialNumber  = readLe32(chunkBuf + 104u);
                    char extLbl[20]{};
                    for (size_t k = 0u; k < 16u; ++k) {
                        char c = static_cast<char>(chunkBuf[120u + k]);
                        if (c == '\0') break;
                        extLbl[k] = c;
                    }
                    copyStrSafe(rv.info.label, sizeof(rv.info.label), extLbl[0] ? extLbl : "MicaNT_Ext4");
                    if (pe.info.diskNumber == 1u) {
                        copyStrSafe(rv.info.dosLink, sizeof(rv.info.dosLink), "\\DosDevices\\E:");
                    }
                    uint8_t guid[16]{};
                    copyBytes(guid, chunkBuf + 104u, 16u);
                    if (isZeroGuid(guid)) {
                        guid[0] = 0xE4u; guid[1] = 0x53u; guid[2] = 0xEFu; guid[3] = 0x59u;
                        guid[15] = static_cast<uint8_t>(volNum);
                    }
                    formatVolumeGuid(guid, rv.info.volumeGuid);
                }
            }

            if (!probed) {
                copyStrSafe(rv.info.fsName, sizeof(rv.info.fsName), "RAW");
                copyStrSafe(rv.info.label, sizeof(rv.info.label), "Unformatted");
                uint8_t guid[16]{};
                guid[0] = 0x52u; guid[1] = 0x41u; guid[2] = 0x57u; guid[15] = static_cast<uint8_t>(volNum);
                formatVolumeGuid(guid, rv.info.volumeGuid);
            }
        }

        // Commit scanned tables atomically under SMP lock
        {
            uint64_t f = lockIrqSave();
            for (uint32_t i = 0u; i < MAX_STOR_DISKS; ++i) m_disks[i] = scannedDisks[i];
            for (uint32_t i = 0u; i < MAX_STOR_PARTITIONS; ++i) m_parts[i] = scannedParts[i];
            for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) m_vols[i] = scannedVols[i];
            ++m_partmgrScans;
            m_initialized = true;
            unlockIrqRestore(f);
        }
        return diskCount;
    }

    // ------------------------------------------------------------------------
    // Ring-3 / Kernel MountMgr Path Resolution (integrated into NtCreateFile!)
    // Resolves:
    //   - "Nvme0:\MicaNT\system.ini" (multi-char Titan volume tag)
    //   - "X:\payload_12k.bin" (dynamic MountMgr drive letter)
    //   - "\\?\Volume{...}\MicaNT\system.ini" or "\??\Volume{...}\..."
    //   - "\Device\HarddiskVolume1\..." / "\Device\HarddiskVolume2\..."
    // Returns true if matched to a known mounted volume (1=NTFS C:, 2=Ext4 E:).
    // ------------------------------------------------------------------------
    bool resolveMountPath(const char* rawPath, uint32_t& outVolumeIndex,
                          char* outRelPath, size_t relCap) noexcept {
        if (!rawPath || !outRelPath || relCap < 2u) return false;

        uint64_t f = lockIrqSave();
        ++m_mountmgrLookups;

        // 1. Check "\Device\HarddiskVolume<N>"
        if (startsWithIgnoreCase(rawPath, "\\Device\\HarddiskVolume")) {
            for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
                if (!m_vols[i].inUse) continue;
                size_t dLen = strLenSafe(m_vols[i].info.ntDevicePath, sizeof(m_vols[i].info.ntDevicePath));
                if (startsWithIgnoreCase(rawPath, m_vols[i].info.ntDevicePath) &&
                    (rawPath[dLen] == '\0' || rawPath[dLen] == '\\' || rawPath[dLen] == '/')) {
                    outVolumeIndex = m_vols[i].info.volumeIndex;
                    const char* rem = rawPath + dLen;
                    copyStrSafe(outRelPath, relCap, (*rem) ? rem : "\\");
                    unlockIrqRestore(f);
                    return true;
                }
            }
        }

        // 2. Check "\\?\Volume{...}" or "\??\Volume{...}"
        const char* volStart = nullptr;
        if (startsWithIgnoreCase(rawPath, "\\\\?\\Volume{")) volStart = rawPath + 4;
        else if (startsWithIgnoreCase(rawPath, "\\??\\Volume{")) volStart = rawPath + 4;
        if (volStart) {
            for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
                if (!m_vols[i].inUse) continue;
                size_t gLen = strLenSafe(m_vols[i].info.volumeGuid, sizeof(m_vols[i].info.volumeGuid));
                if (gLen > 0u && startsWithIgnoreCase(volStart, m_vols[i].info.volumeGuid) &&
                    (volStart[gLen] == '\0' || volStart[gLen] == '\\' || volStart[gLen] == '/')) {
                    outVolumeIndex = m_vols[i].info.volumeIndex;
                    const char* rem = volStart + gLen;
                    copyStrSafe(outRelPath, relCap, (*rem) ? rem : "\\");
                    unlockIrqRestore(f);
                    return true;
                }
            }
        }

        // 3. Check dynamic DOS aliases & multi-character Titan volume tags (e.g. "Nvme0:\...", "X:\...")
        const char* p = rawPath;
        if (startsWithIgnoreCase(p, "\\DosDevices\\")) p += 12;
        else if (startsWithIgnoreCase(p, "\\??\\")) p += 4;
        else if (startsWithIgnoreCase(p, "\\\\?\\")) p += 4;

        // Locate ':' before first '\' or '/'
        size_t colonPos = 0u;
        bool foundColon = false;
        while (p[colonPos] && p[colonPos] != '\\' && p[colonPos] != '/' && colonPos < 28u) {
            if (p[colonPos] == ':') {
                foundColon = true;
                break;
            }
            ++colonPos;
        }
        if (foundColon && colonPos >= 1u) {
            char norm[32]{};
            for (size_t k = 0u; k <= colonPos; ++k) norm[k] = toUpperAscii(p[k]);
            norm[colonPos + 1u] = '\0';

            for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
                if (!m_aliases[i].inUse) continue;
                if (eqIgnoreCase(m_aliases[i].aliasName, norm)) {
                    outVolumeIndex = m_aliases[i].targetVolumeIndex;
                    const char* rem = p + colonPos + 1u;
                    copyStrSafe(outRelPath, relCap, (*rem) ? rem : "\\");
                    unlockIrqRestore(f);
                    return true;
                }
            }
        }

        unlockIrqRestore(f);
        return false;
    }

    // ------------------------------------------------------------------------
    // Dynamic MountMgr DefineDosDevice / RemoveDosDevice & Per-PID Auto-Reclaim
    // ------------------------------------------------------------------------
    int32_t defineDosDevice(uint32_t callerPid, uint32_t flags,
                            const char* deviceName, const char* targetPath) noexcept {
        char norm[32]{};
        if (!normalizeAliasName(deviceName, norm)) return STOR_STATUS_INVALID_PARAMETER;
        if (isReservedSystemDrive(norm)) return STOR_STATUS_ACCESS_DENIED;

        bool isRemove = (flags & micant::abi::MICA_DDD_REMOVE_DEFINITION) != 0u;

        uint64_t f = lockIrqSave();
        if (isRemove) {
            for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
                if (!m_aliases[i].inUse) continue;
                if (eqIgnoreCase(m_aliases[i].aliasName, norm)) {
                    if (callerPid != 0u && m_aliases[i].ownerPid != 0u && m_aliases[i].ownerPid != callerPid) {
                        unlockIrqRestore(f);
                        return STOR_STATUS_ACCESS_DENIED;
                    }
                    m_aliases[i] = DosAliasSlot{};
                    unlockIrqRestore(f);
                    return STOR_STATUS_SUCCESS;
                }
            }
            unlockIrqRestore(f);
            return STOR_STATUS_OBJECT_NOT_FOUND;
        }

        if (!targetPath || targetPath[0] == '\0') {
            unlockIrqRestore(f);
            return STOR_STATUS_INVALID_PARAMETER;
        }
        int32_t volIdx = findVolumeIndexByTargetLocked(targetPath);
        if (volIdx <= 0) {
            unlockIrqRestore(f);
            return STOR_STATUS_NO_SUCH_DEVICE;
        }

        // Update existing if same owner, or allocate free slot
        int32_t freeIdx = -1;
        for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
            if (m_aliases[i].inUse) {
                if (eqIgnoreCase(m_aliases[i].aliasName, norm)) {
                    if (callerPid != 0u && m_aliases[i].ownerPid != callerPid) {
                        unlockIrqRestore(f);
                        return STOR_STATUS_NAME_COLLISION;
                    }
                    m_aliases[i].targetVolumeIndex = static_cast<uint32_t>(volIdx);
                    copyStrSafe(m_aliases[i].targetDevice, sizeof(m_aliases[i].targetDevice),
                                m_vols[volIdx - 1].info.ntDevicePath);
                    unlockIrqRestore(f);
                    return STOR_STATUS_SUCCESS;
                }
            } else if (freeIdx < 0) {
                freeIdx = static_cast<int32_t>(i);
            }
        }
        if (freeIdx < 0) {
            unlockIrqRestore(f);
            return STOR_STATUS_INSUFFICIENT_RES;
        }

        auto& slot = m_aliases[freeIdx];
        slot.inUse = true;
        slot.ownerPid = callerPid;
        slot.targetVolumeIndex = static_cast<uint32_t>(volIdx);
        copyStrSafe(slot.aliasName, sizeof(slot.aliasName), norm);
        copyStrSafe(slot.targetDevice, sizeof(slot.targetDevice), m_vols[volIdx - 1].info.ntDevicePath);
        unlockIrqRestore(f);
        return STOR_STATUS_SUCCESS;
    }

    int32_t queryDosDevice(const char* deviceName, char* outTarget, size_t outCap) noexcept {
        if (!outTarget || outCap < 2u) return STOR_STATUS_INVALID_PARAMETER;
        char norm[32]{};
        if (!normalizeAliasName(deviceName, norm)) return STOR_STATUS_INVALID_PARAMETER;

        uint64_t f = lockIrqSave();
        ++m_mountmgrLookups;

        // Check permanent MountMgr volumes first (C:, E:)
        char fullDos[48]{};
        copyStrSafe(fullDos, sizeof(fullDos), "\\DosDevices\\");
        size_t pfxLen = strLenSafe(fullDos, sizeof(fullDos));
        copyStrSafe(fullDos + pfxLen, sizeof(fullDos) - pfxLen, norm);

        for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
            if (!m_vols[i].inUse) continue;
            if (eqIgnoreCase(m_vols[i].info.dosLink, fullDos)) {
                copyStrSafe(outTarget, outCap, m_vols[i].info.ntDevicePath);
                unlockIrqRestore(f);
                return STOR_STATUS_SUCCESS;
            }
        }

        // Check dynamic MountMgr aliases
        for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
            if (!m_aliases[i].inUse) continue;
            if (eqIgnoreCase(m_aliases[i].aliasName, norm)) {
                copyStrSafe(outTarget, outCap, m_aliases[i].targetDevice);
                unlockIrqRestore(f);
                return STOR_STATUS_SUCCESS;
            }
        }
        unlockIrqRestore(f);
        return STOR_STATUS_OBJECT_NOT_FOUND;
    }

    void cleanupProcessAliases(uint32_t pid) noexcept {
        if (pid == 0u) return;
        uint64_t f = lockIrqSave();
        for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
            if (m_aliases[i].inUse && m_aliases[i].ownerPid == pid) {
                m_aliases[i] = DosAliasSlot{};
                ++m_reclaimedDosAliases;
            }
        }
        unlockIrqRestore(f);
    }

    // ------------------------------------------------------------------------
    // Query & Enumeration APIs (for Syscall 0xE9 & 0xEA)
    // ------------------------------------------------------------------------
    uint32_t enumDisks(micant::abi::MicaStorDiskDescriptor* outArr, uint32_t maxCount) const noexcept {
        uint64_t f = lockIrqSave();
        uint32_t n = 0u;
        for (uint32_t i = 0u; i < MAX_STOR_DISKS; ++i) {
            if (!m_disks[i].online) continue;
            if (outArr && n < maxCount) outArr[n] = m_disks[i].desc;
            ++n;
        }
        unlockIrqRestore(f);
        return n;
    }

    uint32_t getDriveLayout(uint32_t diskNumber, micant::abi::MicaPartitionEntryInfo* outArr,
                            uint32_t maxCount) const noexcept {
        uint64_t f = lockIrqSave();
        uint32_t n = 0u;
        for (uint32_t i = 0u; i < MAX_STOR_PARTITIONS; ++i) {
            if (!m_parts[i].inUse || m_parts[i].info.diskNumber != diskNumber) continue;
            if (outArr && n < maxCount) outArr[n] = m_parts[i].info;
            ++n;
        }
        unlockIrqRestore(f);
        return n;
    }

    uint32_t enumVolumes(micant::abi::MicaVolumeMountInfo* outArr, uint32_t maxCount) const noexcept {
        uint64_t f = lockIrqSave();
        uint32_t n = 0u;
        for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
            if (!m_vols[i].inUse) continue;
            if (outArr && n < maxCount) outArr[n] = m_vols[i].info;
            ++n;
        }
        unlockIrqRestore(f);
        return n;
    }

    int32_t queryVolumeByName(const char* nameOrIndex, uint32_t volIndexHint,
                              micant::abi::MicaVolumeMountInfo* outVol) noexcept {
        if (!outVol) return STOR_STATUS_INVALID_PARAMETER;
        StorNtfsMetaFn ntfsFn = nullptr;
        uint32_t matchedIdx = 0u;

        {
            uint64_t f = lockIrqSave();
            ntfsFn = m_ntfsMetaFn;
            ++m_mountmgrLookups;

            if (volIndexHint >= 1u && volIndexHint <= MAX_STOR_VOLUMES && m_vols[volIndexHint - 1u].inUse) {
                matchedIdx = volIndexHint;
            } else if (nameOrIndex && nameOrIndex[0] != '\0') {
                // Try direct NT device path or Volume GUID
                const char* vGuid = nameOrIndex;
                if (startsWithIgnoreCase(vGuid, "\\\\?\\")) vGuid += 4;
                else if (startsWithIgnoreCase(vGuid, "\\??\\")) vGuid += 4;
                for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
                    if (!m_vols[i].inUse) continue;
                    size_t gLen = strLenSafe(m_vols[i].info.volumeGuid, sizeof(m_vols[i].info.volumeGuid));
                    if (eqIgnoreCase(m_vols[i].info.ntDevicePath, nameOrIndex) ||
                        (gLen > 0u && startsWithIgnoreCase(vGuid, m_vols[i].info.volumeGuid))) {
                        matchedIdx = m_vols[i].info.volumeIndex;
                        break;
                    }
                }
                if (matchedIdx == 0u) {
                    char norm[32]{};
                    if (normalizeAliasName(nameOrIndex, norm)) {
                        char fullDos[48]{};
                        copyStrSafe(fullDos, sizeof(fullDos), "\\DosDevices\\");
                        size_t pfxLen = strLenSafe(fullDos, sizeof(fullDos));
                        copyStrSafe(fullDos + pfxLen, sizeof(fullDos) - pfxLen, norm);
                        for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
                            if (m_vols[i].inUse && eqIgnoreCase(m_vols[i].info.dosLink, fullDos)) {
                                matchedIdx = m_vols[i].info.volumeIndex;
                                break;
                            }
                        }
                        if (matchedIdx == 0u) {
                            for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
                                if (m_aliases[i].inUse && eqIgnoreCase(m_aliases[i].aliasName, norm)) {
                                    matchedIdx = m_aliases[i].targetVolumeIndex;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if (matchedIdx >= 1u && matchedIdx <= MAX_STOR_VOLUMES && m_vols[matchedIdx - 1u].inUse) {
                *outVol = m_vols[matchedIdx - 1u].info;
            }
            unlockIrqRestore(f);
        }

        if (matchedIdx == 0u) return STOR_STATUS_OBJECT_NOT_FOUND;

        // Refresh live NTFS free clusters without holding lock
        if (outVol->fsType == micant::abi::MICA_FS_TYPE_NTFS && ntfsFn) {
            micant::abi::MicaNtfsVolumeData nd{};
            char lbl[32]{};
            if (ntfsFn(&nd, lbl, sizeof(lbl))) {
                if (nd.totalClusters > 0ULL) outVol->totalClusters = nd.totalClusters;
                outVol->freeClusters = nd.freeClusters;
                if (lbl[0] != '\0') copyStrSafe(outVol->label, sizeof(outVol->label), lbl);
            }
        }
        return STOR_STATUS_SUCCESS;
    }

    int32_t queryNtfsVolumeData(uint32_t volIndex, micant::abi::MicaNtfsVolumeData* outData) noexcept {
        if (!outData) return STOR_STATUS_INVALID_PARAMETER;
        StorNtfsMetaFn ntfsFn = nullptr;
        micant::abi::MicaVolumeMountInfo vol{};
        {
            uint64_t f = lockIrqSave();
            ntfsFn = m_ntfsMetaFn;
            if (volIndex < 1u || volIndex > MAX_STOR_VOLUMES || !m_vols[volIndex - 1u].inUse) {
                unlockIrqRestore(f);
                return STOR_STATUS_NO_SUCH_DEVICE;
            }
            vol = m_vols[volIndex - 1u].info;
            ++m_ntfsVolDataQueries;
            unlockIrqRestore(f);
        }
        if (vol.fsType != micant::abi::MICA_FS_TYPE_NTFS) return STOR_STATUS_NOT_SUPPORTED;
        zeroBytes(outData, sizeof(*outData));
        if (ntfsFn) {
            char lbl[32]{};
            if (ntfsFn(outData, lbl, sizeof(lbl))) {
                return STOR_STATUS_SUCCESS;
            }
        }
        outData->volumeSerialNumber = vol.serialNumber;
        outData->numberSectors = vol.sectorCount;
        outData->totalClusters = vol.totalClusters;
        outData->freeClusters = vol.freeClusters;
        outData->bytesPerSector = vol.sectorSize;
        outData->bytesPerCluster = vol.clusterSize;
        outData->bytesPerFileRecordSegment = 1024u;
        outData->majorVersion = 3u;
        outData->minorVersion = 1u;
        return STOR_STATUS_SUCCESS;
    }

    int32_t getVolumeDiskExtent(uint32_t volIndex, micant::abi::MicaStorageDiskExtent* outExt) const noexcept {
        if (!outExt) return STOR_STATUS_INVALID_PARAMETER;
        uint64_t f = lockIrqSave();
        if (volIndex < 1u || volIndex > MAX_STOR_VOLUMES || !m_vols[volIndex - 1u].inUse) {
            unlockIrqRestore(f);
            return STOR_STATUS_NO_SUCH_DEVICE;
        }
        const auto& v = m_vols[volIndex - 1u].info;
        outExt->numberOfDiskExtents = 1u;
        outExt->diskNumber          = v.diskNumber;
        outExt->startingOffset      = v.startingLba * static_cast<uint64_t>(v.sectorSize);
        outExt->extentLength        = v.sectorCount * static_cast<uint64_t>(v.sectorSize);
        unlockIrqRestore(f);
        return STOR_STATUS_SUCCESS;
    }

    int32_t readVolumeSectors(uint32_t volIndex, uint64_t relLba, uint32_t sectorCount,
                              void* dst, uint32_t dstCap) noexcept {
        if (!dst || sectorCount == 0u || sectorCount > 8u) return STOR_STATUS_INVALID_PARAMETER;
        uint32_t diskNum = 0u;
        uint64_t startLba = 0ULL;
        uint64_t volSecs = 0ULL;
        uint32_t secSize = 512u;
        {
            uint64_t f = lockIrqSave();
            if (volIndex < 1u || volIndex > MAX_STOR_VOLUMES || !m_vols[volIndex - 1u].inUse) {
                unlockIrqRestore(f);
                return STOR_STATUS_NO_SUCH_DEVICE;
            }
            const auto& v = m_vols[volIndex - 1u].info;
            diskNum  = v.diskNumber;
            startLba = v.startingLba;
            volSecs  = v.sectorCount;
            secSize  = v.sectorSize;
            if (relLba >= volSecs || static_cast<uint64_t>(sectorCount) > (volSecs - relLba)) {
                ++m_rawBoundsBlocks;
                unlockIrqRestore(f);
                return STOR_STATUS_END_OF_FILE;
            }
            unlockIrqRestore(f);
        }
        if (static_cast<uint64_t>(sectorCount) * secSize > dstCap) return STOR_STATUS_BUFFER_TOO_SMALL;
        return readSectorsUnlocked(diskNum, startLba + relLba, sectorCount, dst)
            ? STOR_STATUS_SUCCESS : STOR_STATUS_IO_DEVICE_ERROR;
    }

    uint32_t getLogicalDrivesMask() const noexcept {
        uint64_t f = lockIrqSave();
        uint32_t m = computeLogicalDrivesMaskLocked();
        unlockIrqRestore(f);
        return m;
    }

    void queryTelemetry(micant::abi::MicaStorageTelemetry* outTel) const noexcept {
        if (!outTel) return;
        zeroBytes(outTel, sizeof(*outTel));
        uint64_t f = lockIrqSave();
        outTel->magic           = micant::abi::MICA_STORAGE_59_MAGIC;
        outTel->wdkExportsTotal = 124u;
        for (uint32_t i = 0u; i < MAX_STOR_DISKS; ++i) {
            if (!m_disks[i].online) continue;
            ++outTel->registeredDisks;
            if (m_disks[i].desc.gptHeaderCrcOk && m_disks[i].desc.gptEntriesCrcOk) {
                ++outTel->gptPrimaryValidCount;
            }
            if (m_disks[i].desc.backupGptValid) {
                ++outTel->gptBackupValidCount;
            }
        }
        for (uint32_t i = 0u; i < MAX_STOR_MINIPORTS; ++i) {
            if (m_miniports[i].inUse) ++outTel->registeredMiniports;
        }
        for (uint32_t i = 0u; i < MAX_STOR_PARTITIONS; ++i) {
            if (m_parts[i].inUse) ++outTel->totalPartitions;
        }
        for (uint32_t i = 0u; i < MAX_STOR_VOLUMES; ++i) {
            if (m_vols[i].inUse) ++outTel->mountedVolumes;
        }
        for (uint32_t i = 0u; i < MAX_DOS_ALIASES; ++i) {
            if (m_aliases[i].inUse) ++outTel->activeDosAliases;
        }
        outTel->reclaimedDosAliases = m_reclaimedDosAliases;
        outTel->partmgrScans        = m_partmgrScans;
        outTel->rawBoundsBlocks     = m_rawBoundsBlocks;
        outTel->storportReads       = m_storportReads;
        outTel->storportWrites      = m_storportWrites;
        outTel->storportSrbCount    = m_storportSrbCount;
        outTel->mountmgrLookups     = m_mountmgrLookups;
        outTel->ntfsVolDataQueries  = m_ntfsVolDataQueries;
        outTel->storWdkCalls        = m_storWdkCalls;
        outTel->logicalDrivesMask   = computeLogicalDrivesMaskLocked();
        outTel->activeMountsTotal   = outTel->mountedVolumes + outTel->activeDosAliases;
        unlockIrqRestore(f);
    }

    // ------------------------------------------------------------------------
    // 6 Authentic Ring-0 WDK Storage Exports (118 -> 124)
    // ------------------------------------------------------------------------
    int32_t wdkStorPortRegisterMiniport(const micant::abi::MicaStorMiniportDesc* desc,
                                        void** outMiniportHandle) noexcept {
        if (!desc || !outMiniportHandle) return STOR_STATUS_INVALID_PARAMETER;
        *outMiniportHandle = nullptr;
        uint64_t f = lockIrqSave();
        ++m_storWdkCalls;
        for (uint32_t i = 0u; i < MAX_STOR_MINIPORTS; ++i) {
            if (!m_miniports[i].inUse) {
                m_miniports[i].inUse = true;
                m_miniports[i].generation = (m_miniports[i].generation + 1u) | 1u;
                m_miniports[i].desc = *desc;
                *outMiniportHandle = makeMiniportHandle(i, m_miniports[i].generation);
                unlockIrqRestore(f);
                return STOR_STATUS_SUCCESS;
            }
        }
        unlockIrqRestore(f);
        return STOR_STATUS_INSUFFICIENT_RES;
    }

    int32_t wdkStorPortUnregisterMiniport(void* miniportHandle) noexcept {
        uint32_t slot = 0u, gen = 0u;
        if (!decodeMiniportHandle(miniportHandle, slot, gen)) return STOR_STATUS_INVALID_PARAMETER;
        uint64_t f = lockIrqSave();
        ++m_storWdkCalls;
        if (!m_miniports[slot].inUse || m_miniports[slot].generation != gen) {
            unlockIrqRestore(f);
            return STOR_STATUS_OBJECT_NOT_FOUND;
        }
        m_miniports[slot].inUse = false;
        m_miniports[slot].desc = micant::abi::MicaStorMiniportDesc{};
        unlockIrqRestore(f);
        return STOR_STATUS_SUCCESS;
    }

    int32_t wdkStorPortExecuteSrb(micant::abi::MicaStorSrb* srb) noexcept {
        if (!srb) return STOR_STATUS_INVALID_PARAMETER;
        micant::abi::MicaStorDiskDescriptor dk{};
        bool diskOk = false;
        {
            uint64_t f = lockIrqSave();
            ++m_storWdkCalls;
            ++m_storportSrbCount;
            if (srb->diskNumber < MAX_STOR_DISKS && m_disks[srb->diskNumber].online) {
                dk = m_disks[srb->diskNumber].desc;
                diskOk = true;
            }
            unlockIrqRestore(f);
        }
        if (!diskOk) {
            srb->srbStatus = 0x04u; // SRB_STATUS_ERROR
            return STOR_STATUS_NO_SUCH_DEVICE;
        }

        srb->scsiStatus = 0x00u;
        if (srb->cdbOp == micant::abi::MICA_SCSIOP_INQUIRY) {
            if (!srb->dataBuffer || srb->dataTransferLen < 36u) return STOR_STATUS_BUFFER_TOO_SMALL;
            auto* b = static_cast<uint8_t*>(srb->dataBuffer);
            zeroBytes(b, 36u);
            b[0] = 0x00u; // Direct-access block device
            b[2] = 0x06u; // SPC-4
            b[3] = 0x02u; // Standard response format
            b[4] = 31u;   // Additional length
            copyBytes(b + 8u, "MicaNT  ", 8u);
            const char* prod = (dk.busType == micant::abi::MICA_BUS_TYPE_NVME)
                ? "NVMe 1.4 SSD    " : "AHCI SATA Disk  ";
            copyBytes(b + 16u, prod, 16u);
            copyBytes(b + 32u, "5900", 4u);
            srb->srbStatus = 0x01u;
            return STOR_STATUS_SUCCESS;
        }
        if (srb->cdbOp == micant::abi::MICA_SCSIOP_READ_CAPACITY16) {
            if (!srb->dataBuffer || srb->dataTransferLen < 12u) return STOR_STATUS_BUFFER_TOO_SMALL;
            auto* b = static_cast<uint8_t*>(srb->dataBuffer);
            uint32_t outSz = (srb->dataTransferLen >= 32u) ? 32u : 12u;
            zeroBytes(b, outSz);
            uint64_t lastLba = (dk.totalSectors > 0ULL) ? (dk.totalSectors - 1ULL) : 0ULL;
            for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>((lastLba >> ((7 - i) * 8)) & 0xFFu);
            uint32_t bsz = dk.sectorSize;
            b[8]  = static_cast<uint8_t>((bsz >> 24) & 0xFFu);
            b[9]  = static_cast<uint8_t>((bsz >> 16) & 0xFFu);
            b[10] = static_cast<uint8_t>((bsz >> 8) & 0xFFu);
            b[11] = static_cast<uint8_t>(bsz & 0xFFu);
            srb->srbStatus = 0x01u;
            return STOR_STATUS_SUCCESS;
        }
        if (srb->cdbOp == micant::abi::MICA_SCSIOP_READ16) {
            if (!srb->dataBuffer || srb->sectorCount == 0u || srb->sectorCount > 16u) {
                return STOR_STATUS_INVALID_PARAMETER;
            }
            if (srb->lba >= dk.totalSectors || srb->sectorCount > (dk.totalSectors - srb->lba)) {
                return STOR_STATUS_END_OF_FILE;
            }
            if (static_cast<uint64_t>(srb->sectorCount) * dk.sectorSize > srb->dataTransferLen) {
                return STOR_STATUS_BUFFER_TOO_SMALL;
            }
            bool ok = readSectorsUnlocked(srb->diskNumber, srb->lba, srb->sectorCount, srb->dataBuffer);
            srb->srbStatus = ok ? 0x01u : 0x04u;
            return ok ? STOR_STATUS_SUCCESS : STOR_STATUS_IO_DEVICE_ERROR;
        }
        if (srb->cdbOp == micant::abi::MICA_SCSIOP_WRITE16) {
            if (!srb->dataBuffer || srb->sectorCount == 0u || srb->sectorCount > 16u) {
                return STOR_STATUS_INVALID_PARAMETER;
            }
            if (srb->lba >= dk.totalSectors || srb->sectorCount > (dk.totalSectors - srb->lba)) {
                return STOR_STATUS_END_OF_FILE;
            }
            if (static_cast<uint64_t>(srb->sectorCount) * dk.sectorSize > srb->dataTransferLen) {
                return STOR_STATUS_BUFFER_TOO_SMALL;
            }
            bool ok = writeSectorsUnlocked(srb->diskNumber, srb->lba, srb->sectorCount, srb->dataBuffer);
            srb->srbStatus = ok ? 0x01u : 0x04u;
            return ok ? STOR_STATUS_SUCCESS : STOR_STATUS_IO_DEVICE_ERROR;
        }
        if (srb->cdbOp == micant::abi::MICA_SCSIOP_SYNCHRONIZE_CACHE10) {
            srb->srbStatus = 0x01u;
            return STOR_STATUS_SUCCESS;
        }
        srb->srbStatus = 0x04u;
        return STOR_STATUS_NOT_SUPPORTED;
    }

    int32_t wdkIoReadPartitionTableEx(uint32_t diskNumber, micant::abi::MicaDdkPartitionSummary* outSum) noexcept {
        if (!outSum) return STOR_STATUS_INVALID_PARAMETER;
        zeroBytes(outSum, sizeof(*outSum));
        if (!m_initialized) {
            (void)scanAllDisksAndMountVolumes();
        }
        uint64_t f = lockIrqSave();
        ++m_storWdkCalls;
        if (diskNumber >= MAX_STOR_DISKS || !m_disks[diskNumber].online) {
            unlockIrqRestore(f);
            return STOR_STATUS_NO_SUCH_DEVICE;
        }
        const auto& dk = m_disks[diskNumber].desc;
        outSum->diskNumber       = diskNumber;
        outSum->partitionStyle   = dk.partitionStyle;
        outSum->partitionCount   = dk.partitionCount;
        outSum->gptPrimaryCrcOk  = dk.gptHeaderCrcOk;
        outSum->gptEntriesCrcOk  = dk.gptEntriesCrcOk;
        outSum->backupGptValid   = dk.backupGptValid;
        outSum->totalDiskSectors = dk.totalSectors;
        outSum->sectorSize       = dk.sectorSize;
        for (uint32_t i = 0u; i < MAX_STOR_PARTITIONS; ++i) {
            if (m_parts[i].inUse && m_parts[i].info.diskNumber == diskNumber && m_parts[i].info.partitionNumber == 1u) {
                outSum->part1StartLba    = m_parts[i].info.startingLba;
                outSum->part1SectorCount = m_parts[i].info.sectorCount;
                uint32_t vi = m_parts[i].info.volumeIndex;
                if (vi >= 1u && vi <= MAX_STOR_VOLUMES && m_vols[vi - 1u].inUse) {
                    outSum->part1FsType = m_vols[vi - 1u].info.fsType;
                }
                break;
            }
        }
        unlockIrqRestore(f);
        return STOR_STATUS_SUCCESS;
    }

    int32_t wdkIoRegisterVolumeMount(const char* dosAlias, const char* targetNtDevice, uint32_t flags) noexcept {
        {
            uint64_t f = lockIrqSave();
            ++m_storWdkCalls;
            unlockIrqRestore(f);
        }
        return defineDosDevice(0u, flags, dosAlias, targetNtDevice);
    }

    int32_t wdkIoQueryVolumeInformation(uint32_t volumeIndex, micant::abi::MicaDdkVolumeQuery* outVol) noexcept {
        if (!outVol) return STOR_STATUS_INVALID_PARAMETER;
        zeroBytes(outVol, sizeof(*outVol));
        {
            uint64_t f = lockIrqSave();
            ++m_storWdkCalls;
            unlockIrqRestore(f);
        }
        micant::abi::MicaVolumeMountInfo vi{};
        int32_t st = queryVolumeByName(nullptr, volumeIndex, &vi);
        if (st != STOR_STATUS_SUCCESS) return st;
        outVol->volumeIndex   = vi.volumeIndex;
        outVol->diskNumber    = vi.diskNumber;
        outVol->fsType        = vi.fsType;
        outVol->clusterSize   = vi.clusterSize;
        outVol->startingLba   = vi.startingLba;
        outVol->sectorCount   = vi.sectorCount;
        outVol->totalClusters = vi.totalClusters;
        outVol->freeClusters  = vi.freeClusters;
        copyStrSafe(outVol->label, sizeof(outVol->label), vi.label);
        return STOR_STATUS_SUCCESS;
    }
};

} // namespace micant::km::storage_stack
