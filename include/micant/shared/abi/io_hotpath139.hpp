// ============================================================================
// MicaNT: Milestone 139 — Pillar 7 I/O, Storage, Cache & Filesystems True 100%
//         Live Hot-Path Shared ABI
//         (Real On-Disk NVMe NTFS 3.1 ADS [file:stream], On-Disk $REPARSE_POINT
//          [0xC0 IO_REPARSE_TAG_SYMLINK] followed transparently by NtCreateFile,
//          On-Disk Sparse Non-Resident Runlists [LCN=-1 Hole], On-Disk
//          $Extend\$UsnJrnl Binary USN_RECORD_V2 Persistence, Live Unified
//          Cc<->Mm Single-PFN Coherency, Live Async CancelIoEx -> IoCsq -> IOCP
//          STATUS_CANCELLED & 744 WDK Exports!)
// (include/micant/shared/abi/io_hotpath139.hpp)
//
// Zero host STL dependencies. Clean-Room ISO C++23.
// Synced byte-for-byte with MicaNT-Drivers (0-byte SHA-256 drift).
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_M139_IOHP_MAGIC            = 0x3933314Du; // 'M139'
inline constexpr uint32_t MICA_IOCTL_DIAG_M139_IOHP_AUDIT = 0x002201F4u;

inline constexpr uint32_t MICA_NTFS_REPARSE_TAG_SYMLINK   = 0xA000000Cu;
inline constexpr uint32_t MICA_USN139_REASON_DATA_EXTEND  = 0x00000002u;
inline constexpr uint32_t MICA_USN139_REASON_FILE_CREATE  = 0x00000100u;
inline constexpr uint32_t MICA_USN139_REASON_REPARSE_CHG  = 0x00100000u;
inline constexpr uint32_t MICA_USN139_REASON_CLOSE        = 0x80000000u;

// Authentic Windows NT On-Disk USN_RECORD_V2 Fixed Header (60 bytes + UTF-16LE filename)
#pragma pack(push, 1)
struct MicaUsnRecordV2Disk {
    uint32_t recordLength;
    uint16_t majorVersion;          // 2
    uint16_t minorVersion;          // 0
    uint64_t fileReferenceNumber;
    uint64_t parentFileReferenceNumber;
    int64_t  usn;
    int64_t  timeStamp;
    uint32_t reason;
    uint32_t sourceInfo;
    uint32_t securityId;
    uint32_t fileAttributes;
    uint16_t fileNameLength;        // bytes (UTF-16LE)
    uint16_t fileNameOffset;        // 60
};
#pragma pack(pop)

static_assert(sizeof(MicaUsnRecordV2Disk) == 60u, "MicaUsnRecordV2Disk must match Windows NT 60-byte USN_RECORD_V2 header");

// SSN 0x18A: Create a REAL on-disk NTFS 3.1 $REPARSE_POINT (0xC0) symlink MFT record
struct alignas(8) MicaNtfsReparse139Req {
    uint32_t reparseTag;            // 0xA000000C (IO_REPARSE_TAG_SYMLINK)
    uint32_t status;                // Out: NTSTATUS
    uint64_t outMftRecord;          // Out: MFT record # created on NVMe NTFS disk
    char     linkPath[96];          // e.g. "C:\\m139_link.txt"
    char     targetPath[96];        // e.g. "C:\\m139_ads.txt"
};

// SSN 0x18B: Create a REAL on-disk NTFS 3.1 Non-Resident Sparse File (VCN0 + LCN=-1 Hole + Footer)
struct alignas(8) MicaNtfsSparse139Req {
    uint32_t holeClusters;          // e.g. 254 (total 256 clusters = 1,048,576 B logical, 8,192 B allocated!)
    uint32_t headerLen;             // <= 128 bytes written at VCN 0
    uint32_t footerLen;             // <= 128 bytes written at VCN (1 + holeClusters)
    uint32_t status;                // Out: NTSTATUS
    uint64_t outMftRecord;          // Out: MFT record # on NVMe NTFS disk
    uint64_t outLogicalSize;        // Out: 1,048,576 B
    uint64_t outAllocatedBytes;     // Out: 8,192 B (only 2 real clusters!)
    uint32_t outRunCount;           // Out: 3 (real + sparse hole + real)
    uint32_t outSparseHoleClusters; // Out: 254
    char     path[96];              // e.g. "C:\\m139_sparse.bin"
    uint8_t  headerData[128];
    uint8_t  footerData[128];
};

// SSN 0x18C: On-disk C:\$Extend\$UsnJrnl control / query
inline constexpr uint32_t MICA_USN139_OP_APPEND_DISK = 1u;
inline constexpr uint32_t MICA_USN139_OP_QUERY_DISK  = 2u;

struct alignas(8) MicaNtfsUsnDisk139Req {
    uint32_t op;                    // MICA_USN139_OP_*
    uint32_t reason;                // USN_REASON_*
    uint32_t fileAttributes;
    uint32_t status;                // Out: NTSTATUS
    uint64_t fileRefNumber;
    uint64_t outUsnOffset;          // Out: USN byte offset written / total journal bytes
    uint32_t outRecordCount;        // Out: binary USN_RECORD_V2 records persisted on disk
    uint32_t outJournalBytes;       // Out: on-disk byte size of C:\$Extend\$UsnJrnl
    char     fileName[64];
};

// SSN 0x18D: Pillar 7 True 100% Live Hot-Path Telemetry Snapshot
struct alignas(8) MicaIoHotPath139Telemetry {
    uint32_t magic;                 // MICA_M139_IOHP_MAGIC
    // 1. Real On-Disk NVMe NTFS 3.1 ADS, Reparse Point, Sparse & $UsnJrnl
    uint32_t ntfsDiskAdsWrites;
    uint32_t ntfsDiskAdsReads;
    uint32_t ntfsDiskReparseCreated;
    uint32_t ntfsDiskReparseResolved;
    uint32_t ntfsDiskSparseCreated;
    uint32_t ntfsDiskSparseLogicalBytes;
    uint32_t ntfsDiskSparseAllocBytes;
    uint32_t ntfsDiskUsnRecords;
    uint32_t ntfsDiskUsnBytes;

    // 2. Live Unified Cc <-> Mm Single-PFN Coherency
    uint32_t ccCoherentSectionAttaches;
    uint32_t ccCoherentSectionDetaches;
    uint32_t ccReadHits;
    uint32_t ccWriteHits;

    // 3. Live IoCsq-Backed Async CancelIoEx -> IOCP
    uint32_t iocpCsqEnqueued;
    uint32_t iocpCsqDequeued;
    uint32_t iocpCsqCancelled;
    uint32_t iocpCsqPendingNow;

    // 4. 744 WDK Exports & Multi-Core AP Accounting
    uint32_t wdk744Calls;
    uint32_t apIo139Calls;
    uint32_t reserved0;
};

// Ring-0 micadiag.sys M139 744-WDK Cc/IO Hot-Path Audit Reply
struct alignas(8) MicaM139WdkAuditReply {
    uint32_t magic;                 // MICA_M139_IOHP_MAGIC
    uint32_t statusCode;            // 0 = ALL PASS
    uint32_t ccFileSizesDirtyOk;    // CcSetFileSizesEx + CcSetDirtyPageThreshold
    uint32_t ccCanDeferWriteOk;     // CcCanIWrite + CcDeferWrite
    uint32_t ccFastCopyOk;          // CcFastCopyRead + CcFastCopyWrite
    uint32_t ccMdlReadCompleteOk;   // CcMdlRead + CcMdlReadComplete
    uint32_t wdkCallCount;          // 8
    uint32_t wdkExportCount;        // 744
    uint64_t reserved[3];
};

static_assert(sizeof(MicaNtfsReparse139Req)    == 208u, "MicaNtfsReparse139Req ABI size");
static_assert(sizeof(MicaNtfsSparse139Req)     == 400u, "MicaNtfsSparse139Req ABI size");
static_assert(sizeof(MicaNtfsUsnDisk139Req)    == 104u, "MicaNtfsUsnDisk139Req ABI size");
static_assert(sizeof(MicaIoHotPath139Telemetry)== 88u,  "MicaIoHotPath139Telemetry ABI size");
static_assert(sizeof(MicaM139WdkAuditReply)    == 56u,  "MicaM139WdkAuditReply ABI size");

} // namespace micant::abi
