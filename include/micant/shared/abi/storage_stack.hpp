// ============================================================================
// MicaNT: Canonical Storage Stack, PartMgr, MountMgr & NTFS Volume ABI
// (include/micant/shared/abi/storage_stack.hpp — Milestone 59)
//
// Shared across Ring 0 (ntoskrnl.exe, storport.sys, partmgr.sys, mountmgr.sys,
// ntfs.sys, micadiag.sys) and Ring 3 (ntdll.dll, kernel32.dll, diskpart.exe,
// win32_storage_stack_test.exe).
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_STORAGE_59_MAGIC = 0x53543539u; // 'ST59'

// Canonical Windows NT Storage Bus Types (STORAGE_BUS_TYPE)
inline constexpr uint32_t MICA_BUS_TYPE_UNKNOWN = 0u;
inline constexpr uint32_t MICA_BUS_TYPE_SATA    = 11u;
inline constexpr uint32_t MICA_BUS_TYPE_VIRTUAL = 14u;
inline constexpr uint32_t MICA_BUS_TYPE_NVME    = 17u;

// Canonical NT Partition Styles (PARTITION_STYLE)
inline constexpr uint32_t MICA_PART_STYLE_MBR   = 0u;
inline constexpr uint32_t MICA_PART_STYLE_GPT   = 1u;
inline constexpr uint32_t MICA_PART_STYLE_RAW   = 2u;

// Canonical MicaNT Volume Filesystem Identifiers
inline constexpr uint32_t MICA_FS_TYPE_UNKNOWN  = 0u;
inline constexpr uint32_t MICA_FS_TYPE_NTFS     = 1u;
inline constexpr uint32_t MICA_FS_TYPE_EXT4     = 2u;
inline constexpr uint32_t MICA_FS_TYPE_FAT32    = 3u;
inline constexpr uint32_t MICA_FS_TYPE_RAW      = 4u;

// Standard Windows NT Storage / Volume / NTFS Control Codes
inline constexpr uint32_t MICA_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX    = 0x000700A0u;
inline constexpr uint32_t MICA_IOCTL_DISK_GET_DRIVE_LAYOUT_EX      = 0x00070050u;
inline constexpr uint32_t MICA_IOCTL_STORAGE_QUERY_PROPERTY        = 0x002D1400u;
inline constexpr uint32_t MICA_IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000u;
inline constexpr uint32_t MICA_IOCTL_MOUNTMGR_QUERY_POINTS         = 0x006D0008u;
inline constexpr uint32_t MICA_FSCTL_GET_NTFS_VOLUME_DATA          = 0x00090064u;
inline constexpr uint32_t MICA_FSCTL_IS_VOLUME_DIRTY               = 0x00090078u;

// Standard SCSI CDB Opcodes for StorPortExecuteSrb
inline constexpr uint8_t  MICA_SCSIOP_INQUIRY                      = 0x12u;
inline constexpr uint8_t  MICA_SCSIOP_SYNCHRONIZE_CACHE10          = 0x35u;
inline constexpr uint8_t  MICA_SCSIOP_READ16                       = 0x88u;
inline constexpr uint8_t  MICA_SCSIOP_WRITE16                      = 0x8Au;
inline constexpr uint8_t  MICA_SCSIOP_READ_CAPACITY16              = 0x9Eu;

// DefineDosDeviceW flags
inline constexpr uint32_t MICA_DDD_RAW_TARGET_PATH                 = 0x00000001u;
inline constexpr uint32_t MICA_DDD_REMOVE_DEFINITION               = 0x00000002u;
inline constexpr uint32_t MICA_DDD_EXACT_MATCH_ON_REMOVE           = 0x00000004u;

// Unified Syscall 0xE9 (NtStorageStackOpMica) Operations
inline constexpr uint32_t MICA_STOR_OP_ENUM_DISKS                  = 1u;
inline constexpr uint32_t MICA_STOR_OP_GET_DRIVE_LAYOUT            = 2u;
inline constexpr uint32_t MICA_STOR_OP_ENUM_VOLUMES                = 3u;
inline constexpr uint32_t MICA_STOR_OP_QUERY_VOLUME_BY_NAME        = 4u;
inline constexpr uint32_t MICA_STOR_OP_DEFINE_DOS_DEVICE           = 5u;
inline constexpr uint32_t MICA_STOR_OP_QUERY_DOS_DEVICE            = 6u;
inline constexpr uint32_t MICA_STOR_OP_STORAGE_IOCTL               = 7u;
inline constexpr uint32_t MICA_STOR_OP_RAW_VOLUME_READ             = 8u;
inline constexpr uint32_t MICA_STOR_OP_RESCAN_PARTITIONS           = 9u;
inline constexpr uint32_t MICA_STOR_OP_GET_LOGICAL_DRIVES          = 10u;

// Disk & Partition Flags
inline constexpr uint32_t MICA_DISK_FLAG_ONLINE                    = (1u << 0);
inline constexpr uint32_t MICA_DISK_FLAG_WRITABLE                  = (1u << 1);
inline constexpr uint32_t MICA_DISK_FLAG_MSIX_OR_MSI               = (1u << 2);
inline constexpr uint32_t MICA_PART_FLAG_MOUNTED                   = (1u << 0);
inline constexpr uint32_t MICA_PART_FLAG_BOOTABLE                  = (1u << 1);
inline constexpr uint32_t MICA_PART_FLAG_GPT_BASIC_DATA            = (1u << 2);
inline constexpr uint32_t MICA_VOL_FLAG_CASE_PRESERVED             = 0x00000002u;
inline constexpr uint32_t MICA_VOL_FLAG_UNICODE_ON_DISK            = 0x00000004u;
inline constexpr uint32_t MICA_VOL_FLAG_PERSISTENT_ACLS            = 0x00000008u;

#pragma pack(push, 1)

struct MicaStorDiskDescriptor {
    uint32_t diskNumber;
    uint32_t busType;                // MICA_BUS_TYPE_*
    uint32_t sectorSize;             // 512
    uint32_t flags;                  // MICA_DISK_FLAG_*
    uint64_t totalSectors;
    uint64_t totalBytes;
    uint32_t partitionStyle;         // MICA_PART_STYLE_*
    uint32_t partitionCount;
    uint32_t gptHeaderCrcOk;         // 1 if Primary GPT header IEEE CRC32 verified
    uint32_t gptEntriesCrcOk;        // 1 if Primary GPT partition entry array IEEE CRC32 verified
    uint32_t backupGptValid;         // 1 if Backup GPT header at last LBA verified
    uint32_t reserved0;
    uint8_t  diskGuid[16];
    char     model[32];
    char     serial[24];
};

struct MicaPartitionEntryInfo {
    uint32_t diskNumber;
    uint32_t partitionNumber;        // 1-based NT Partition number
    uint32_t partitionStyle;         // MICA_PART_STYLE_*
    uint32_t mbrType;                // 0xEE for GPT protective, 0x07 NTFS, 0x83 Linux, etc.
    uint64_t startingLba;
    uint64_t sectorCount;
    uint64_t attributes;
    uint32_t volumeIndex;            // 1-based HarddiskVolume<N>
    uint32_t flags;                  // MICA_PART_FLAG_*
    uint8_t  typeGuid[16];
    uint8_t  uniqueGuid[16];
    char     name[48];
};

struct MicaVolumeMountInfo {
    uint32_t volumeIndex;            // 1 = HarddiskVolume1 (C:), 2 = HarddiskVolume2 (E:)
    uint32_t diskNumber;
    uint32_t partitionNumber;
    uint32_t fsType;                 // MICA_FS_TYPE_*
    uint64_t startingLba;
    uint64_t sectorCount;
    uint32_t sectorSize;
    uint32_t clusterSize;
    uint64_t totalClusters;
    uint64_t freeClusters;
    uint32_t serialNumber;
    uint32_t flags;                  // MICA_VOL_FLAG_*
    char     ntDevicePath[32];       // e.g. "\Device\HarddiskVolume1"
    char     dosLink[32];            // e.g. "\DosDevices\C:"
    char     volumeGuid[48];         // e.g. "\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\"
    char     fsName[16];             // e.g. "NTFS" or "EXT4"
    char     label[32];              // e.g. "MicaNT_NTFS"
};

struct MicaNtfsVolumeData {
    uint64_t volumeSerialNumber;
    uint64_t numberSectors;
    uint64_t totalClusters;
    uint64_t freeClusters;
    uint64_t totalReserved;
    uint32_t bytesPerSector;
    uint32_t bytesPerCluster;
    uint32_t bytesPerFileRecordSegment;
    uint32_t clustersPerFileRecordSegment;
    uint64_t mftValidDataLength;
    uint64_t mftStartLcn;
    uint64_t mft2StartLcn;
    uint64_t mftZoneStart;
    uint64_t mftZoneEnd;
    uint32_t majorVersion;
    uint32_t minorVersion;
    uint32_t volumeFlags;
    uint32_t isDirty;
};

struct MicaStorageDiskExtent {
    uint32_t numberOfDiskExtents;
    uint32_t diskNumber;
    uint64_t startingOffset;         // Byte offset from start of physical disk
    uint64_t extentLength;           // Byte length of volume extent
};

struct MicaStorageOpReq {
    uint32_t op;                     // MICA_STOR_OP_*
    uint32_t flags;                  // Op-specific flags (e.g. MICA_DDD_*)
    uint32_t diskOrVolIndex;         // 0-based diskNumber or 1-based volumeIndex
    uint32_t ioctlCode;              // For MICA_STOR_OP_STORAGE_IOCTL
    uint64_t lbaOrOffset;            // For RAW_VOLUME_READ (partition-relative LBA)
    uint32_t countOrLen;             // Sector count or input length
    uint32_t outCount;               // Returned item count / byte count / logical drives mask
    uint64_t userOutPtr;             // Caller buffer for output struct/array/sectors
    uint32_t userOutCap;             // Capacity of userOutPtr in bytes
    uint32_t resultStatus;           // NTSTATUS echoed back
    char     nameA[40];              // Device/DOS name / volume lookup key
    char     nameB[40];              // Target NT device path (for DefineDosDevice)
};

struct MicaStorageTelemetry {
    uint32_t magic;                  // MICA_STORAGE_59_MAGIC ('ST59')
    uint32_t wdkExportsTotal;        // 124
    uint32_t registeredDisks;
    uint32_t registeredMiniports;
    uint32_t totalPartitions;
    uint32_t mountedVolumes;
    uint32_t activeDosAliases;
    uint32_t reclaimedDosAliases;
    uint32_t gptPrimaryValidCount;
    uint32_t gptBackupValidCount;
    uint32_t partmgrScans;
    uint32_t rawBoundsBlocks;
    uint64_t storportReads;
    uint64_t storportWrites;
    uint64_t storportSrbCount;
    uint64_t mountmgrLookups;
    uint64_t ntfsVolDataQueries;
    uint64_t storWdkCalls;
    uint32_t logicalDrivesMask;
    uint32_t activeMountsTotal;
    uint64_t reserved0;
    uint64_t reserved1;
    uint64_t reserved2;
};

#pragma pack(pop)

static_assert(sizeof(MicaStorDiskDescriptor) == 128, "MicaStorDiskDescriptor ABI mismatch");
static_assert(sizeof(MicaPartitionEntryInfo) == 128, "MicaPartitionEntryInfo ABI mismatch");
static_assert(sizeof(MicaVolumeMountInfo) == 224, "MicaVolumeMountInfo ABI mismatch");
static_assert(sizeof(MicaNtfsVolumeData) == 112, "MicaNtfsVolumeData ABI mismatch");
static_assert(sizeof(MicaStorageDiskExtent) == 24, "MicaStorageDiskExtent ABI mismatch");
static_assert(sizeof(MicaStorageOpReq) == 128, "MicaStorageOpReq ABI mismatch");
static_assert(sizeof(MicaStorageTelemetry) == 128, "MicaStorageTelemetry ABI mismatch");

} // namespace micant::abi
