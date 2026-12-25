// ============================================================================
// MicaNT: Canonical Windows 10/11 API-Set Schema v6 (PEB+0x68 ApiSetMap) &
//         Unmodified Win32 Scaling/Compatibility Telemetry ABI
// (include/micant/shared/abi/apiset.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, ucrtbase.dll, vcruntime140.dll, and native
//   Win32 applications:
//     - Binary-exact Windows 10/11 API_SET_NAMESPACE v6 (Version = 6) mapped
//       into every process's PEB+0x68 (ApiSetMap) at PEB+0x4000 (16 KiB)
//     - Freestanding v6 namespace serializer & case-insensitive prefix/version
//       resolver mapping api-ms-win-crt-*, api-ms-win-core-*,
//       api-ms-win-security-*, api-ms-win-service-*, api-ms-win-eventing-*,
//       and api-ms-win-shcore-* directly to live MicaNT System32 host DLLs
//     - Canonical MicaScalingCompatTelemetry (96 B) for SSN 0xF4
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// ============================================================================
// 1. Binary-Exact Windows 10/11 API-Set Schema v6 Structures (PEB+0x68)
// ============================================================================

inline constexpr uint32_t MICA_APISET_SCHEMA_VERSION_6 = 6u;
inline constexpr uint32_t MICA_APISET_ENTRY_SEALED     = 0x00000001u;

#pragma pack(push, 1)

struct MicaApiSetNamespaceV6 {
    uint32_t version;       // 6 (Windows 10/11 API-Set Schema v6)
    uint32_t size;          // Total serialized byte length of the namespace
    uint32_t flags;         // Namespace flags (0x01 = sealed)
    uint32_t count;         // Number of MicaApiSetNamespaceEntryV6 records
    uint32_t entryOffset;   // Byte offset from start of namespace to entries[]
    uint32_t hashOffset;    // Byte offset from start of namespace to hashes[]
    uint32_t hashFactor;    // Canonical Windows v6 hash multiplier (31)
};
static_assert(sizeof(MicaApiSetNamespaceV6) == 28, "API_SET_NAMESPACE v6 must be 28 bytes");

struct MicaApiSetNamespaceEntryV6 {
    uint32_t flags;         // Bit 0 = sealed
    uint32_t nameOffset;    // Offset to UTF-16LE contract name (without ".dll")
    uint32_t nameLength;    // Byte length of UTF-16LE contract name
    uint32_t hashedLength;  // Byte length up to last '-' (used for prefix hash/match)
    uint32_t valueOffset;   // Offset to MicaApiSetValueEntryV6[]
    uint32_t valueCount;    // Number of host mappings (1 for default host)
};
static_assert(sizeof(MicaApiSetNamespaceEntryV6) == 24, "API_SET_NAMESPACE_ENTRY v6 must be 24 bytes");

struct MicaApiSetValueEntryV6 {
    uint32_t flags;         // 0
    uint32_t nameOffset;    // Optional caller-alias override offset (0 = default)
    uint32_t nameLength;    // 0 for default mapping
    uint32_t valueOffset;   // Offset to UTF-16LE host DLL name (e.g., "ucrtbase.dll")
    uint32_t valueLength;   // Byte length of UTF-16LE host DLL name
};
static_assert(sizeof(MicaApiSetValueEntryV6) == 20, "API_SET_VALUE_ENTRY v6 must be 20 bytes");

struct MicaApiSetHashEntryV6 {
    uint32_t hash;          // Lowercase polynomial hash (factor=31) over hashedLength/2 chars
    uint32_t index;         // Index into entries[]
};
static_assert(sizeof(MicaApiSetHashEntryV6) == 8, "API_SET_HASH_ENTRY v6 must be 8 bytes");

// ============================================================================
// 2. Milestone 64 Scaling & Compatibility Telemetry (SSN 0xF4)
// ============================================================================

struct MicaScalingCompatTelemetry {
    uint32_t maxProcs;              // 32
    uint32_t maxPebLdrModules;      // 32
    uint32_t maxLowExeBytes;        // 1.5 MiB
    uint32_t maxLargeExeBytes;      // 16 MiB
    uint32_t maxDllArenaBytes;      // 8 MiB
    uint32_t apiSetVersion;         // 6
    uint32_t apiSetContractCount;   // 35
    uint32_t apiSetResolvesTotal;   // Cumulative API-Set contract resolutions
    uint32_t largeExeLoadsTotal;    // Cumulative EXEs > 256 KiB loaded cleanly
    uint32_t activeProcesses;       // Live CR3 processes
    uint32_t sysThreadsCreated;     // Total Ring-0 PsCreateSystemThread spawns
    uint32_t sysThreadsCompleted;   // Total Ring-0 system threads completed cleanly
    uint32_t sysThreadsActive;      // Currently active Ring-0 system threads
    uint32_t lookasideAllocs;       // Total ExAllocateFromNPagedLookasideList calls
    uint32_t lookasideFrees;        // Total ExFreeToNPagedLookasideList calls
    uint32_t mdlsAllocated;         // Total IoAllocateMdl calls
    uint32_t mdlsFreed;             // Total IoFreeMdl calls
    uint32_t wdkExportCount;        // 150
    uint32_t contextStructSize;     // 1232 (0x4D0 exact Win64 CONTEXT)
    uint32_t reserved[5];
};
static_assert(sizeof(MicaScalingCompatTelemetry) == 96, "MicaScalingCompatTelemetry must be 96 bytes");

#pragma pack(pop)

// ============================================================================
// 3. Canonical Windows 10/11 API-Set Contract Table (35 Contracts)
// ============================================================================

struct MicaApiSetStaticMapping {
    const char* contractName; // lowercase, without ".dll"
    const char* hostDll;      // lowercase, with ".dll"
};

inline constexpr MicaApiSetStaticMapping kMicaApiSetContracts[] = {
    // Universal C Runtime (UCRT) API-Sets -> ucrtbase.dll
    { "api-ms-win-crt-conio-l1-1-0",               "ucrtbase.dll" },
    { "api-ms-win-crt-convert-l1-1-0",             "ucrtbase.dll" },
    { "api-ms-win-crt-environment-l1-1-0",         "ucrtbase.dll" },
    { "api-ms-win-crt-filesystem-l1-1-0",          "ucrtbase.dll" },
    { "api-ms-win-crt-heap-l1-1-0",                "ucrtbase.dll" },
    { "api-ms-win-crt-locale-l1-1-0",              "ucrtbase.dll" },
    { "api-ms-win-crt-math-l1-1-0",                "ucrtbase.dll" },
    { "api-ms-win-crt-multibyte-l1-1-0",           "ucrtbase.dll" },
    { "api-ms-win-crt-private-l1-1-0",             "ucrtbase.dll" },
    { "api-ms-win-crt-process-l1-1-0",             "ucrtbase.dll" },
    { "api-ms-win-crt-runtime-l1-1-0",             "ucrtbase.dll" },
    { "api-ms-win-crt-stdio-l1-1-0",               "ucrtbase.dll" },
    { "api-ms-win-crt-string-l1-1-0",              "ucrtbase.dll" },
    { "api-ms-win-crt-time-l1-1-0",                "ucrtbase.dll" },
    { "api-ms-win-crt-utility-l1-1-0",             "ucrtbase.dll" },

    // Core Win32 Kernel/Base API-Sets -> kernel32.dll / ntdll.dll
    { "api-ms-win-core-console-l1-1-0",            "kernel32.dll" },
    { "api-ms-win-core-debug-l1-1-0",              "kernel32.dll" },
    { "api-ms-win-core-errorhandling-l1-1-0",      "kernel32.dll" },
    { "api-ms-win-core-file-l1-2-0",               "kernel32.dll" },
    { "api-ms-win-core-handle-l1-1-0",             "kernel32.dll" },
    { "api-ms-win-core-heap-l1-2-0",               "kernel32.dll" },
    { "api-ms-win-core-interlocked-l1-1-0",        "kernel32.dll" },
    { "api-ms-win-core-libraryloader-l1-2-0",      "kernel32.dll" },
    { "api-ms-win-core-localization-l1-2-0",       "kernel32.dll" },
    { "api-ms-win-core-memory-l1-1-0",             "kernel32.dll" },
    { "api-ms-win-core-memory-l1-1-6",             "kernel32.dll" },
    { "api-ms-win-core-processthreads-l1-1-0",     "kernel32.dll" },
    { "api-ms-win-core-profile-l1-1-0",            "kernel32.dll" },
    { "api-ms-win-core-rtlsupport-l1-1-0",         "ntdll.dll"    },
    { "api-ms-win-core-string-l1-1-0",             "kernel32.dll" },
    { "api-ms-win-core-synch-l1-2-0",              "kernel32.dll" },
    { "api-ms-win-core-sysinfo-l1-1-0",            "kernel32.dll" },
    { "api-ms-win-core-util-l1-1-0",               "kernel32.dll" },

    // Security, Service, Eventing, RPC, Shell, Terminal Services, LAN Manager, PnP, Power, DNS, Trust, COM/WinRT & DWM/DXGI API-Sets
    { "api-ms-win-accessibility-oleacc-l1-1-0",    "oleacc.dll"   },
    { "api-ms-win-core-com-l1-1-0",                "combase.dll"  },
    { "api-ms-win-core-compression-l1-1-0",        "cabinet.dll"  },
    { "api-ms-win-core-dns-l1-1-0",                "dnsapi.dll"   },
    { "api-ms-win-core-power-l1-1-0",              "powrprof.dll" },
    { "api-ms-win-core-rpc-l1-1-0",                "rpcrt4.dll"   },
    { "api-ms-win-core-wer-l1-1-0",                "wer.dll"      },
    { "api-ms-win-core-winrt-error-l1-1-0",        "combase.dll"  },
    { "api-ms-win-core-winrt-l1-1-0",              "combase.dll"  },
    { "api-ms-win-core-winrt-string-l1-1-0",       "combase.dll"  },
    { "api-ms-win-core-wts-l1-1-0",                "wtsapi32.dll" },
    { "api-ms-win-d2d1-l1-1-0",                    "d2d1.dll"     },
    { "api-ms-win-d3d11-l1-1-0",                   "d3d11.dll"    },
    { "api-ms-win-d3d12-l1-1-0",                   "d3d12.dll"    },
    { "api-ms-win-devices-bluetooth-l1-1-0",       "bluetoothapis.dll" },
    { "api-ms-win-devices-config-l1-1-1",          "setupapi.dll" },
    { "api-ms-win-devices-config-l1-1-2",          "cfgmgr32.dll" },
    { "api-ms-win-dsound-l1-1-0",                  "dsound.dll"   },
    { "api-ms-win-dwmapi-l1-1-0",                  "dwmapi.dll"   },
    { "api-ms-win-dwrite-l1-1-0",                  "dwrite.dll"   },
    { "api-ms-win-dxgi-l1-1-0",                    "dxgi.dll"     },
    { "api-ms-win-eventing-consumer-l1-1-0",       "wevtapi.dll"  },
    { "api-ms-win-eventing-provider-l1-1-0",       "advapi32.dll" },
    { "api-ms-win-eventlog-legacy-l1-1-0",         "advapi32.dll" },
    { "api-ms-win-color-mscms-l1-1-0",             "mscms.dll"    },
    { "api-ms-win-core-normalization-l1-1-0",      "normaliz.dll" },
    { "api-ms-win-core-imagehlp-l1-1-0",           "imagehlp.dll" },
    { "api-ms-win-d3d9-l1-1-0",                    "d3d9.dll"     },
    { "api-ms-win-devices-dinput8-l1-1-0",         "dinput8.dll"  },
    { "api-ms-win-opengl-l1-1-0",                  "opengl32.dll" },
    { "api-ms-win-mf-mfplat-l1-1-0",               "mfplat.dll"   },
    { "api-ms-win-msi-l1-1-0",                     "msi.dll"      },
    { "api-ms-win-tapi-l1-1-0",                    "tapi32.dll"   },
    { "api-ms-win-net-snmpapi-l1-1-0",             "snmpapi.dll"  },
    { "api-ms-win-d3dcompiler-l1-1-0",             "d3dcompiler_47.dll" },
    { "api-ms-win-core-xmllite-l1-1-0",            "xmllite.dll"  },
    { "api-ms-win-storage-fltlib-l1-1-0",          "fltlib.dll"   },
    { "api-ms-win-net-fwpuclnt-l1-1-0",            "fwpuclnt.dll" },
    { "api-ms-win-audio-xaudio2-l1-1-0",           "xaudio2_9.dll"},
    { "api-ms-win-net-wldap32-l1-1-0",             "wldap32.dll"  },
    { "api-ms-win-data-odbc32-l1-1-0",             "odbc32.dll"   },
    { "api-ms-win-devices-winusb-l1-1-0",          "winusb.dll"   },
    { "api-ms-win-mm-msacm32-l1-1-0",              "msacm32.dll"  },
    { "api-ms-win-opengl-glu32-l1-1-0",            "glu32.dll"    },
    { "api-ms-win-d3d10-l1-1-0",                   "d3d10.dll"    },
    { "api-ms-win-storage-clfsw32-l1-1-0",         "clfsw32.dll"  },
    { "api-ms-win-gdi-usp10-l1-1-0",               "usp10.dll"    },
    { "api-ms-win-mm-msvfw32-l1-1-0",              "msvfw32.dll"  },
    { "api-ms-win-ds-ntdsapi-l1-1-0",              "ntdsapi.dll"  },
    { "api-ms-win-core-lz32-l1-1-0",               "lz32.dll"     },
    { "api-ms-win-core-restartmanager-l1-1-0",     "rstrtmgr.dll" },
    { "api-ms-win-security-slc-l1-1-0",            "slc.dll"      },
    { "api-ms-win-core-sfc-l1-1-0",                "sfc.dll"      },
    { "api-ms-win-net-sensapi-l1-1-0",             "sensapi.dll"  },
    { "api-ms-win-data-esent-l1-1-0",              "esent.dll"    },
    { "api-ms-win-eventing-tdh-l1-1-0",            "tdh.dll"      },
    { "api-ms-win-dx-dxva2-l1-1-0",                "dxva2.dll"    },
    { "api-ms-win-imaging-wic-l1-1-0",             "windowscodecs.dll" },
    { "api-ms-win-gdi-gdiplus-l1-1-0",             "gdiplus.dll"  },
    { "api-ms-win-security-cryptui-l1-1-0",        "cryptui.dll"  },
    { "api-ms-win-gdi-t2embed-l1-1-0",             "t2embed.dll"  },
    { "api-ms-win-core-faultrep-l1-1-0",           "faultrep.dll" },
    { "api-ms-win-ole-oledlg-l1-1-0",              "oledlg.dll"   },
    { "api-ms-win-routing-rtutils-l1-1-0",         "rtutils.dll"  },
    { "api-ms-win-snmp-mgmtapi-l1-1-0",            "mgmtapi.dll"  },
    { "api-ms-win-core-srclient-l1-1-0",           "srclient.dll" },
    { "api-ms-win-security-tbs-l1-1-0",            "tbs.dll"      },
    { "api-ms-win-security-wscapi-l1-1-0",         "wscapi.dll"   },
    { "api-ms-win-fs-davclnt-l1-1-0",              "davclnt.dll"  },
    { "api-ms-win-fs-cscapi-l1-1-0",               "cscapi.dll"   },
    { "api-ms-win-devices-newdev-l1-1-0",          "newdev.dll"   },
    { "api-ms-win-perf-loadperf-l1-1-0",           "loadperf.dll" },
    { "api-ms-win-data-odbccp32-l1-1-0",           "odbccp32.dll" },
    { "api-ms-win-print-prntvpt-l1-1-0",           "prntvpt.dll"  },
    { "api-ms-win-media-msdmo-l1-1-0",             "msdmo.dll"    },
    { "api-ms-win-graphics-ddraw-l1-1-0",          "ddraw.dll"    },
    { "api-ms-win-graphics-dcomp-l1-1-0",          "dcomp.dll"    },
    { "api-ms-win-graphics-dciman32-l1-1-0",       "dciman32.dll" },
    { "api-ms-win-shcore-hlink-l1-1-0",            "hlink.dll"    },
    { "api-ms-win-color-icm32-l1-1-0",             "icm32.dll"    },
    { "api-ms-win-storage-txfw32-l1-1-0",          "txfw32.dll"   },
    { "api-ms-win-policy-gpedit-l1-1-0",           "gpedit.dll"   },
    { "api-ms-win-media-avicap32-l1-1-0",          "avicap32.dll" },
    { "api-ms-win-shell-shfolder-l1-1-0",          "shfolder.dll" },
    { "api-ms-win-shlwapi-url-l1-1-0",             "url.dll"      },
    { "api-ms-win-ras-rasdlg-l1-1-0",              "rasdlg.dll"   },
    { "api-ms-win-security-scarddlg-l1-1-0",       "scarddlg.dll" },
    { "api-ms-win-messaging-mqrt-l1-1-0",          "mqrt.dll"     },
    { "api-ms-win-net-qwave-l1-1-0",               "qwave.dll"    },
    { "api-ms-win-net-ndfapi-l1-1-0",              "ndfapi.dll"   },
    { "api-ms-win-security-aclui-l1-1-0",          "aclui.dll"    },
    { "api-ms-win-ds-activeds-l1-1-0",             "activeds.dll" },
    { "api-ms-win-cluster-clusapi-l1-1-0",         "clusapi.dll"  },
    { "api-ms-win-net-traffic-l1-1-0",             "traffic.dll"  },
    { "api-ms-win-webservices-l1-1-0",             "webservices.dll" },
    { "api-ms-win-print-compstui-l1-1-0",          "compstui.dll"    },
    { "api-ms-win-net-wsock32-l1-1-0",             "wsock32.dll"     },
    { "api-ms-win-media-mfreadwrite-l1-1-0",       "mfreadwrite.dll" },
    { "api-ms-win-deploy-wdsclientapi-l1-1-0",     "wdsclientapi.dll"},
    { "api-ms-win-media-evr-l1-1-0",               "evr.dll"         },
    { "api-ms-win-net-p2p-l1-1-0",                 "p2p.dll"         },
    { "api-ms-win-security-schannel-l1-1-0",       "schannel.dll"    },
    { "api-ms-win-media-mf-l1-1-0",                "mf.dll"          },
    { "api-ms-win-net-ntlanman-l1-1-0",            "ntlanman.dll"    },
    { "api-ms-win-imaging-sti-l1-1-0",             "sti.dll"         },
    { "api-ms-win-security-samlib-l1-1-0",         "samlib.dll"      },
    { "api-ms-win-net-p2pgraph-l1-1-0",            "p2pgraph.dll"    },
    { "api-ms-win-net-mprapi-l1-1-0",              "mprapi.dll"      },
    { "api-ms-win-security-dpapi-l1-1-0",          "dpapi.dll"       },
    { "api-ms-win-net-dhcpcsvc6-l1-1-0",           "dhcpcsvc6.dll"   },
    { "api-ms-win-media-ksuser-l1-1-0",            "ksuser.dll"      },
    { "api-ms-win-debug-dbgeng-l1-1-0",            "dbgeng.dll"      },
    { "api-ms-win-media-avifil32-l1-1-0",          "avifil32.dll"    },
    { "api-ms-win-rpc-rpcns4-l1-1-0",              "rpcns4.dll"      },
    { "api-ms-win-net-rtm-l1-1-0",                 "rtm.dll"         },
    { "api-ms-win-servicing-mspatcha-l1-1-0",      "mspatcha.dll"    },
    { "api-ms-win-mail-mapi32-l1-1-0",             "mapi32.dll"      },
    { "api-ms-win-gaming-xinput9-1-0-l1-1-0",      "xinput9_1_0.dll" },
    { "api-ms-win-audio-xaudio2_8-l1-1-0",         "xaudio2_8.dll"   },
    { "api-ms-win-graphics-d3dcompiler43-l1-1-0",  "d3dcompiler_43.dll" },
    { "api-ms-win-gaming-xinput13-l1-1-0",         "xinput1_3.dll"   },
    { "api-ms-win-security-sspicli-l1-1-0",        "sspicli.dll"     },
    { "api-ms-win-mgmt-mi-l1-1-0",                 "mi.dll"          },
    { "api-ms-win-ui-uiautomation-l1-1-0",         "uiautomationcore.dll" },
    { "api-ms-win-gaming-dinput-l1-1-0",           "dinput.dll"      },
    { "api-ms-win-media-quartz-l1-1-0",            "quartz.dll"      },
    { "api-ms-win-graphics-d3dxof-l1-1-0",         "d3dxof.dll"      },
    { "api-ms-win-security-cryptsp-l1-1-0",        "cryptsp.dll"     },
    { "api-ms-win-graphics-d3dcompiler46-l1-1-0",  "d3dcompiler_46.dll" },
    { "api-ms-win-gaming-xinput12-l1-1-0",         "xinput1_2.dll"   },
    { "api-ms-win-graphics-d3dcompiler42-l1-1-0",  "d3dcompiler_42.dll" },
    { "api-ms-win-gaming-xinput11-l1-1-0",         "xinput1_1.dll"   },
    { "api-ms-win-servicing-sfc-os-l1-1-0",        "sfc_os.dll"      },
    { "api-ms-win-security-mscat32-l1-1-0",        "mscat32.dll"     },
    { "api-ms-win-graphics-d3dcompiler41-l1-1-0",  "d3dcompiler_41.dll" },
    { "api-ms-win-gaming-dpnet-l1-1-0",            "dpnet.dll"       },
    { "api-ms-win-directory-ntdsbcli-l1-1-0",      "ntdsbcli.dll"    },
    { "api-ms-win-diagnostics-wmi-l1-1-0",         "wmi.dll"         },
    { "api-ms-win-graphics-d3dcompiler40-l1-1-0",  "d3dcompiler_40.dll" },
    { "api-ms-win-directory-dsuiext-l1-1-0",       "dsuiext.dll"     },
    { "api-ms-win-ui-riched20-l1-1-0",             "riched20.dll"    },
    { "api-ms-win-data-odbcbcp-l1-1-0",            "odbcbcp.dll"     },
    { "api-ms-win-graphics-d3dcompiler39-l1-1-0",  "d3dcompiler_39.dll" },
    { "api-ms-win-net-icmp-l1-1-0",                "icmp.dll"        },
    { "api-ms-win-storage-vssapi-l1-1-0",          "vssapi.dll"      },
    { "api-ms-win-ole-iprop-l1-1-0",               "iprop.dll"       },
    { "api-ms-win-graphics-d3dcompiler38-l1-1-0",  "d3dcompiler_38.dll" },
    { "api-ms-win-graphics-d3dx9-43-l1-1-0",       "d3dx9_43.dll"    },
    { "api-ms-win-security-pstorec-l1-1-0",        "pstorec.dll"     },
    { "api-ms-win-ui-msftedit-l1-1-0",             "msftedit.dll"    },
    { "api-ms-win-graphics-d3dcompiler37-l1-1-0",  "d3dcompiler_37.dll" },
    { "api-ms-win-graphics-d3dx9-42-l1-1-0",       "d3dx9_42.dll"    },
    { "api-ms-win-compute-core-l1-1-0",            "computecore.dll" },
    { "api-ms-win-compute-network-l1-1-0",         "computenetwork.dll" },
    { "api-ms-win-graphics-d3dx9-41-l1-1-0",       "d3dx9_41.dll"    },
    { "api-ms-win-compute-storage-l1-1-0",         "computestorage.dll" },
    { "api-ms-win-hyperv-platform-l1-1-0",         "winhvplatform.dll" },
    { "api-ms-win-security-webauthn-l1-1-0",       "webauthn.dll"    },
    { "api-ms-win-graphics-d3dx9-40-l1-1-0",       "d3dx9_40.dll"    },
    { "api-ms-win-hyperv-emulation-l1-1-0",        "winhvemulation.dll" },
    { "api-ms-win-security-msdrm-l1-1-0",          "msdrm.dll"       },
    { "api-ms-win-servicing-dismapi-l1-1-0",       "dismapi.dll"     },
    { "api-ms-win-graphics-d3dx9-39-l1-1-0",       "d3dx9_39.dll"    },
    { "api-ms-win-wsl-api-l1-1-0",                 "wslapi.dll"      },
    { "api-ms-win-audio-xapofx15-l1-1-0",          "xapofx1_5.dll"   },
    { "api-ms-win-audio-x3daudio17-l1-1-0",        "x3daudio1_7.dll" },
    { "api-ms-win-graphics-d3dx9-38-l1-1-0",       "d3dx9_38.dll"    },
    { "api-ms-win-mm-mfplay-l1-1-0",               "mfplay.dll"      },
    { "api-ms-win-security-bcryptprimitives-l1-1-0", "bcryptprimitives.dll" },
    { "api-ms-win-gaming-xinputuap-l1-1-0",        "xinputuap.dll"   },
    { "api-ms-win-graphics-d3dx11-43-l1-1-0",      "d3dx11_43.dll"   },
    { "api-ms-win-ai-directml-l1-1-0",             "directml.dll"    },
    { "api-ms-win-graphics-d3dx10-43-l1-1-0",      "d3dx10_43.dll"   },
    { "api-ms-win-security-cryptbase-l1-1-0",      "cryptbase.dll"   },
    { "api-ms-win-gdi-msimg32-l1-1-0",             "msimg32.dll"  },
    { "api-ms-win-hid-user-l1-1-0",                "hid.dll"      },
    { "api-ms-win-http-httpapi-l1-1-0",            "httpapi.dll"  },
    { "api-ms-win-imm-l1-1-0",                     "imm32.dll"    },
    { "api-ms-win-ktmw32-l1-1-0",                  "ktmw32.dll"   },
    { "api-ms-win-mm-avrt-l1-1-0",                 "avrt.dll"     },
    { "api-ms-win-mpr-l1-1-0",                     "mpr.dll"      },
    { "api-ms-win-net-dhcpcsvc-l1-1-0",            "dhcpcsvc.dll" },
    { "api-ms-win-net-lanman-l1-1-0",              "netapi32.dll" },
    { "api-ms-win-net-mswsock-l1-1-0",             "mswsock.dll"  },
    { "api-ms-win-net-rasapi-l1-1-0",              "rasapi32.dll" },
    { "api-ms-win-net-wlanapi-l1-1-0",             "wlanapi.dll"  },
    { "api-ms-win-perf-pdh-l1-1-0",                "pdh.dll"      },
    { "api-ms-win-propsys-l1-1-0",                 "propsys.dll"  },
    { "api-ms-win-security-authz-l1-1-0",          "authz.dll"    },
    { "api-ms-win-security-base-l1-1-0",           "advapi32.dll" },
    { "api-ms-win-security-credui-l1-1-0",         "credui.dll"   },
    { "api-ms-win-security-cryptnet-l1-1-0",       "cryptnet.dll" },
    { "api-ms-win-security-ncrypt-l1-1-0",         "ncrypt.dll"   },
    { "api-ms-win-security-sspi-l1-1-0",           "secur32.dll"  },
    { "api-ms-win-security-trust-l1-1-0",          "wintrust.dll" },
    { "api-ms-win-security-winscard-l1-1-0",       "winscard.dll" },
    { "api-ms-win-service-management-l1-1-0",      "advapi32.dll" },
    { "api-ms-win-shcore-path-l1-1-0",             "shlwapi.dll"  },
    { "api-ms-win-shcore-scaling-l1-1-1",          "shcore.dll"   },
    { "api-ms-win-storage-virtdisk-l1-1-0",        "virtdisk.dll" },
    { "api-ms-win-urlmon-l1-1-0",                  "urlmon.dll"   },
    { "api-ms-win-uxtheme-themes-l1-1-0",          "uxtheme.dll"  },
    { "api-ms-win-wininet-l1-1-0",                 "wininet.dll"  },
    { "api-ms-win-xinput-l1-4-0",                  "xinput1_4.dll"},
};

inline constexpr uint32_t MICA_APISET_CONTRACT_COUNT =
    static_cast<uint32_t>(sizeof(kMicaApiSetContracts) / sizeof(kMicaApiSetContracts[0]));

// ============================================================================
// 4. Freestanding Binary v6 Serializer & Resolver Helpers
// ============================================================================

inline char apiSetLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline size_t apiSetStrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n] != '\0') ++n;
    return n;
}

inline bool apiSetStartsWithIgnoreCase(const char* s, const char* prefix) noexcept {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s == '\0' || apiSetLowerAscii(*s) != apiSetLowerAscii(*prefix)) return false;
        ++s;
        ++prefix;
    }
    return true;
}

inline bool isApiSetContractName(const char* dllName) noexcept {
    return apiSetStartsWithIgnoreCase(dllName, "api-ms-win-") ||
           apiSetStartsWithIgnoreCase(dllName, "ext-ms-win-");
}

// Compute canonical Windows v6 hashed character count (everything before the final '-').
inline size_t apiSetHashedCharCount(const char* name, size_t len) noexcept {
    size_t lastDash = len;
    for (size_t i = len; i > 0; --i) {
        if (name[i - 1] == '-') {
            lastDash = i - 1;
            break;
        }
    }
    return lastDash;
}

inline uint32_t apiSetHashAscii(const char* name, size_t charCount, uint32_t factor = 31u) noexcept {
    uint32_t h = 0u;
    for (size_t i = 0; i < charCount; ++i) {
        uint32_t c = static_cast<uint32_t>(static_cast<unsigned char>(apiSetLowerAscii(name[i])));
        h = h * factor + c;
    }
    return h;
}

/**
 * @brief Serialize a genuine Windows 10/11 API_SET_NAMESPACE v6 binary table
 *        into a Ring-3 PEB buffer (e.g. PEB+0x4000, 16 KiB).
 * @return Total bytes written (0 on failure).
 */
inline uint32_t buildApiSetNamespaceV6(uint8_t* dstBuf, size_t dstCap) noexcept {
    if (!dstBuf || dstCap < 4096u) return 0u;
    constexpr uint32_t count = MICA_APISET_CONTRACT_COUNT;
    constexpr uint32_t hashFactor = 31u;

    const uint32_t entryOff = sizeof(MicaApiSetNamespaceV6);
    const uint32_t valOff   = entryOff + count * sizeof(MicaApiSetNamespaceEntryV6);
    const uint32_t hashOff  = valOff   + count * sizeof(MicaApiSetValueEntryV6);
    uint32_t strCursor      = (hashOff + count * sizeof(MicaApiSetHashEntryV6) + 3u) & ~3u;
    if (strCursor >= dstCap) return 0u;

    for (size_t i = 0; i < dstCap; ++i) dstBuf[i] = 0u;

    auto* hdr     = reinterpret_cast<MicaApiSetNamespaceV6*>(dstBuf);
    auto* entries = reinterpret_cast<MicaApiSetNamespaceEntryV6*>(dstBuf + entryOff);
    auto* values  = reinterpret_cast<MicaApiSetValueEntryV6*>(dstBuf + valOff);
    auto* hashes  = reinterpret_cast<MicaApiSetHashEntryV6*>(dstBuf + hashOff);

    hdr->version     = MICA_APISET_SCHEMA_VERSION_6;
    hdr->flags       = MICA_APISET_ENTRY_SEALED;
    hdr->count       = count;
    hdr->entryOffset = entryOff;
    hdr->hashOffset  = hashOff;
    hdr->hashFactor  = hashFactor;

    for (uint32_t i = 0; i < count; ++i) {
        const char* cname = kMicaApiSetContracts[i].contractName;
        const char* hname = kMicaApiSetContracts[i].hostDll;
        const size_t cLen = apiSetStrLen(cname);
        const size_t hLen = apiSetStrLen(hname);
        const size_t cBytes = cLen * 2u;
        const size_t hBytes = hLen * 2u;

        if (strCursor + cBytes + 4u + hBytes + 4u > dstCap) return 0u;

        const uint32_t cOff = strCursor;
        auto* cDst = reinterpret_cast<uint16_t*>(dstBuf + cOff);
        for (size_t k = 0; k < cLen; ++k) {
            cDst[k] = static_cast<uint16_t>(static_cast<unsigned char>(cname[k]));
        }
        strCursor = (cOff + static_cast<uint32_t>(cBytes) + 2u + 3u) & ~3u;

        const uint32_t hOff = strCursor;
        auto* hDst = reinterpret_cast<uint16_t*>(dstBuf + hOff);
        for (size_t k = 0; k < hLen; ++k) {
            hDst[k] = static_cast<uint16_t>(static_cast<unsigned char>(hname[k]));
        }
        strCursor = (hOff + static_cast<uint32_t>(hBytes) + 2u + 3u) & ~3u;

        const size_t hashedChars = apiSetHashedCharCount(cname, cLen);
        entries[i].flags        = MICA_APISET_ENTRY_SEALED;
        entries[i].nameOffset   = cOff;
        entries[i].nameLength   = static_cast<uint32_t>(cBytes);
        entries[i].hashedLength = static_cast<uint32_t>(hashedChars * 2u);
        entries[i].valueOffset  = valOff + i * sizeof(MicaApiSetValueEntryV6);
        entries[i].valueCount   = 1u;

        values[i].flags       = 0u;
        values[i].nameOffset  = 0u;
        values[i].nameLength  = 0u;
        values[i].valueOffset = hOff;
        values[i].valueLength = static_cast<uint32_t>(hBytes);

        hashes[i].hash  = apiSetHashAscii(cname, hashedChars, hashFactor);
        hashes[i].index = i;
    }

    // Sort hash table ascending by hash for binary-search compatibility with Windows ntdll!
    for (uint32_t i = 1; i < count; ++i) {
        MicaApiSetHashEntryV6 key = hashes[i];
        uint32_t j = i;
        while (j > 0 && hashes[j - 1].hash > key.hash) {
            hashes[j] = hashes[j - 1];
            --j;
        }
        hashes[j] = key;
    }

    hdr->size = strCursor;
    return strCursor;
}

/**
 * @brief Resolve an API-Set DLL name directly against a serialized binary v6
 *        API_SET_NAMESPACE (e.g., mapped at PEB+0x68).
 */
inline bool resolveApiSetV6InNamespace(
    const uint8_t* nsBase,
    const char* dllNameAscii,
    char* outHostDll,
    size_t outCap
) noexcept {
    if (!nsBase || !dllNameAscii || !outHostDll || outCap < 8u) return false;
    if (!isApiSetContractName(dllNameAscii)) return false;

    const auto* hdr = reinterpret_cast<const MicaApiSetNamespaceV6*>(nsBase);
    if (hdr->version != MICA_APISET_SCHEMA_VERSION_6 || hdr->count == 0u || hdr->size < sizeof(MicaApiSetNamespaceV6)) {
        return false;
    }

    // Strip optional ".dll" suffix
    size_t rawLen = apiSetStrLen(dllNameAscii);
    if (rawLen >= 4u &&
        dllNameAscii[rawLen - 4] == '.' &&
        apiSetLowerAscii(dllNameAscii[rawLen - 3]) == 'd' &&
        apiSetLowerAscii(dllNameAscii[rawLen - 2]) == 'l' &&
        apiSetLowerAscii(dllNameAscii[rawLen - 1]) == 'l') {
        rawLen -= 4u;
    }

    const size_t queryHashedChars = apiSetHashedCharCount(dllNameAscii, rawLen);
    const uint32_t queryHash = apiSetHashAscii(dllNameAscii, queryHashedChars, hdr->hashFactor ? hdr->hashFactor : 31u);

    const auto* entries = reinterpret_cast<const MicaApiSetNamespaceEntryV6*>(nsBase + hdr->entryOffset);
    const auto* hashes  = reinterpret_cast<const MicaApiSetHashEntryV6*>(nsBase + hdr->hashOffset);

    // Binary search in sorted hash table (matching Windows ntdll ApiSetpSearchForApiSet)
    uint32_t lo = 0u, hi = hdr->count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (hashes[mid].hash < queryHash) lo = mid + 1u;
        else hi = mid;
    }

    for (uint32_t pos = lo; pos < hdr->count && hashes[pos].hash == queryHash; ++pos) {
        uint32_t idx = hashes[pos].index;
        if (idx >= hdr->count) continue;
        const auto& ent = entries[idx];
        if (ent.hashedLength != queryHashedChars * 2u || ent.valueCount == 0u) continue;
        if (ent.nameOffset + ent.hashedLength > hdr->size) continue;

        const auto* entName = reinterpret_cast<const uint16_t*>(nsBase + ent.nameOffset);
        bool match = true;
        for (size_t k = 0; k < queryHashedChars; ++k) {
            char ec = apiSetLowerAscii(static_cast<char>(entName[k] & 0xFFu));
            char qc = apiSetLowerAscii(dllNameAscii[k]);
            if (ec != qc) { match = false; break; }
        }
        if (!match) continue;

        if (ent.valueOffset + sizeof(MicaApiSetValueEntryV6) > hdr->size) return false;
        const auto* val = reinterpret_cast<const MicaApiSetValueEntryV6*>(nsBase + ent.valueOffset);
        if (val->valueOffset + val->valueLength > hdr->size) return false;

        const size_t hostChars = val->valueLength / 2u;
        if (hostChars + 1u > outCap) return false;
        const auto* hostW = reinterpret_cast<const uint16_t*>(nsBase + val->valueOffset);
        for (size_t k = 0; k < hostChars; ++k) {
            outHostDll[k] = static_cast<char>(hostW[k] & 0xFFu);
        }
        outHostDll[hostChars] = '\0';
        return true;
    }
    return false;
}

/**
 * @brief Fast freestanding API-Set contract resolver (exact v6 contract table +
 *        family prefix fallback for newer Windows 10/11 minor revisions).
 */
inline bool resolveApiSetHostAscii(
    const char* dllNameAscii,
    char* outHostDll,
    size_t outCap
) noexcept {
    if (!dllNameAscii || !outHostDll || outCap < 16u) return false;
    if (!isApiSetContractName(dllNameAscii)) return false;

    size_t rawLen = apiSetStrLen(dllNameAscii);
    if (rawLen >= 4u &&
        dllNameAscii[rawLen - 4] == '.' &&
        apiSetLowerAscii(dllNameAscii[rawLen - 3]) == 'd' &&
        apiSetLowerAscii(dllNameAscii[rawLen - 2]) == 'l' &&
        apiSetLowerAscii(dllNameAscii[rawLen - 1]) == 'l') {
        rawLen -= 4u;
    }

    const size_t qPrefixLen = apiSetHashedCharCount(dllNameAscii, rawLen);
    const char* resolvedHost = nullptr;

    // 1. Check exact/prefix-matched canonical v6 contracts
    for (uint32_t i = 0; i < MICA_APISET_CONTRACT_COUNT; ++i) {
        const char* cname = kMicaApiSetContracts[i].contractName;
        const size_t cLen = apiSetStrLen(cname);
        const size_t cPrefixLen = apiSetHashedCharCount(cname, cLen);
        if (cPrefixLen == qPrefixLen) {
            bool eq = true;
            for (size_t k = 0; k < qPrefixLen; ++k) {
                if (apiSetLowerAscii(cname[k]) != apiSetLowerAscii(dllNameAscii[k])) {
                    eq = false;
                    break;
                }
            }
            if (eq) {
                resolvedHost = kMicaApiSetContracts[i].hostDll;
                break;
            }
        }
    }

    // 2. Family-level fallback matching Windows 10/11 standard API-Set umbrellas
    if (!resolvedHost) {
        if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-crt-")) {
            resolvedHost = "ucrtbase.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-core-rtlsupport-")) {
            resolvedHost = "ntdll.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-core-winrt-") ||
                   apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-core-com-")) {
            resolvedHost = "combase.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-core-")) {
            resolvedHost = "kernel32.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-security-") ||
                   apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-service-") ||
                   apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-eventing-")) {
            resolvedHost = "advapi32.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-shcore-")) {
            resolvedHost = "shlwapi.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-gdi-")) {
            resolvedHost = "gdi32.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-ntuser-")) {
            resolvedHost = "user32.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-mm-")) {
            resolvedHost = "winmm.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-dwmapi-")) {
            resolvedHost = "dwmapi.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-dxgi-")) {
            resolvedHost = "dxgi.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-d3d11-")) {
            resolvedHost = "d3d11.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-d2d1-")) {
            resolvedHost = "d2d1.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-d3d12-")) {
            resolvedHost = "d3d12.dll";
        } else if (apiSetStartsWithIgnoreCase(dllNameAscii, "api-ms-win-dwrite-")) {
            resolvedHost = "dwrite.dll";
        } else {
            return false;
        }
    }

    size_t hLen = apiSetStrLen(resolvedHost);
    if (hLen + 1u > outCap) return false;
    for (size_t k = 0; k < hLen; ++k) outHostDll[k] = resolvedHost[k];
    outHostDll[hLen] = '\0';
    return true;
}

} // namespace micant::abi
