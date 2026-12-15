// ============================================================================
// MicaNT: Canonical Audio (Intel HDA / AC'97 / PortCls / WASAPI) & USB 3.0 xHCI
//         Shared Ring-0 / Ring-3 ABI Header (audio_usb.hpp)
//
// Milestone 61: 100% Clean-Room Windows NT x64 Audio/Multimedia & USB xHCI Stack
// Zero host STL, zero proprietary headers, exact static_assert ABI layouts.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// ============================================================================
// 1. Audio Controller Kind & Control Operations (SSN 0xEB: NtAudioControlMica)
// ============================================================================

inline constexpr uint32_t MICA_AUDIO_CTRL_NONE = 0u;
inline constexpr uint32_t MICA_AUDIO_CTRL_AC97 = 1u;
inline constexpr uint32_t MICA_AUDIO_CTRL_HDA  = 2u;

inline constexpr uint32_t MICA_AUDIO_OP_QUERY_TELEMETRY = 1u;
inline constexpr uint32_t MICA_AUDIO_OP_SET_VOLUME      = 2u;
inline constexpr uint32_t MICA_AUDIO_OP_GET_VOLUME      = 3u;
inline constexpr uint32_t MICA_AUDIO_OP_CAPTURE_PCM     = 4u;
inline constexpr uint32_t MICA_AUDIO_OP_GET_POSITION    = 5u;
inline constexpr uint32_t MICA_AUDIO_OP_RESET_STREAM    = 6u;
inline constexpr uint32_t MICA_AUDIO_OP_PAUSE_STREAM    = 7u;

// ============================================================================
// 2. USB xHCI Stack Operations (SSN 0xEC: NtUsbStackOpMica)
// ============================================================================

inline constexpr uint32_t MICA_USB_OP_QUERY_TELEMETRY   = 1u;
inline constexpr uint32_t MICA_USB_OP_ENUM_DEVICES      = 2u;
inline constexpr uint32_t MICA_USB_OP_GET_DESCRIPTOR    = 3u;
inline constexpr uint32_t MICA_USB_OP_POLL_HID          = 4u;

inline constexpr uint32_t MICA_USB_DESC_DEVICE          = 1u;
inline constexpr uint32_t MICA_USB_DESC_CONFIGURATION   = 2u;
inline constexpr uint32_t MICA_USB_DESC_STRING          = 3u;

inline constexpr uint32_t MICA_USB_MAX_DEVICES          = 8u;

#pragma pack(push, 1)

// Extended Audio / Intel HDA / PortCls Telemetry (128 bytes)
struct MicaAudioTelemetry {
    uint32_t controllerKind;      // MICA_AUDIO_CTRL_HDA (2) / AC97 (1) / NONE (0)
    uint32_t present;             // 1 if hardware controller initialized
    uint16_t pciVendorId;         // 0x8086
    uint16_t pciDeviceId;         // 0x293E (ICH9 HDA) or 0x2415 (AC'97)
    uint8_t  pciBus;
    uint8_t  pciDev;
    uint8_t  pciFunc;
    uint8_t  hdaMajVer;           // 1
    uint8_t  hdaMinVer;           // 0
    uint8_t  ossCount;            // Output Streams Supported (e.g. 4)
    uint8_t  issCount;            // Input Streams Supported (e.g. 4)
    uint8_t  codecAddr;           // Active Codec Address (0)
    uint32_t codecVendorDevice;   // e.g. 0x1AF40022 (QEMU hda-duplex)
    uint16_t codecMask;           // STATESTS presence mask
    uint8_t  afgNid;              // Audio Function Group NID
    uint8_t  dacNid;              // Output DAC Converter NID
    uint8_t  adcNid;              // Input ADC Converter NID
    uint8_t  outPinNid;           // Output Pin Complex NID
    uint8_t  inPinNid;            // Input Pin Complex NID
    uint8_t  reserved0;
    uint32_t sampleRate;          // 48000
    uint32_t masterVolume;        // Packed Win32 L(low16) | R(high16), 0xFFFF = 100%
    uint32_t corbVerbsSent;       // Total CORB/RIRB verb round-trips
    uint32_t rirbResponses;
    uint32_t lastLpib;            // Last observed hardware SDnLPIB
    uint32_t lastWalclk;          // Last observed hardware WALCLK
    uint32_t activeStreams;       // Active Ring-3 + Ring-0 audio streams (0 at rest)
    uint32_t streamsOpenedTotal;
    uint32_t streamsReclaimed;    // Auto-reclaimed streams on PID exit/crash
    uint32_t portClsSubdevices;   // Currently registered PortCls subdevices
    uint32_t portClsCallsTotal;
    uint32_t captureBytesAvail;
    uint64_t dmaBuffersCompleted;
    uint64_t totalFramesPlayed;
    uint64_t totalBytesDma;
    uint64_t mmioPhysBase;
    char     controllerName[32];
};
static_assert(sizeof(MicaAudioTelemetry) == 144, "MicaAudioTelemetry ABI mismatch");

// Unified Ring-3 -> Ring-0 Audio Control Request (64 bytes)
struct MicaAudioControlReq {
    uint32_t op;
    uint32_t flags;
    uint64_t streamHandle;
    uint64_t userBufVa;
    uint32_t userBufLen;
    uint32_t value;              // Volume (L16|R16) or pause flag
    uint64_t outValue;           // Out position/bytes/volume
    uint32_t outStatus;
    uint32_t reserved0;
    uint64_t reserved1[2];
};
static_assert(sizeof(MicaAudioControlReq) == 64, "MicaAudioControlReq ABI mismatch");

// Enumerated USB Device Info (128 bytes)
struct MicaUsbDeviceInfo {
    uint8_t  present;
    uint8_t  slotId;
    uint8_t  rootPort;
    uint8_t  speed;              // 1=Full(12M), 2=Low(1.5M), 3=High(480M), 4=Super(5G)
    uint16_t vendorId;
    uint16_t productId;
    uint16_t bcdUsb;
    uint16_t maxPacketSize0;
    uint8_t  deviceClass;
    uint8_t  interfaceClass;     // 0x03 = HID
    uint8_t  interfaceSubClass;  // 0x01 = Boot Interface
    uint8_t  interfaceProtocol;  // 0x01 = Keyboard, 0x02 = Mouse/Tablet
    uint8_t  epInAddr;           // e.g. 0x81
    uint8_t  epInDci;            // e.g. 3
    uint16_t epInMaxPacket;      // e.g. 8
    uint8_t  epInArmed;          // 1 if Interrupt IN transfer ring armed
    uint8_t  reserved[3];
    uint32_t controlTransfers;
    uint32_t interruptReports;
    char     manufacturer[32];
    char     product[64];
};
static_assert(sizeof(MicaUsbDeviceInfo) == 128, "MicaUsbDeviceInfo ABI mismatch");

// xHCI Controller & USB Stack Telemetry (96 bytes)
struct MicaUsbTelemetry {
    uint32_t present;
    uint16_t pciVendorId;
    uint16_t pciDeviceId;
    uint8_t  pciBus;
    uint8_t  pciDev;
    uint8_t  pciFunc;
    uint8_t  ctxSizeBytes;       // 32 or 64
    uint16_t hciVersion;         // e.g. 0x0100
    uint8_t  maxPorts;
    uint8_t  maxSlots;
    uint32_t activeDevices;      // Enumerated live USB devices
    uint32_t hidKeyboards;
    uint32_t hidPointers;
    uint32_t cmdCompletions;
    uint32_t controlUrbsTotal;
    uint32_t interruptEventsTotal;
    uint32_t registeredHcs;      // Active UsbRegisterHostController count
    uint32_t usbWdkCallsTotal;
    uint64_t mmioPhysBase;
    char     controllerName[40];
};
static_assert(sizeof(MicaUsbTelemetry) == 96, "MicaUsbTelemetry ABI mismatch");

// Ring-3 -> Ring-0 USB Stack Request (64 bytes)
struct MicaUsbStackReq {
    uint32_t op;
    uint32_t slotOrIndex;        // Slot ID or device index
    uint32_t descType;           // MICA_USB_DESC_*
    uint32_t descIndex;          // String/config index
    uint64_t userOutVa;
    uint32_t userOutCap;
    uint32_t outBytesReturned;
    uint64_t reserved[4];
};
static_assert(sizeof(MicaUsbStackReq) == 64, "MicaUsbStackReq ABI mismatch");

#pragma pack(pop)

} // namespace micant::abi
