/**
 * @file hdaudio_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Intel HD Audio & PortCls Driver
 *        (C:\Windows\System32\drivers\hdaudio.sys — Milestone 61).
 *
 * Authentic clean-room Windows NT x64 HD Audio / PortCls driver dynamically
 * linked against ntoskrnl.exe via PE32+ IAT (8 WDK exports bound):
 *   - Exposes \Device\HdAudio (MICA_IOCTL_HDAUDIO_AUDIT = 0x002200A4)
 *   - Registers PortCls WaveRT subdevice "MicaHdAudio-WaveRT0" via PcRegisterSubdevice
 *   - Synthesizes a 48 kHz 16-bit Stereo PCM test frame and submits it through
 *     PcSubmitAudioBuffer into real Intel ICH9 HDA Bus-Master DMA
 *   - Unloads cleanly via DriverUnload with zero leaked subdevices or PFNs!
 *
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"

extern "C" {
__declspec(dllimport) int32_t  DbgPrint(const char* msg) noexcept;
__declspec(dllimport) int32_t  IoCreateDevice(
    micant::abi::MicaDriverObject* drv,
    uint32_t extSize,
    const char* devName,
    uint32_t devType,
    micant::abi::MicaDeviceObject** outDev
) noexcept;
__declspec(dllimport) void     IoDeleteDevice(micant::abi::MicaDeviceObject* dev) noexcept;
__declspec(dllimport) void     IoCompleteRequest(micant::abi::MicaIrp* irp, int8_t priorityBoost) noexcept;
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t* outFreq) noexcept;
__declspec(dllimport) int32_t  PcRegisterSubdevice(
    const char* name, uint32_t sampleRate, uint16_t channels, uint16_t bitsPerSample, uint32_t* outSubdevId
) noexcept;
__declspec(dllimport) int32_t  PcUnregisterSubdevice(uint32_t subdevId) noexcept;
__declspec(dllimport) int32_t  PcSubmitAudioBuffer(
    uint32_t subdevId, const void* pcmBuf, uint32_t byteLen, uint32_t* outBytesWritten
) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

struct HdAudioLiveState {
    uint64_t driverSelfBaseVa{0ULL};
    uint32_t subdevId{0u};
};

HdAudioLiveState g_hda{};

int32_t HdAudioDeviceControl(micant::abi::MicaDeviceObject* /*dev*/, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_HDAUDIO_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaHdAudioDriverAuditReply)) {

        // Synthesize 256 frames (1024 bytes) of 48 kHz 16-bit Stereo PCM ramp & submit via PortCls DMA
        int16_t pcm[512]{};
        for (uint32_t f = 0; f < 256u; ++f) {
            int16_t s = static_cast<int16_t>(((f & 31u) < 16u) ? 4096 : -4096);
            pcm[f * 2u]     = s;
            pcm[f * 2u + 1] = s;
        }

        uint32_t submitted = 0u;
        int32_t subSt = PcSubmitAudioBuffer(g_hda.subdevId, pcm, sizeof(pcm), &submitted);

        auto* out = static_cast<micant::abi::MicaHdAudioDriverAuditReply*>(irp->currentStack.systemBuffer);
        out->magic             = 0x48443631u; // 'HD61'
        out->subdevRegOk       = (g_hda.subdevId != 0u) ? 1u : 0u;
        out->subdevId          = g_hda.subdevId;
        out->pcmSubmitOk       = (subSt == 0 && submitted == sizeof(pcm)) ? 1u : 0u;
        out->pcmBytesSubmitted = submitted;
        out->sampleRate        = 48000u;
        out->driverSelfBaseVa  = g_hda.driverSelfBaseVa;
        out->timestampTsc      = KeQueryPerformanceCounter(nullptr);
        for (size_t i = 0; i < 6; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaHdAudioDriverAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status      = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void HdAudioDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    if (g_hda.subdevId != 0u) {
        (void)PcUnregisterSubdevice(g_hda.subdevId);
        g_hda.subdevId = 0u;
    }
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[hdaudio.sys] DriverUnload OK -> Unregistered PortCls WaveRT subdevice & deleted \\Device\\HdAudio!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_hda = HdAudioLiveState{};
    g_hda.driverSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);

    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\HdAudio", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    (void)PcRegisterSubdevice("MicaHdAudio-WaveRT0", 48000u, 2u, 16u, &g_hda.subdevId);

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &HdAudioDeviceControl;
    drv->driverUnload = &HdAudioDriverUnload;
    DbgPrint("[hdaudio.sys] DriverEntry OK -> Registered \\Device\\HdAudio (PortCls WaveRT | 8 IAT Exports)!");
    return 0;
}
