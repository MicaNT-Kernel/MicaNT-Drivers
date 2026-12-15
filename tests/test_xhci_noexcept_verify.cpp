// ============================================================================
// MicaNT-Drivers: xHCI Bare-Metal Driver (-fno-exceptions -fno-rtti) Verifier
//
// Ensures include/micant/km/drivers/usb/xhci_baremetal.hpp compiles cleanly
// with zero warnings and zero errors under -fno-exceptions -fno-rtti across
// both Clang and GCC (including strict 16-byte TRB & ERST ABI static_asserts).
// ============================================================================

#include <cstdint>
#include <cstddef>

#include "micant/km/drivers/usb/xhci_baremetal.hpp"
#include "micant/km/drivers/audio/ac97_baremetal.hpp"
#include "micant/km/drivers/audio/hdaudio_baremetal.hpp"

static_assert(sizeof(micant::km::xhci_baremetal::XhciTrb) == 16, "xHCI TRB must be 16 bytes");
static_assert(alignof(micant::km::xhci_baremetal::XhciTrb) == 16, "xHCI TRB must be 16-byte aligned");
static_assert(sizeof(micant::km::xhci_baremetal::XhciErstEntry) == 16, "xHCI ERST Entry must be 16 bytes");
static_assert(alignof(micant::km::xhci_baremetal::XhciErstEntry) == 16, "xHCI ERST Entry must be 16-byte aligned");
static_assert(sizeof(micant::km::ac97_baremetal::Ac97BdlEntry) == 8, "AC'97 BDL entry must be 8 bytes");
static_assert(sizeof(micant::km::hdaudio_baremetal::HdaBdlEntry) == 16, "Intel HDA BDL entry must be 16 bytes");

extern "C" uint32_t micant_xhci_baremetal_verified_magic() noexcept {
    return 0x58484349u; // 'XHCI'
}
