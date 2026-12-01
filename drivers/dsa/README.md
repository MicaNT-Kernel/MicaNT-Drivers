# Intel DSA & IAA Fast-Memory Streaming Subsystem

> **Sovereign Codename:** `TitanDSA / NexusDSA`  
> **Driver Binary:** `intel_dsa.sys`  
> **Canonical Header:** `include/micant/km/drivers/compute/dsa.hpp`  
> **Class:** `System` (`{4D36E97D-E325-11CE-BFC1-08002BE10318}`)  
> **Start Type:** `SERVICE_SYSTEM_START`  

---

## 1. Architectural Overview & Provenance

The **Intel DSA & IAA Fast-Memory Streaming Subsystem** is a sovereign, clean-room implementation authored from public, openly licensed industry standards, hardware specifications, and `win32metadata`.

- **Clean-Room Compliance:** Authored 100% offline with zero decompilation, zero leaked proprietary symbols, and zero external runtime dependencies outside ISO C++23.
- **Auditing:** Fully verified by the **MicaNT Clean-Room Sentinel** automated heuristic and provenance auditor.
- **Telemetry:** Zero remote telemetry, zero cloud callbacks, completely deterministic memory footprint.

---

## 2. Hardware IDs & Supported Devices

This driver binds to the following hardware IDs via `dsa.inf`:

| Hardware ID | Description |
| :--- | :--- |
| `PCI\VEN_8086&DEV_0B25` | Intel DSA & IAA Fast-Memory Streaming Subsystem endpoint |
| `PCI\VEN_8086&DEV_0CFE` | Intel DSA & IAA Fast-Memory Streaming Subsystem endpoint |

---

## 3. Directory Layout

```
drivers/dsa/
├── dsa.inf               # Windows Setup & PnP Installation INF File
├── CMakeLists.txt             # Standalone Driver CMake Build Specification
├── README.md                  # Subsystem Architecture Documentation
└── tests/
    └── test_dsa.cpp      # Comprehensive Standalone Verification Suite

Canonical header (single source of truth, zero drift with MicaNT):
└── include/micant/km/drivers/compute/dsa.hpp
```

---

## 4. Standalone Building & Verification

You can build and test this driver independently:

```bash
# Build standalone test runner
cmake -B build
cmake --build build --config Release

# Run verification test
./build/test_dsa
```

---

## 5. License & Attributions

Licensed under the **MIT License**. Part of the [MicaNT Operating System Foundation](https://github.com/MicaNT-Kernel).
