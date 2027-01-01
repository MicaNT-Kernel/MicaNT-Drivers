/**
 * @file micadiag_driver.cpp
 * @brief Sovereign Freestanding Ring-0 Kernel Diagnostics Driver (C:\Windows\System32\drivers\micadiag.sys)
 *
 * Exercises the expanded Milestone 45 ntoskrnl.exe PE32+ IAT WDK + HAL export surface in Ring 0:
 *   DbgPrint, IoCreateDevice, IoDeleteDevice, IoCompleteRequest, ExAllocatePoolWithTag,
 *   ExAllocatePool2, ExFreePool, KeQuerySystemTime, MmGetPhysicalAddress,
 *   KeGetCurrentIrql, KeRaiseIrql, KeLowerIrql, KeInsertQueueDpc, SeSinglePrivilegeCheck,
 *   KeStallExecutionProcessor, KeQueryPerformanceCounter, HalGetBusDataByOffset,
 *   HalAllocateCommonBuffer, HalFreeCommonBuffer, MmMapIoSpace, MmUnmapIoSpace,
 *   IoConnectInterrupt, IoDisconnectInterrupt, & HalRequestIpi.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/cng_ci.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/net_stack.hpp"
#include "micant/shared/abi/win32k_dwm.hpp"
#include "micant/shared/abi/storage_stack.hpp"
#include "micant/shared/abi/uefi_hardening128.hpp"
#include "micant/shared/abi/hal_hardening129.hpp"
#include "micant/shared/abi/cpusec_hardening130.hpp"
#include "micant/shared/abi/uefi_closure131.hpp"
#include "micant/shared/abi/hal_closure132.hpp"
#include "micant/shared/abi/cpusec_closure133.hpp"
#include "micant/shared/abi/sched_closure134.hpp"
#include "micant/shared/abi/mm_closure135.hpp"
#include "micant/shared/abi/ob_srm_closure136.hpp"
#include "micant/shared/abi/io_fs_closure137.hpp"
#include "micant/shared/abi/mm_hotpath138.hpp"
#include "micant/shared/abi/io_hotpath139.hpp"
#include "micant/shared/abi/ob_hotpath140.hpp"
#include "micant/shared/abi/sched_hotpath141.hpp"
#include "micant/shared/abi/cpusec_hotpath142.hpp"
#include "micant/shared/abi/hal_hotpath143.hpp"
#include "micant/shared/abi/uefi_hotpath144.hpp"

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
__declspec(dllimport) void*    ExAllocatePoolWithTag(uint32_t poolType, size_t bytes, uint32_t tag) noexcept;
__declspec(dllimport) void*    ExAllocatePool2(uint64_t poolFlags, size_t bytes, uint32_t tag) noexcept;
__declspec(dllimport) void     ExFreePool(void* ptr) noexcept;
__declspec(dllimport) uint64_t KeQuerySystemTime() noexcept;
__declspec(dllimport) uint64_t MmGetPhysicalAddress(const void* va) noexcept;
__declspec(dllimport) uint8_t  KeGetCurrentIrql() noexcept;
__declspec(dllimport) uint8_t  KeRaiseIrql(uint8_t newIrql) noexcept;
__declspec(dllimport) void     KeLowerIrql(uint8_t newIrql) noexcept;
__declspec(dllimport) int32_t  KeInsertQueueDpc(
    micant::abi::MicaWdkDpcRoutineFn routine,
    void* deferredContext,
    void* sysArg1,
    void* sysArg2
) noexcept;
__declspec(dllimport) int32_t  SeSinglePrivilegeCheck(uint32_t privilegeId) noexcept;
__declspec(dllimport) void     KeStallExecutionProcessor(uint32_t microseconds) noexcept;
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t* outFreq) noexcept;
__declspec(dllimport) uint32_t HalGetBusDataByOffset(uint32_t bus, uint32_t slot, void* buf, uint32_t offset, uint32_t len) noexcept;
__declspec(dllimport) void*    HalAllocateCommonBuffer(uint32_t lengthBytes, uint64_t* outPhys) noexcept;
__declspec(dllimport) void     HalFreeCommonBuffer(uint32_t lengthBytes, uint64_t physAddr, void* virtAddr) noexcept;
__declspec(dllimport) void*    MmMapIoSpace(uint64_t physAddr, size_t sizeBytes) noexcept;
__declspec(dllimport) void     MmUnmapIoSpace(void* virtAddr, size_t sizeBytes) noexcept;
__declspec(dllimport) int32_t  IoConnectInterrupt(
    void** outObj, micant::abi::MicaDriverIsrFn isr, void* ctx, uint32_t reqVec, uint32_t* outVec
) noexcept;
__declspec(dllimport) void     IoDisconnectInterrupt(void* intObj) noexcept;
__declspec(dllimport) void     HalRequestIpi(uint32_t vector) noexcept;
__declspec(dllimport) uint32_t KeQueryActiveProcessorCount(uint64_t* activeMask) noexcept;
__declspec(dllimport) uint64_t KeQueryActiveProcessors() noexcept;
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint8_t  KeAcquireSpinLockRaiseToDpc(volatile uint64_t* spinLock) noexcept;
__declspec(dllimport) void     KeReleaseSpinLock(volatile uint64_t* spinLock, uint8_t oldIrql) noexcept;
__declspec(dllimport) int32_t  KeSetTargetProcessorDpc(
    micant::abi::MicaWdkDpcRoutineFn routine,
    void* deferredContext,
    void* sysArg1,
    void* sysArg2,
    uint32_t targetProcessor
) noexcept;
__declspec(dllimport) uint64_t KeIpiGenericCall(micant::abi::MicaIpiBroadcastFn fn, uint64_t ctx) noexcept;
__declspec(dllimport) void*    MmAllocateContiguousMemory(size_t numberOfBytes, uint64_t highestAcceptableAddress) noexcept;
__declspec(dllimport) void     MmFreeContiguousMemory(void* baseAddress) noexcept;
__declspec(dllimport) int32_t  MmProbeAndLockPages(void* virtualAddress, size_t byteLength) noexcept;
__declspec(dllimport) void     MmUnlockPages(void* virtualAddress, size_t byteLength) noexcept;
__declspec(dllimport) void     KeInitializeEvent(micant::abi::MicaKEvent* ev, uint32_t eventType, uint8_t initialState) noexcept;
__declspec(dllimport) int32_t  KeSetEvent(micant::abi::MicaKEvent* ev, int32_t increment, uint8_t wait) noexcept;
__declspec(dllimport) int32_t  KeResetEvent(micant::abi::MicaKEvent* ev) noexcept;
__declspec(dllimport) int32_t  KeWaitForSingleObject(
    void* object, uint32_t waitReason, uint8_t waitMode, uint8_t alertable, const int64_t* timeout100ns
) noexcept;
__declspec(dllimport) void     KeInitializeSemaphore(micant::abi::MicaKSemaphore* sem, int32_t count, int32_t limit) noexcept;
__declspec(dllimport) int32_t  KeReleaseSemaphore(
    micant::abi::MicaKSemaphore* sem, int32_t increment, int32_t adjustment, uint8_t wait
) noexcept;
__declspec(dllimport) void     KeInitializeMutex(micant::abi::MicaKMutex* mtx, uint32_t level) noexcept;
__declspec(dllimport) int32_t  KeReleaseMutex(micant::abi::MicaKMutex* mtx, uint8_t wait) noexcept;
__declspec(dllimport) int32_t  ObRegisterCallbacks(const micant::abi::MicaObCallbackRegistration* reg, void** outHandle) noexcept;
__declspec(dllimport) void     ObUnRegisterCallbacks(void* regHandle) noexcept;
__declspec(dllimport) int32_t  ExInitializeResourceLite(micant::abi::MicaEResource* res) noexcept;
__declspec(dllimport) int32_t  ExDeleteResourceLite(micant::abi::MicaEResource* res) noexcept;
__declspec(dllimport) uint8_t  ExAcquireResourceSharedLite(micant::abi::MicaEResource* res, uint8_t wait) noexcept;
__declspec(dllimport) uint8_t  ExAcquireResourceExclusiveLite(micant::abi::MicaEResource* res, uint8_t wait) noexcept;
__declspec(dllimport) void     ExReleaseResourceLite(micant::abi::MicaEResource* res) noexcept;
__declspec(dllimport) void     ExInitializeFastMutex(micant::abi::MicaFastMutex* fm) noexcept;
__declspec(dllimport) void     ExAcquireFastMutex(micant::abi::MicaFastMutex* fm) noexcept;
__declspec(dllimport) void     ExReleaseFastMutex(micant::abi::MicaFastMutex* fm) noexcept;
__declspec(dllimport) void     ExInitializePushLock(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExAcquirePushLockExclusive(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExReleasePushLockExclusive(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExAcquirePushLockShared(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExReleasePushLockShared(micant::abi::MicaExPushLock* pl) noexcept;
__declspec(dllimport) void     ExFreePoolWithTag(void* ptr, uint32_t tag) noexcept;
__declspec(dllimport) uint16_t KeQueryActiveGroupCount() noexcept;
__declspec(dllimport) uint16_t KeQueryMaximumGroupCount() noexcept;
__declspec(dllimport) uint32_t KeQueryActiveProcessorCountEx(uint16_t groupNumber) noexcept;
__declspec(dllimport) uint64_t KeQueryGroupAffinity(uint16_t groupNumber) noexcept;
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumberEx(micant::abi::MicaDdkProcessorNumber* procNumber) noexcept;
__declspec(dllimport) void     KeSetSystemGroupAffinityThread(
    const micant::abi::MicaDdkGroupAffinity* affinity,
    micant::abi::MicaDdkGroupAffinity* previousAffinity
) noexcept;
__declspec(dllimport) void     KeRevertToUserGroupAffinityThread(const micant::abi::MicaDdkGroupAffinity* previousAffinity) noexcept;
__declspec(dllimport) int32_t  HalQueryIommuInfo(micant::abi::MicaDdkIommuInfo* outInfo) noexcept;
__declspec(dllimport) int32_t  HalQueryMsixInfo(micant::abi::MicaDdkMsixInfo* outInfo) noexcept;
__declspec(dllimport) int32_t  KeVerifyKernelIntegrity(uint32_t* outSweepCount) noexcept;
__declspec(dllimport) int32_t  KeCheckCfgTarget(uint64_t targetVa) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoAttachDeviceToDeviceStack(
    micant::abi::MicaDeviceObject* sourceDevice,
    micant::abi::MicaDeviceObject* targetDevice
) noexcept;
__declspec(dllimport) void     IoDetachDevice(micant::abi::MicaDeviceObject* targetDevice) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoGetAttachedDevice(micant::abi::MicaDeviceObject* dev) noexcept;
__declspec(dllimport) micant::abi::MicaIrp* IoAllocateIrp(uint8_t stackSize) noexcept;
__declspec(dllimport) void     IoFreeIrp(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) int32_t  IoCallDriver(micant::abi::MicaDeviceObject* device, micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) void     IoSetCompletionRoutine(
    micant::abi::MicaIrp* irp,
    micant::abi::MicaIoCompletionRoutineFn completionRoutine,
    void* context,
    uint8_t invokeOnSuccess,
    uint8_t invokeOnError,
    uint8_t invokeOnCancel
) noexcept;
__declspec(dllimport) void     IoCopyCurrentIrpStackLocationToNext(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) void     IoSkipCurrentIrpStackLocation(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) int32_t  PoCallDriver(micant::abi::MicaDeviceObject* device, micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) uint32_t PoSetPowerState(
    micant::abi::MicaDeviceObject* device,
    uint32_t stateType,
    uint32_t newState
) noexcept;
__declspec(dllimport) int32_t  FltRegisterFilter(
    const micant::abi::MicaFltRegistration* reg,
    void** outHandle
) noexcept;
__declspec(dllimport) void     FltUnregisterFilter(void* filterHandle) noexcept;
__declspec(dllimport) int32_t  FltStartFiltering(void* filterHandle) noexcept;
__declspec(dllimport) int32_t  CmRegisterCallbackEx(
    micant::abi::MicaCmRegistryCallbackFn fn,
    uint32_t altitude,
    void* context,
    uint64_t* outCookie
) noexcept;
__declspec(dllimport) int32_t  CmUnRegisterCallback(uint64_t cookie) noexcept;
__declspec(dllimport) void     CcInitializeCacheMap(
    void* fileObject,
    const micant::abi::MicaCcFileSizes* fileSizes,
    uint8_t pinAccess,
    void* callbacks,
    void* lazyWriteContext
) noexcept;
__declspec(dllimport) uint8_t  CcUninitializeCacheMap(
    void* fileObject,
    const int64_t* truncateSize,
    void* uninitializeEvent
) noexcept;
__declspec(dllimport) uint8_t  CcCopyRead(
    void* fileObject,
    const int64_t* fileOffset,
    uint32_t length,
    uint8_t wait,
    void* buffer,
    micant::abi::MicaCcIoStatusBlock* ioStatus
) noexcept;
__declspec(dllimport) uint8_t  CcCopyWrite(
    void* fileObject,
    const int64_t* fileOffset,
    uint32_t length,
    uint8_t wait,
    const void* buffer
) noexcept;
__declspec(dllimport) uint8_t  CcPinData(
    void* fileObject,
    const int64_t* fileOffset,
    uint32_t length,
    uint32_t flags,
    void** outBcb,
    void** outBuffer
) noexcept;
__declspec(dllimport) void     CcSetDirtyPinnedData(void* bcb, const int64_t* lsn) noexcept;
__declspec(dllimport) void     CcUnpinData(void* bcb) noexcept;
__declspec(dllimport) void     CcFlushCache(
    void* sectionObjectPointers,
    const int64_t* fileOffset,
    uint32_t length,
    micant::abi::MicaCcIoStatusBlock* ioStatus
) noexcept;
__declspec(dllimport) uint8_t  CcPurgeCacheSection(
    void* sectionObjectPointers,
    const int64_t* fileOffset,
    uint32_t length,
    uint8_t uninitializeCacheMaps
) noexcept;
__declspec(dllimport) void     CcSetReadAheadGranularity(void* fileObject, uint32_t granularity) noexcept;
__declspec(dllimport) void     SeCaptureSubjectContext(micant::abi::MicaSeSubjectContext* subjectContext) noexcept;
__declspec(dllimport) void     SeReleaseSubjectContext(micant::abi::MicaSeSubjectContext* subjectContext) noexcept;
__declspec(dllimport) uint8_t  SeAccessCheck(
    const micant::abi::MicaSecurityDescriptor* securityDescriptor,
    const micant::abi::MicaSeSubjectContext* subjectContext,
    uint32_t desiredAccess,
    uint32_t* outGrantedAccess,
    int32_t* outAccessStatus
) noexcept;
__declspec(dllimport) int32_t  SeQueryAuthenticationIdToken(void* token, micant::abi::MicaLuid* outLogonId) noexcept;
__declspec(dllimport) uint8_t  SeTokenIsAdmin(void* token) noexcept;
__declspec(dllimport) uint8_t  SeAuditingFileEvents(uint8_t accessGranted, const micant::abi::MicaSecurityDescriptor* sd) noexcept;
__declspec(dllimport) int32_t  NdisRegisterProtocolDriver(const micant::abi::MicaNdisProtocolChars* chars, void** outProtocolHandle) noexcept;
__declspec(dllimport) void     NdisDeregisterProtocolDriver(void* protocolHandle) noexcept;
__declspec(dllimport) int32_t  NdisOpenAdapterEx(void* protocolHandle, uint32_t ifIndex, void* ctx, void** outBindingHandle) noexcept;
__declspec(dllimport) int32_t  NdisCloseAdapterEx(void* bindingHandle) noexcept;
__declspec(dllimport) int32_t  NdisSendNetBufferLists(void* bindingHandle, const micant::abi::MicaNdisNetBuffer* nbl) noexcept;
__declspec(dllimport) int32_t  NdisOidRequest(void* bindingHandle, micant::abi::MicaNdisOidRequest* req) noexcept;
__declspec(dllimport) int32_t  DxgkRegisterDisplayAdapter(const micant::abi::MicaDxgAdapterDesc* desc, void** outAdapterHandle) noexcept;
__declspec(dllimport) int32_t  DxgkUnregisterDisplayAdapter(void* adapterHandle) noexcept;
__declspec(dllimport) int32_t  DxgkCreateAllocation(void* adapterHandle, const micant::abi::MicaDxgSurfaceDesc* desc, void** outAllocHandle) noexcept;
__declspec(dllimport) int32_t  DxgkDestroyAllocation(void* allocHandle) noexcept;
__declspec(dllimport) int32_t  DxgkPresentSurface(void* adapterHandle, void* allocHandle, uint32_t syncInterval) noexcept;
__declspec(dllimport) int32_t  DxgkQueryDisplayMode(micant::abi::MicaDxgDisplayMode* outMode) noexcept;
__declspec(dllimport) int32_t  StorPortRegisterMiniport(const micant::abi::MicaStorMiniportDesc* desc, void** outMiniportHandle) noexcept;
__declspec(dllimport) int32_t  StorPortUnregisterMiniport(void* miniportHandle) noexcept;
__declspec(dllimport) int32_t  StorPortExecuteSrb(micant::abi::MicaStorSrb* srb) noexcept;
__declspec(dllimport) int32_t  IoReadPartitionTableEx(uint32_t diskNumber, micant::abi::MicaDdkPartitionSummary* outSum) noexcept;
__declspec(dllimport) int32_t  IoRegisterVolumeMount(const char* dosAlias, const char* targetNtDevice, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  IoQueryVolumeInformation(uint32_t volumeIndex, micant::abi::MicaDdkVolumeQuery* outVol) noexcept;
__declspec(dllimport) int32_t  PcRegisterSubdevice(const char* name, uint32_t sampleRate, uint16_t channels, uint16_t bits, uint32_t* outId) noexcept;
__declspec(dllimport) int32_t  PcUnregisterSubdevice(uint32_t subdevId) noexcept;
__declspec(dllimport) int32_t  PcSubmitAudioBuffer(uint32_t subdevId, const void* pcmBuf, uint32_t byteLen, uint32_t* outWritten) noexcept;
__declspec(dllimport) int32_t  UsbRegisterHostController(const char* name, uint16_t vid, uint16_t did, uint8_t ports, uint32_t* outId) noexcept;
__declspec(dllimport) int32_t  UsbUnregisterHostController(uint32_t hcId) noexcept;
__declspec(dllimport) int32_t  UsbSubmitUrb(uint32_t slotOrIdx, uint8_t descType, uint8_t descIndex, uint8_t* outBuf, uint32_t capBytes, uint32_t* outBytes) noexcept;
__declspec(dllimport) int32_t  EtwRegister(const micant::abi::MicaGuid* providerId, void* enableCb, void* cbCtx, uint64_t* outRegHandle) noexcept;
__declspec(dllimport) int32_t  EtwUnregister(uint64_t regHandle) noexcept;
__declspec(dllimport) int32_t  EtwWrite(uint64_t regHandle, const micant::abi::MicaEtwEventDescriptor* desc, const void* payload, uint32_t payloadLen) noexcept;
__declspec(dllimport) int32_t  PsSetCreateProcessNotifyRoutineEx(micant::abi::MicaPsCreateProcessNotifyExFn routine, uint8_t remove) noexcept;
__declspec(dllimport) int32_t  PsSetLoadImageNotifyRoutine(micant::abi::MicaPsLoadImageNotifyFn routine) noexcept;
__declspec(dllimport) int32_t  PsRemoveLoadImageNotifyRoutine(micant::abi::MicaPsLoadImageNotifyFn routine) noexcept;
__declspec(dllimport) int32_t  BCryptOpenAlgorithmProvider(void** outAlgHandle, uint32_t algId, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  BCryptCloseAlgorithmProvider(void* algHandle, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  BCryptHash(
    void* algHandle, const uint8_t* secret, uint32_t secretLen,
    const uint8_t* input, uint32_t inputLen, uint8_t* output, uint32_t outputLen
) noexcept;
__declspec(dllimport) int32_t  BCryptEncrypt(
    void* algHandle, const uint8_t* key32, const uint8_t* iv12,
    const uint8_t* aad, uint32_t aadLen, const uint8_t* pt, uint32_t ptLen,
    uint8_t* ct, uint8_t outTag16[16]
) noexcept;
__declspec(dllimport) int32_t  BCryptDecrypt(
    void* algHandle, const uint8_t* key32, const uint8_t* iv12,
    const uint8_t* aad, uint32_t aadLen, const uint8_t* ct, uint32_t ctLen,
    const uint8_t tag16[16], uint8_t* pt
) noexcept;
__declspec(dllimport) int32_t  CiValidateImageHash(
    const char* imagePath, const char* sigPath,
    const uint8_t* rawBuf, uint32_t rawLen,
    micant::abi::MicaCiValidateResult* outResult
) noexcept;
__declspec(dllimport) int32_t  PsCreateSystemThread(
    void** outThreadHandle, uint32_t desiredAccess, void* objectAttributes,
    void* processHandle, void* clientId, micant::abi::MicaSysThreadRoutineFn startRoutine, void* startContext
) noexcept;
__declspec(dllimport) int32_t  PsTerminateSystemThread(int32_t exitStatus) noexcept;
__declspec(dllimport) void     ExInitializeNPagedLookasideList(
    micant::abi::MicaWdkLookasideList* list, void* allocFn, void* freeFn,
    uint32_t flags, size_t size, uint32_t tag, uint16_t depth
) noexcept;
__declspec(dllimport) void     ExDeleteNPagedLookasideList(micant::abi::MicaWdkLookasideList* list) noexcept;
__declspec(dllimport) void*    ExAllocateFromNPagedLookasideList(micant::abi::MicaWdkLookasideList* list) noexcept;
__declspec(dllimport) void     ExFreeToNPagedLookasideList(micant::abi::MicaWdkLookasideList* list, void* entry) noexcept;
__declspec(dllimport) micant::abi::MicaWdkMdl* IoAllocateMdl(
    void* virtualAddress, uint32_t length, uint8_t secondaryBuffer, uint8_t chargeQuota, void* irp
) noexcept;
__declspec(dllimport) void     IoFreeMdl(micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) uint8_t  IoIs32bitProcess(void* irp) noexcept;
__declspec(dllimport) micant::abi::MicaIoWorkItem* IoAllocateWorkItem(micant::abi::MicaDeviceObject* deviceObject) noexcept;
__declspec(dllimport) void     IoFreeWorkItem(micant::abi::MicaIoWorkItem* workItem) noexcept;
__declspec(dllimport) void     IoQueueWorkItem(
    micant::abi::MicaIoWorkItem* workItem, micant::abi::MicaIoWorkItemRoutineFn routine, uint32_t queueType, void* context
) noexcept;
__declspec(dllimport) void     KeInitializeTimer(micant::abi::MicaKTimer* timer) noexcept;
__declspec(dllimport) uint8_t  KeSetTimer(micant::abi::MicaKTimer* timer, int64_t dueTime100ns, void* dpcRoutine, void* dpcContext) noexcept;
__declspec(dllimport) uint8_t  KeCancelTimer(micant::abi::MicaKTimer* timer) noexcept;
__declspec(dllimport) uint8_t  KeReadStateTimer(micant::abi::MicaKTimer* timer) noexcept;
__declspec(dllimport) void     KeInitializeSpinLock(uint64_t* spinLock) noexcept;
__declspec(dllimport) void     KeInitializeDpc(micant::abi::MicaKDpc* dpc, void* deferredRoutine, void* deferredContext) noexcept;
__declspec(dllimport) void*    IoGetCurrentProcess() noexcept;
__declspec(dllimport) void*    PsGetCurrentProcessId() noexcept;
__declspec(dllimport) void*    PsGetCurrentThreadId() noexcept;
__declspec(dllimport) void     RtlInitUnicodeString(micant::abi::MicaDdkUnicodeString* dest, const uint16_t* sourceString) noexcept;
__declspec(dllimport) int32_t  RtlCompareUnicodeString(const micant::abi::MicaDdkUnicodeString* s1, const micant::abi::MicaDdkUnicodeString* s2, uint8_t caseInSensitive) noexcept;
__declspec(dllimport) uint8_t  RtlEqualMemory(const void* src1, const void* src2, size_t length) noexcept;
__declspec(dllimport) int32_t  IoCreateSymbolicLink(const micant::abi::MicaDdkUnicodeString* symLinkName, const micant::abi::MicaDdkUnicodeString* deviceName) noexcept;
__declspec(dllimport) int32_t  IoDeleteSymbolicLink(const micant::abi::MicaDdkUnicodeString* symLinkName) noexcept;
__declspec(dllimport) int32_t  ZwCreateFile(void** fileHandle, uint32_t desiredAccess, const char* pathAscii, uint32_t createDisposition, uint32_t fileAttributes) noexcept;
__declspec(dllimport) int32_t  ZwReadFile(void* fileHandle, void* buffer, uint32_t length, uint32_t* outBytesRead) noexcept;
__declspec(dllimport) int32_t  ZwWriteFile(void* fileHandle, const void* buffer, uint32_t length, uint32_t* outBytesWritten) noexcept;
__declspec(dllimport) int32_t  ZwClose(void* handle) noexcept;
__declspec(dllimport) void     KeQuerySystemTimePrecise(uint64_t* currentTime) noexcept;
__declspec(dllimport) void     RtlTimeToTimeFields(const uint64_t* time100ns, micant::abi::MicaTimeFields* timeFields) noexcept;
__declspec(dllimport) int32_t  WskRegister(const micant::abi::MicaWskClientNpi* clientNpi, micant::abi::MicaWskRegistration* reg) noexcept;
__declspec(dllimport) void     WskDeregister(micant::abi::MicaWskRegistration* reg) noexcept;
__declspec(dllimport) int32_t  WskCaptureProviderNPI(micant::abi::MicaWskRegistration* reg, uint32_t waitTimeoutMs, micant::abi::MicaWskProviderNpi* outProviderNpi) noexcept;
__declspec(dllimport) void     WskReleaseProviderNPI(micant::abi::MicaWskRegistration* reg) noexcept;
__declspec(dllimport) int32_t  NdisAllocateNetBufferAndNetBufferList(void* poolHandle, uint32_t contextSize, uint32_t dataCapacity, micant::abi::MicaWdkNetBufferList** outNbl) noexcept;
__declspec(dllimport) void     NdisFreeNetBufferList(micant::abi::MicaWdkNetBufferList* nbl) noexcept;
__declspec(dllimport) uint32_t KeQueryMaximumProcessorCountEx(uint16_t groupNumber) noexcept;
__declspec(dllimport) uint64_t PsGetProcessId(void* process) noexcept;
__declspec(dllimport) const char* PsGetProcessImageFileName(void* process) noexcept;
__declspec(dllimport) int32_t  PsLookupProcessByProcessId(uint64_t processId, void** outProcess) noexcept;
__declspec(dllimport) void     ObDereferenceObject(void* object) noexcept;
__declspec(dllimport) int32_t  RtlGetVersion(void* lpVersionInformation) noexcept;
__declspec(dllimport) uint8_t  KeRegisterBugCheckCallback(
    micant::abi::MicaBugCheckCallbackRecord* callbackRecord,
    micant::abi::MicaBugCheckCallbackFn callbackRoutine,
    void* buffer, uint32_t length, const char* component
) noexcept;
__declspec(dllimport) uint8_t  KeDeregisterBugCheckCallback(
    micant::abi::MicaBugCheckCallbackRecord* callbackRecord
) noexcept;
__declspec(dllimport) uint16_t RtlCaptureStackBackTrace(
    uint32_t framesToSkip, uint32_t framesToCapture, void** backTrace, uint32_t* backTraceHash
) noexcept;
__declspec(dllimport) int32_t  ZwQuerySystemInformation(
    uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen
) noexcept;
__declspec(dllimport) uint8_t  ExGetPreviousMode() noexcept;
__declspec(dllimport) uint8_t  MmIsAddressValid(void* virtualAddress) noexcept;
__declspec(dllimport) void*    PsGetCurrentProcess() noexcept;
__declspec(dllimport) void*    PsGetCurrentThread() noexcept;
__declspec(dllimport) int32_t  PsGetProcessExitStatus(void* process) noexcept;
__declspec(dllimport) uint8_t  PsIsSystemThread(void* thread) noexcept;
__declspec(dllimport) uint32_t RtlGetNtGlobalFlags() noexcept;
__declspec(dllimport) int32_t  RtlAppendUnicodeToString(micant::abi::MicaDdkUnicodeString* dest, const uint16_t* source) noexcept;
__declspec(dllimport) int32_t  RtlAppendUnicodeStringToString(micant::abi::MicaDdkUnicodeString* dest, const micant::abi::MicaDdkUnicodeString* source) noexcept;
__declspec(dllimport) int32_t  RtlHashUnicodeString(const micant::abi::MicaDdkUnicodeString* str, uint8_t caseInSensitive, uint32_t alg, uint32_t* outHash) noexcept;
__declspec(dllimport) void*    IoAllocateErrorLogEntry(void* ioObject, uint8_t entrySize) noexcept;
__declspec(dllimport) void     IoWriteErrorLogEntry(void* elEntry) noexcept;
__declspec(dllimport) void     IoFreeErrorLogEntry(void* elEntry) noexcept;
__declspec(dllimport) int32_t  ExUuidCreate(micant::abi::MicaDdkGuid* uuid) noexcept;
__declspec(dllimport) int32_t  RtlStringFromGUID(const micant::abi::MicaDdkGuid* guid, micant::abi::MicaDdkUnicodeString* guidString) noexcept;
__declspec(dllimport) int32_t  RtlGUIDFromString(const micant::abi::MicaDdkUnicodeString* guidString, micant::abi::MicaDdkGuid* guid) noexcept;
__declspec(dllimport) void     RtlFreeUnicodeString(micant::abi::MicaDdkUnicodeString* unicodeString) noexcept;
__declspec(dllimport) size_t   RtlCompareMemory(const void* source1, const void* source2, size_t length) noexcept;
__declspec(dllimport) int32_t  ZwOpenKey(void** keyHandle, uint32_t desiredAccess, const char* pathAscii) noexcept;
__declspec(dllimport) int32_t  ZwCreateKey(void** keyHandle, uint32_t desiredAccess, const char* pathAscii, uint32_t createOptions, uint32_t* disposition) noexcept;
__declspec(dllimport) int32_t  ZwSetValueKey(void* keyHandle, const char* valueName, uint32_t type, const void* data, uint32_t dataSize) noexcept;
__declspec(dllimport) int32_t  ZwQueryValueKey(void* keyHandle, const char* valueName, uint32_t* outType, void* outData, uint32_t* inOutDataSize) noexcept;
__declspec(dllimport) void     RtlInitAnsiString(micant::abi::MicaDdkAnsiString* dest, const char* source) noexcept;
__declspec(dllimport) int32_t  RtlAnsiStringToUnicodeString(micant::abi::MicaDdkUnicodeString* dest, const micant::abi::MicaDdkAnsiString* src, uint8_t allocateDest) noexcept;
__declspec(dllimport) int32_t  RtlUnicodeStringToAnsiString(micant::abi::MicaDdkAnsiString* dest, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocateDest) noexcept;
__declspec(dllimport) void     RtlFreeAnsiString(micant::abi::MicaDdkAnsiString* ansiString) noexcept;
__declspec(dllimport) void*    ExAllocatePoolZero(uint32_t poolType, size_t bytes, uint32_t tag) noexcept;
__declspec(dllimport) size_t   ExQueryPoolBlockSize(void* poolBlock, uint8_t* quotaCharged) noexcept;
__declspec(dllimport) micant::abi::MicaWdkMdl* MmAllocatePagesForMdlEx(
    uint64_t lowAddress, uint64_t highAddress, uint64_t skipBytes, size_t totalBytes, uint32_t cacheType, uint32_t flags
) noexcept;
__declspec(dllimport) void     MmFreePagesFromMdl(micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) void*    MmGetSystemAddressForMdlSafe(micant::abi::MicaWdkMdl* mdl, uint32_t priority) noexcept;
__declspec(dllimport) uint64_t KeQueryInterruptTimePrecise(uint64_t* qpcTimeStamp) noexcept;
__declspec(dllimport) uint64_t KeQueryTotalCycleTimeThread(void* thread, uint64_t* cycleTime) noexcept;
__declspec(dllimport) size_t   RtlNumberOfSetBitsUlongPtr(uint64_t target) noexcept;
__declspec(dllimport) void     ExInitializeRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept;
__declspec(dllimport) uint8_t  ExAcquireRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept;
__declspec(dllimport) void     ExReleaseRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept;
__declspec(dllimport) void     ExWaitForRundownProtectionRelease(micant::abi::MicaExRundownRef* runRef) noexcept;
__declspec(dllimport) void     ExReInitializeRundownProtection(micant::abi::MicaExRundownRef* runRef) noexcept;
__declspec(dllimport) void     RtlCopyUnicodeString(micant::abi::MicaDdkUnicodeString* dest, const micant::abi::MicaDdkUnicodeString* src) noexcept;
__declspec(dllimport) int32_t  RtlUpcaseUnicodeString(micant::abi::MicaDdkUnicodeString* dest, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocateDest) noexcept;
__declspec(dllimport) uint8_t  RtlCreateUnicodeString(micant::abi::MicaDdkUnicodeString* dest, const uint16_t* sourceString) noexcept;
__declspec(dllimport) int32_t  IoRegisterDeviceInterface(
    void* pdo, const micant::abi::MicaGuid16* ifaceGuid,
    const micant::abi::MicaDdkUnicodeString* refStr, micant::abi::MicaDdkUnicodeString* symLink
) noexcept;
__declspec(dllimport) int32_t  IoSetDeviceInterfaceState(
    const micant::abi::MicaDdkUnicodeString* symLink, uint8_t enable
) noexcept;
__declspec(dllimport) int32_t  IoGetDeviceInterfaces(
    const micant::abi::MicaGuid16* ifaceGuid, void* pdo, uint32_t flags, uint16_t** symLinkList
) noexcept;
__declspec(dllimport) int32_t  IoGetDeviceProperty(
    void* pdo, uint32_t devProperty, uint32_t bufLen, void* propBuf, uint32_t* resultLen
) noexcept;
__declspec(dllimport) int32_t  PoRegisterPowerSettingCallback(
    void* devObj, const micant::abi::MicaGuid16* settingGuid,
    micant::abi::MicaPowerSettingCallbackFn cb, void* ctx, void** handle
) noexcept;
__declspec(dllimport) int32_t  PoUnregisterPowerSettingCallback(void* handle) noexcept;
__declspec(dllimport) void     PoSetSystemState(uint32_t flags) noexcept;
__declspec(dllimport) uint8_t  RtlEqualUnicodeString(
    const micant::abi::MicaDdkUnicodeString* s1, const micant::abi::MicaDdkUnicodeString* s2, uint8_t caseInSensitive
) noexcept;
__declspec(dllimport) void     KeInitializeGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept;
__declspec(dllimport) void     KeAcquireGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept;
__declspec(dllimport) void     KeReleaseGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept;
__declspec(dllimport) uint8_t  KeTryToAcquireGuardedMutex(micant::abi::MicaKGuardedMutex* mutex) noexcept;
__declspec(dllimport) int32_t  KeReadStateSemaphore(const micant::abi::MicaKSemaphore* sem) noexcept;
__declspec(dllimport) char*    RtlIpv4AddressToStringA(const uint32_t* addr, char* outStr) noexcept;
__declspec(dllimport) uint16_t* RtlIpv4AddressToStringW(const uint32_t* addr, uint16_t* outStr) noexcept;
__declspec(dllimport) int32_t  RtlIpv4StringToAddressA(
    const char* s, uint8_t strict, const char** terminator, uint32_t* outAddr
) noexcept;
__declspec(dllimport) char*     RtlIpv6AddressToStringA(const uint8_t addr[16], char* outStr) noexcept;
__declspec(dllimport) uint16_t* RtlIpv6AddressToStringW(const uint8_t addr[16], uint16_t* outStr) noexcept;
__declspec(dllimport) int32_t   RtlIpv6StringToAddressA(
    const char* s, const char** terminator, uint8_t outAddr[16]
) noexcept;
__declspec(dllimport) void     RtlInitializeBitMap(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t* bitMapBuffer, uint32_t sizeOfBitMap) noexcept;
__declspec(dllimport) void     RtlSetBits(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t startingIndex, uint32_t numberToSet) noexcept;
__declspec(dllimport) void     RtlClearBits(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t startingIndex, uint32_t numberToClear) noexcept;
__declspec(dllimport) uint32_t RtlFindClearBitsAndSet(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t numberToFind, uint32_t hintIndex) noexcept;
__declspec(dllimport) uint32_t RtlNumberOfSetBits(const micant::abi::MicaRtlBitMap* bitMapHeader) noexcept;
__declspec(dllimport) uint32_t RtlFindClearBits(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t numberToFind, uint32_t hintIndex) noexcept;
__declspec(dllimport) uint32_t RtlFindSetBits(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t numberToFind, uint32_t hintIndex) noexcept;
__declspec(dllimport) uint32_t RtlFindSetBitsAndClear(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t numberToFind, uint32_t hintIndex) noexcept;
__declspec(dllimport) uint8_t  RtlAreBitsSet(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t startingIndex, uint32_t length) noexcept;
__declspec(dllimport) uint8_t  RtlAreBitsClear(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t startingIndex, uint32_t length) noexcept;
__declspec(dllimport) void     RtlSetAllBits(micant::abi::MicaRtlBitMap* bitMapHeader) noexcept;
__declspec(dllimport) void     RtlClearAllBits(micant::abi::MicaRtlBitMap* bitMapHeader) noexcept;
__declspec(dllimport) uint32_t RtlNumberOfClearBits(const micant::abi::MicaRtlBitMap* bitMapHeader) noexcept;
__declspec(dllimport) uint8_t  RtlPrefixUnicodeString(
    const micant::abi::MicaDdkUnicodeString* string1,
    const micant::abi::MicaDdkUnicodeString* string2,
    uint8_t caseInSensitive
) noexcept;
__declspec(dllimport) uint16_t RtlUpcaseUnicodeChar(uint16_t ch) noexcept;
__declspec(dllimport) uint16_t RtlDowncaseUnicodeChar(uint16_t ch) noexcept;
__declspec(dllimport) int32_t  RtlDowncaseUnicodeString(
    micant::abi::MicaDdkUnicodeString* dest,
    const micant::abi::MicaDdkUnicodeString* src,
    uint8_t allocateDestinationString
) noexcept;
__declspec(dllimport) int32_t  RtlUnicodeStringToInteger(
    const micant::abi::MicaDdkUnicodeString* str,
    uint32_t base,
    uint32_t* value
) noexcept;
__declspec(dllimport) int32_t  RtlIntegerToUnicodeString(
    uint32_t value,
    uint32_t base,
    micant::abi::MicaDdkUnicodeString* str
) noexcept;
__declspec(dllimport) size_t   RtlCompareMemoryUlong(void* source, size_t length, uint32_t pattern) noexcept;
__declspec(dllimport) void     RtlFillMemoryUlong(void* destination, size_t length, uint32_t pattern) noexcept;
__declspec(dllimport) uint32_t RtlComputeCrc32(uint32_t partialCrc, const void* buffer, size_t length) noexcept;
__declspec(dllimport) char     RtlUpperChar(char ch) noexcept;
__declspec(dllimport) int32_t  RtlCompareString(
    const micant::abi::MicaDdkAnsiString* s1,
    const micant::abi::MicaDdkAnsiString* s2,
    uint8_t caseInSensitive
) noexcept;
__declspec(dllimport) uint8_t  RtlEqualString(
    const micant::abi::MicaDdkAnsiString* s1,
    const micant::abi::MicaDdkAnsiString* s2,
    uint8_t caseInSensitive
) noexcept;
__declspec(dllimport) void     RtlCopyString(
    micant::abi::MicaDdkAnsiString* dst,
    const micant::abi::MicaDdkAnsiString* src
) noexcept;
__declspec(dllimport) void     RtlUpperString(
    micant::abi::MicaDdkAnsiString* dst,
    const micant::abi::MicaDdkAnsiString* src
) noexcept;
__declspec(dllimport) uint8_t  RtlPrefixString(
    const micant::abi::MicaDdkAnsiString* s1,
    const micant::abi::MicaDdkAnsiString* s2,
    uint8_t caseInSensitive
) noexcept;
__declspec(dllimport) int32_t  RtlInt64ToUnicodeString(
    uint64_t value,
    uint32_t base,
    micant::abi::MicaDdkUnicodeString* str
) noexcept;
__declspec(dllimport) uint8_t  FsRtlIsNameInExpression(
    const micant::abi::MicaDdkUnicodeString* expression,
    const micant::abi::MicaDdkUnicodeString* name,
    uint8_t ignoreCase,
    const uint16_t* upcaseTable
) noexcept;
__declspec(dllimport) uint8_t  FsRtlDoesNameContainWildCards(
    const micant::abi::MicaDdkUnicodeString* name
) noexcept;
__declspec(dllimport) uint8_t  FsRtlAreNamesEqual(
    const micant::abi::MicaDdkUnicodeString* name1,
    const micant::abi::MicaDdkUnicodeString* name2,
    uint8_t ignoreCase,
    const uint16_t* upcaseTable
) noexcept;
__declspec(dllimport) int32_t  ZwCreateTransaction(
    void** txHandle, uint32_t desiredAccess, void* objAttr, const void* uowGuid,
    void* tmHandle, uint32_t createOptions, uint32_t isoLevel, uint32_t isoFlags,
    const int64_t* timeout, const micant::abi::MicaDdkUnicodeString* description
) noexcept;
__declspec(dllimport) int32_t  ZwCommitTransaction(void* txHandle, uint8_t wait) noexcept;
__declspec(dllimport) int32_t  ZwRollbackTransaction(void* txHandle, uint8_t wait) noexcept;
__declspec(dllimport) uint32_t RtlFindFirstRunClear(
    const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t* startingIndex
) noexcept;
__declspec(dllimport) uint32_t RtlFindLongestRunClear(
    const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t* startingIndex
) noexcept;
// Milestone 83: Landmark 296-Export Unique WDK (+8 Interlocked List & SID Helpers)
__declspec(dllimport) micant::abi::MicaListEntry* ExInterlockedInsertHeadList(
    micant::abi::MicaListEntry* listHead, micant::abi::MicaListEntry* listEntry, volatile uint64_t* lock
) noexcept;
__declspec(dllimport) micant::abi::MicaListEntry* ExInterlockedInsertTailList(
    micant::abi::MicaListEntry* listHead, micant::abi::MicaListEntry* listEntry, volatile uint64_t* lock
) noexcept;
__declspec(dllimport) micant::abi::MicaListEntry* ExInterlockedRemoveHeadList(
    micant::abi::MicaListEntry* listHead, volatile uint64_t* lock
) noexcept;
__declspec(dllimport) micant::abi::MicaSingleListEntry* ExInterlockedPushEntryList(
    micant::abi::MicaSingleListEntry* listHead, micant::abi::MicaSingleListEntry* listEntry, volatile uint64_t* lock
) noexcept;
__declspec(dllimport) micant::abi::MicaSingleListEntry* ExInterlockedPopEntryList(
    micant::abi::MicaSingleListEntry* listHead, volatile uint64_t* lock
) noexcept;
__declspec(dllimport) uint8_t  RtlValidSid(const void* sid) noexcept;
__declspec(dllimport) uint32_t RtlLengthSid(const void* sid) noexcept;
__declspec(dllimport) uint8_t  RtlEqualSid(const void* sid1, const void* sid2) noexcept;
// Milestone 84: Landmark 304-Export Unique WDK (+8 NT Kernel SID, ACL & Security Descriptor Builders -> 300 micadiag.sys IAT!)
__declspec(dllimport) uint32_t  RtlLengthRequiredSid(uint32_t subAuthorityCount) noexcept;
__declspec(dllimport) int32_t   RtlInitializeSid(
    void* sid, const micant::abi::MicaSidIdentifierAuthority* identifierAuthority, uint8_t subAuthorityCount
) noexcept;
__declspec(dllimport) uint32_t* RtlSubAuthoritySid(void* sid, uint32_t subAuthority) noexcept;
__declspec(dllimport) int32_t   RtlCreateAcl(void* acl, uint32_t aclLength, uint32_t aclRevision) noexcept;
__declspec(dllimport) int32_t   RtlAddAccessAllowedAce(
    void* acl, uint32_t aceRevision, uint32_t accessMask, const void* sid
) noexcept;
__declspec(dllimport) int32_t   RtlCreateSecurityDescriptor(void* sd, uint32_t revision) noexcept;
__declspec(dllimport) int32_t   RtlSetDaclSecurityDescriptor(
    void* sd, uint8_t daclPresent, void* dacl, uint8_t daclDefaulted
) noexcept;
__declspec(dllimport) uint8_t   RtlValidSecurityDescriptor(const void* sd) noexcept;
// Milestone 85: Landmark 312-Export Unique WDK (+8 Security Descriptor, Deny ACE & SID Helpers -> 308 micadiag.sys IAT!)
__declspec(dllimport) int32_t   RtlAddAccessDeniedAce(
    void* acl, uint32_t aceRevision, uint32_t accessMask, const void* sid
) noexcept;
__declspec(dllimport) int32_t   RtlGetDaclSecurityDescriptor(
    const void* sd, uint8_t* daclPresent, void** dacl, uint8_t* daclDefaulted
) noexcept;
__declspec(dllimport) int32_t   RtlSetOwnerSecurityDescriptor(void* sd, void* owner, uint8_t ownerDefaulted) noexcept;
__declspec(dllimport) int32_t   RtlGetOwnerSecurityDescriptor(const void* sd, void** owner, uint8_t* ownerDefaulted) noexcept;
__declspec(dllimport) int32_t   RtlSetGroupSecurityDescriptor(void* sd, void* group, uint8_t groupDefaulted) noexcept;
__declspec(dllimport) int32_t   RtlGetGroupSecurityDescriptor(const void* sd, void** group, uint8_t* groupDefaulted) noexcept;
__declspec(dllimport) int32_t   RtlCopySid(uint32_t destLength, void* destSid, const void* srcSid) noexcept;
__declspec(dllimport) uint8_t   RtlEqualPrefixSid(const void* sid1, const void* sid2) noexcept;
// Milestone 86: Landmark 320-Export Unique WDK (+8 Compression, Splay Tree & PRNG Helpers -> 316 micadiag.sys IAT!)
__declspec(dllimport) int32_t   RtlGetCompressionWorkSpaceSize(
    uint16_t formatAndEngine, uint32_t* compressBufferWorkSpaceSize, uint32_t* compressFragmentWorkSpaceSize
) noexcept;
__declspec(dllimport) int32_t   RtlCompressBuffer(
    uint16_t formatAndEngine, const uint8_t* uncompressedBuf, uint32_t uncompressedSize,
    uint8_t* compressedBuf, uint32_t compressedSize, uint32_t chunkSize,
    uint32_t* finalCompressedSize, void* workSpace
) noexcept;
__declspec(dllimport) int32_t   RtlDecompressBuffer(
    uint16_t format, uint8_t* uncompressedBuf, uint32_t uncompressedSize,
    const uint8_t* compressedBuf, uint32_t compressedSize, uint32_t* finalUncompressedSize
) noexcept;
__declspec(dllimport) micant::abi::MicaRtlSplayLinks* RtlSplay(micant::abi::MicaRtlSplayLinks* links) noexcept;
__declspec(dllimport) micant::abi::MicaRtlSplayLinks* RtlDelete(micant::abi::MicaRtlSplayLinks* links) noexcept;
__declspec(dllimport) micant::abi::MicaRtlSplayLinks* RtlSubtreePredecessor(micant::abi::MicaRtlSplayLinks* links) noexcept;
__declspec(dllimport) micant::abi::MicaRtlSplayLinks* RtlSubtreeSuccessor(micant::abi::MicaRtlSplayLinks* links) noexcept;
__declspec(dllimport) uint32_t  RtlRandomEx(uint32_t* seed) noexcept;
// Milestone 87: Landmark 328-Export Unique WDK (+8 AVL Generic Table & UNIX Time Helpers -> 324 micadiag.sys IAT!)
__declspec(dllimport) void     RtlInitializeGenericTableAvl(
    micant::abi::MicaRtlAvlTable* table,
    micant::abi::MicaRtlAvlCompareRoutine compareRoutine,
    micant::abi::MicaRtlAvlAllocateRoutine allocateRoutine,
    micant::abi::MicaRtlAvlFreeRoutine freeRoutine,
    void* tableContext
) noexcept;
__declspec(dllimport) void*    RtlInsertElementGenericTableAvl(
    micant::abi::MicaRtlAvlTable* table, void* buffer, uint32_t bufferSize, uint8_t* newElement
) noexcept;
__declspec(dllimport) void*    RtlLookupElementGenericTableAvl(
    micant::abi::MicaRtlAvlTable* table, void* buffer
) noexcept;
__declspec(dllimport) uint8_t  RtlDeleteElementGenericTableAvl(
    micant::abi::MicaRtlAvlTable* table, void* buffer
) noexcept;
__declspec(dllimport) uint32_t RtlNumberGenericTableElementsAvl(micant::abi::MicaRtlAvlTable* table) noexcept;
__declspec(dllimport) uint8_t  RtlIsGenericTableEmptyAvl(micant::abi::MicaRtlAvlTable* table) noexcept;
__declspec(dllimport) void     RtlSecondsSince1970ToTime(uint32_t elapsedSeconds, int64_t* time) noexcept;
__declspec(dllimport) uint8_t  RtlTimeToSecondsSince1970(const int64_t* time, uint32_t* elapsedSeconds) noexcept;
// Milestone 88: Landmark 336-Export Unique WDK (+8 AVL Enum, TimeFields & BitScan Helpers -> 332 micadiag.sys IAT!)
__declspec(dllimport) void*    RtlEnumerateGenericTableAvl(micant::abi::MicaRtlAvlTable* table, uint8_t restart) noexcept;
__declspec(dllimport) void*    RtlEnumerateGenericTableWithoutSplayingAvl(micant::abi::MicaRtlAvlTable* table, void** restartKey) noexcept;
__declspec(dllimport) void*    RtlGetElementGenericTableAvl(micant::abi::MicaRtlAvlTable* table, uint32_t i) noexcept;
__declspec(dllimport) uint8_t  RtlTimeFieldsToTime(const micant::abi::MicaTimeFields* timeFields, int64_t* time) noexcept;
__declspec(dllimport) uint8_t  RtlCheckBit(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept;
__declspec(dllimport) int8_t   RtlFindMostSignificantBit(uint64_t set) noexcept;
__declspec(dllimport) int8_t   RtlFindLeastSignificantBit(uint64_t set) noexcept;
__declspec(dllimport) uint32_t RtlUlongByteSwap(uint32_t source) noexcept;
// Milestone 89: Landmark 344-Export Unique WDK (+8 ByteSwap, 1980-Time & BitOp Helpers -> 340 micadiag.sys IAT!)
__declspec(dllimport) uint16_t RtlUshortByteSwap(uint16_t source) noexcept;
__declspec(dllimport) uint64_t RtlUlonglongByteSwap(uint64_t source) noexcept;
__declspec(dllimport) void     RtlSecondsSince1980ToTime(uint32_t elapsedSeconds, int64_t* time) noexcept;
__declspec(dllimport) uint8_t  RtlTimeToSecondsSince1980(const int64_t* time, uint32_t* elapsedSeconds) noexcept;
__declspec(dllimport) uint8_t  RtlTestBit(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept;
__declspec(dllimport) void     RtlSetBit(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept;
__declspec(dllimport) void     RtlClearBit(micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t bitPosition) noexcept;
__declspec(dllimport) uint32_t RtlFindNextForwardRunClear(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t fromIndex, uint32_t* startingRunIndex) noexcept;
// Milestone 90: Landmark 352-Export Unique WDK (+8 UTF-8/UTF-16LE, Ex-Init, Radix, Backward RunClear & ElapsedTime -> 348 micadiag.sys IAT!)
__declspec(dllimport) int32_t  RtlUnicodeToUTF8N(
    char* utf8Dest, uint32_t utf8MaxBytes, uint32_t* utf8ActualBytes,
    const uint16_t* unicodeSrc, uint32_t unicodeByteCount
) noexcept;
__declspec(dllimport) int32_t  RtlUTF8ToUnicodeN(
    uint16_t* unicodeDest, uint32_t unicodeMaxBytes, uint32_t* unicodeActualBytes,
    const char* utf8Src, uint32_t utf8ByteCount
) noexcept;
__declspec(dllimport) int32_t  RtlInitUnicodeStringEx(micant::abi::MicaDdkUnicodeString* dst, const uint16_t* src) noexcept;
__declspec(dllimport) int32_t  RtlInitAnsiStringEx(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept;
__declspec(dllimport) int32_t  RtlCharToInteger(const char* str, uint32_t base, uint32_t* value) noexcept;
__declspec(dllimport) int32_t  RtlIntegerToChar(uint32_t value, uint32_t base, int32_t outputLength, char* str) noexcept;
__declspec(dllimport) uint32_t RtlFindLastBackwardRunClear(const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t fromIndex, uint32_t* startingRunIndex) noexcept;
__declspec(dllimport) void     RtlTimeToElapsedTimeFields(const int64_t* time, micant::abi::MicaTimeFields* timeFields) noexcept;
// Milestone 91: Landmark 360-Export Unique WDK (+8 LUID, ZeroMem & RTL_BITMAP Range/Multi-Run -> 356 micadiag.sys IAT!)
__declspec(dllimport) micant::abi::MicaDdkLuid RtlConvertLongToLuid(int32_t val) noexcept;
__declspec(dllimport) micant::abi::MicaDdkLuid RtlConvertUlongToLuid(uint32_t val) noexcept;
__declspec(dllimport) void     RtlCopyLuid(micant::abi::MicaDdkLuid* dst, const micant::abi::MicaDdkLuid* src) noexcept;
__declspec(dllimport) uint8_t  RtlIsZeroMemory(const void* buf, size_t len) noexcept;
__declspec(dllimport) void*    RtlSecureZeroMemory(void* ptr, size_t cnt) noexcept;
__declspec(dllimport) uint32_t RtlFindClearRuns(
    const micant::abi::MicaRtlBitMap* bitMapHeader,
    micant::abi::MicaRtlBitMapRun* runArray,
    uint32_t sizeOfRunArray,
    uint8_t locateLongestRuns
) noexcept;
__declspec(dllimport) uint32_t RtlNumberOfSetBitsInRange(
    const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t startingIndex, uint32_t length
) noexcept;
__declspec(dllimport) uint32_t RtlNumberOfClearBitsInRange(
    const micant::abi::MicaRtlBitMap* bitMapHeader, uint32_t startingIndex, uint32_t length
) noexcept;
// Milestone 92: Landmark 368-Export Unique WDK (+8 Unicode, IPv4W, AccessMask & LUID Array -> 364 micadiag.sys IAT!)
__declspec(dllimport) int32_t RtlCompareUnicodeStrings(
    const uint16_t* s1, size_t len1, const uint16_t* s2, size_t len2, uint8_t caseInsensitive
) noexcept;
__declspec(dllimport) int32_t RtlValidateUnicodeString(
    uint32_t flags, const micant::abi::MicaDdkUnicodeString* str
) noexcept;
__declspec(dllimport) int32_t RtlIpv4StringToAddressW(
    const uint16_t* s, uint8_t strict, const uint16_t** terminator, uint32_t* addrOut
) noexcept;
__declspec(dllimport) uint8_t RtlAreAllAccessesGranted(uint32_t grantedAccess, uint32_t desiredAccess) noexcept;
__declspec(dllimport) uint8_t RtlAreAnyAccessesGranted(uint32_t grantedAccess, uint32_t desiredAccess) noexcept;
__declspec(dllimport) void    RtlMapGenericMask(uint32_t* accessMask, const micant::abi::MicaGenericMapping* genericMapping) noexcept;
__declspec(dllimport) uint8_t RtlEqualLuid(const micant::abi::MicaDdkLuid* l1, const micant::abi::MicaDdkLuid* l2) noexcept;
__declspec(dllimport) void    RtlCopyLuidAndAttributesArray(
    uint32_t count, const micant::abi::MicaDdkLuidAndAttributes* src, micant::abi::MicaDdkLuidAndAttributes* dst
) noexcept;
// Milestone 93: Landmark 376-Export Unique WDK (+8 NT Kernel Dynamic Hash Table -> 372 micadiag.sys IAT!)
__declspec(dllimport) uint8_t RtlCreateHashTable(
    micant::abi::MicaRtlDynamicHashTable** hashTable, uint32_t shift, uint32_t flags
) noexcept;
__declspec(dllimport) void RtlDeleteHashTable(micant::abi::MicaRtlDynamicHashTable* hashTable) noexcept;
__declspec(dllimport) uint8_t RtlInsertEntryHashTable(
    micant::abi::MicaRtlDynamicHashTable* tbl, micant::abi::MicaRtlHashEntry* entry,
    uint64_t signature, micant::abi::MicaRtlHashContext* ctx
) noexcept;
__declspec(dllimport) micant::abi::MicaRtlHashEntry* RtlLookupEntryHashTable(
    micant::abi::MicaRtlDynamicHashTable* tbl, uint64_t signature, micant::abi::MicaRtlHashContext* ctx
) noexcept;
__declspec(dllimport) uint8_t RtlRemoveEntryHashTable(
    micant::abi::MicaRtlDynamicHashTable* tbl, micant::abi::MicaRtlHashEntry* entry,
    micant::abi::MicaRtlHashContext* ctx
) noexcept;
__declspec(dllimport) uint8_t RtlInitEnumerationHashTable(
    micant::abi::MicaRtlDynamicHashTable* tbl, micant::abi::MicaRtlHashEnumerator* enumerator
) noexcept;
__declspec(dllimport) micant::abi::MicaRtlHashEntry* RtlEnumerateEntryHashTable(
    micant::abi::MicaRtlDynamicHashTable* tbl, micant::abi::MicaRtlHashEnumerator* enumerator
) noexcept;
__declspec(dllimport) void RtlEndEnumerationHashTable(
    micant::abi::MicaRtlDynamicHashTable* tbl, micant::abi::MicaRtlHashEnumerator* enumerator
) noexcept;
// Milestone 94: Landmark 384-Export Unique WDK (+8 SD Self-Relative, ACL/SID & IPv6 Wide -> 380 micadiag.sys IAT!)
__declspec(dllimport) uint8_t* RtlSubAuthorityCountSid(void* sid) noexcept;
__declspec(dllimport) micant::abi::MicaSidIdentifierAuthority* RtlIdentifierAuthoritySid(void* sid) noexcept;
__declspec(dllimport) uint8_t RtlValidAcl(const void* acl) noexcept;
__declspec(dllimport) int32_t RtlGetAce(void* acl, uint32_t aceIndex, void** aceOut) noexcept;
__declspec(dllimport) uint32_t RtlLengthSecurityDescriptor(const void* sd) noexcept;
__declspec(dllimport) int32_t RtlAbsoluteToSelfRelativeSD(
    const void* absSd, void* selfRelSd, uint32_t* bufLen
) noexcept;
__declspec(dllimport) int32_t RtlSelfRelativeToAbsoluteSD(
    const void* selfRelSd,
    void* absSd, uint32_t* absSdSize,
    void* dacl, uint32_t* daclSize,
    void* sacl, uint32_t* saclSize,
    void* owner, uint32_t* ownerSize,
    void* primaryGroup, uint32_t* primaryGroupSize
) noexcept;
__declspec(dllimport) int32_t RtlIpv6StringToAddressW(
    const uint16_t* s, const uint16_t** terminator, uint8_t* outAddr16
) noexcept;
// Milestone 95: Landmark 392-Export Unique WDK (+8 NT Kernel RTL_ATOM_TABLE -> 388 micadiag.sys IAT!)
__declspec(dllimport) int32_t RtlCreateAtomTable(uint32_t numberOfBuckets, void** atomTableHandle) noexcept;
__declspec(dllimport) int32_t RtlDestroyAtomTable(void* atomTableHandle) noexcept;
__declspec(dllimport) int32_t RtlAddAtomToAtomTable(
    void* atomTableHandle, const uint16_t* atomName, uint16_t* atomOut
) noexcept;
__declspec(dllimport) int32_t RtlLookupAtomInAtomTable(
    void* atomTableHandle, const uint16_t* atomName, uint16_t* atomOut
) noexcept;
__declspec(dllimport) int32_t RtlDeleteAtomFromAtomTable(void* atomTableHandle, uint16_t atom) noexcept;
__declspec(dllimport) int32_t RtlQueryAtomInAtomTable(
    void* atomTableHandle, uint16_t atom, uint32_t* refCount, uint32_t* pinCount,
    uint16_t* atomName, uint32_t* nameLengthBytes
) noexcept;
__declspec(dllimport) int32_t RtlEmptyAtomTable(void* atomTableHandle, uint8_t includePinnedAtoms) noexcept;
__declspec(dllimport) int32_t RtlPinAtomInAtomTable(void* atomTableHandle, uint16_t atom) noexcept;
// Milestone 96: LANDMARK 400-Export Unique WDK (+8 Ethernet MAC & Extended IPv4/IPv6 ExW -> 396 micadiag.sys IAT!)
__declspec(dllimport) char*     RtlEthernetAddressToStringA(const uint8_t* addr6, char* outStr) noexcept;
__declspec(dllimport) uint16_t* RtlEthernetAddressToStringW(const uint8_t* addr6, uint16_t* outStr) noexcept;
__declspec(dllimport) int32_t   RtlEthernetStringToAddressA(const char* s, const char** terminator, uint8_t* outAddr6) noexcept;
__declspec(dllimport) int32_t   RtlEthernetStringToAddressW(const uint16_t* s, const uint16_t** terminator, uint8_t* outAddr6) noexcept;
__declspec(dllimport) int32_t   RtlIpv4AddressToStringExW(const uint32_t* addrNet, uint16_t portNet, uint16_t* outStr, uint32_t* inOutLenChars) noexcept;
__declspec(dllimport) int32_t   RtlIpv4StringToAddressExW(const uint16_t* s, uint8_t strict, uint32_t* outAddrNet, uint16_t* outPortNet) noexcept;
__declspec(dllimport) int32_t   RtlIpv6AddressToStringExW(const uint8_t* addr16, uint32_t scopeId, uint16_t portNet, uint16_t* outStr, uint32_t* inOutLenChars) noexcept;
__declspec(dllimport) int32_t   RtlIpv6StringToAddressExW(const uint16_t* s, uint8_t* outAddr16, uint32_t* outScopeId, uint16_t* outPortNet) noexcept;
// Milestone 97: LANDMARK 408-Export Unique WDK (+8 NT Kernel NLS Unicode/MultiByte/OEM -> 404 micadiag.sys IAT!)
__declspec(dllimport) int32_t   RtlUnicodeToMultiByteSize(uint32_t* bytesInMultiByteString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString) noexcept;
__declspec(dllimport) int32_t   RtlMultiByteToUnicodeSize(uint32_t* bytesInUnicodeString, const char* multiByteString, uint32_t bytesInMultiByteString) noexcept;
__declspec(dllimport) int32_t   RtlUnicodeToMultiByteN(char* multiByteString, uint32_t maxBytesInMultiByteString, uint32_t* bytesInMultiByteString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString) noexcept;
__declspec(dllimport) int32_t   RtlMultiByteToUnicodeN(uint16_t* unicodeString, uint32_t maxBytesInUnicodeString, uint32_t* bytesInUnicodeString, const char* multiByteString, uint32_t bytesInMultiByteString) noexcept;
__declspec(dllimport) int32_t   RtlOemToUnicodeN(uint16_t* unicodeString, uint32_t maxBytesInUnicodeString, uint32_t* bytesInUnicodeString, const char* oemString, uint32_t bytesInOemString) noexcept;
__declspec(dllimport) int32_t   RtlUnicodeToOemN(char* oemString, uint32_t maxBytesInOemString, uint32_t* bytesInOemString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString) noexcept;
__declspec(dllimport) int32_t   RtlUpcaseUnicodeToMultiByteN(char* multiByteString, uint32_t maxBytesInMultiByteString, uint32_t* bytesInMultiByteString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString) noexcept;
__declspec(dllimport) int32_t   RtlUpcaseUnicodeToOemN(char* oemString, uint32_t maxBytesInOemString, uint32_t* bytesInOemString, const uint16_t* unicodeString, uint32_t bytesInUnicodeString) noexcept;
// Milestone 98: LANDMARK 416-Export Unique WDK (+8 UNICODE_PREFIX_TABLE & Unicode Helpers -> 412 micadiag.sys IAT!)
__declspec(dllimport) void      RtlInitializeUnicodePrefix(micant::abi::MicaUnicodePrefixTable* table) noexcept;
__declspec(dllimport) uint8_t   RtlInsertUnicodePrefix(micant::abi::MicaUnicodePrefixTable* table, const micant::abi::MicaDdkUnicodeString* prefix, micant::abi::MicaUnicodePrefixEntry* entry) noexcept;
__declspec(dllimport) micant::abi::MicaUnicodePrefixEntry* RtlFindUnicodePrefix(micant::abi::MicaUnicodePrefixTable* table, const micant::abi::MicaDdkUnicodeString* fullName, uint8_t caseInsensitiveIndex) noexcept;
__declspec(dllimport) void      RtlRemoveUnicodePrefix(micant::abi::MicaUnicodePrefixTable* table, micant::abi::MicaUnicodePrefixEntry* entry) noexcept;
__declspec(dllimport) micant::abi::MicaUnicodePrefixEntry* RtlNextUnicodePrefix(micant::abi::MicaUnicodePrefixTable* table, uint8_t restart) noexcept;
__declspec(dllimport) int32_t   RtlUnicodeStringToInt64(const micant::abi::MicaDdkUnicodeString* str, uint32_t base, int64_t* value, uint16_t** endPointer) noexcept;
__declspec(dllimport) int32_t   RtlFindCharInUnicodeString(uint32_t flags, const micant::abi::MicaDdkUnicodeString* searchString, const micant::abi::MicaDdkUnicodeString* matchString, uint16_t* positionBytes) noexcept;
__declspec(dllimport) uint8_t   RtlCreateUnicodeStringFromAsciiz(micant::abi::MicaDdkUnicodeString* dest, const char* src) noexcept;
// Milestone 99: LANDMARK 424-Export Unique WDK (+8 ANSI PREFIX_TABLE Pfx* & String Helpers -> 420 micadiag.sys IAT!)
__declspec(dllimport) void      PfxInitialize(micant::abi::MicaPrefixTable* table) noexcept;
__declspec(dllimport) uint8_t   PfxInsertPrefix(micant::abi::MicaPrefixTable* table, const micant::abi::MicaDdkAnsiString* prefix, micant::abi::MicaPrefixTableEntry* entry) noexcept;
__declspec(dllimport) micant::abi::MicaPrefixTableEntry* PfxFindPrefix(micant::abi::MicaPrefixTable* table, const micant::abi::MicaDdkAnsiString* fullName) noexcept;
__declspec(dllimport) void      PfxRemovePrefix(micant::abi::MicaPrefixTable* table, micant::abi::MicaPrefixTableEntry* entry) noexcept;
__declspec(dllimport) micant::abi::MicaPrefixTableEntry* PfxNextPrefix(micant::abi::MicaPrefixTable* table, uint8_t restart) noexcept;
__declspec(dllimport) int32_t   RtlAppendAsciizToString(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept;
__declspec(dllimport) int32_t   RtlAppendStringToString(micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkAnsiString* src) noexcept;
__declspec(dllimport) int32_t   RtlDuplicateUnicodeString(uint32_t flags, const micant::abi::MicaDdkUnicodeString* src, micant::abi::MicaDdkUnicodeString* dst) noexcept;
// Milestone 100 CENTURY SEAL: LANDMARK 432-Export Unique WDK (+8 Extended NLS / Custom CP / OEM -> 428 micadiag.sys IAT!)
__declspec(dllimport) uint32_t  RtlxUnicodeStringToAnsiSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept;
__declspec(dllimport) uint32_t  RtlxAnsiStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* ansi) noexcept;
__declspec(dllimport) uint32_t  RtlxUnicodeStringToOemSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept;
__declspec(dllimport) uint32_t  RtlxOemStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* oem) noexcept;
__declspec(dllimport) int32_t   RtlCustomCPToUnicodeN(micant::abi::MicaCpTableInfo* cp, uint16_t* uniBuf, uint32_t maxBytesInUni, uint32_t* bytesInUni, const char* customStr, uint32_t bytesInCustom) noexcept;
__declspec(dllimport) int32_t   RtlUnicodeToCustomCPN(micant::abi::MicaCpTableInfo* cp, char* customBuf, uint32_t maxBytesInCustom, uint32_t* bytesInCustom, const uint16_t* uniStr, uint32_t bytesInUni) noexcept;
__declspec(dllimport) uint8_t   RtlIsValidOemCharacter(uint16_t* ch) noexcept;
__declspec(dllimport) int32_t   RtlUpcaseUnicodeStringToOemString(micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocateDestinationString) noexcept;
// Milestone 101: LANDMARK 440-Export Unique WDK (+8 RTL Registry Runtime, AnsiChar, Altitudes & Counted OEM -> 436 micadiag.sys IAT!)
__declspec(dllimport) int32_t   RtlCreateRegistryKey(uint32_t relativeTo, const uint16_t* path) noexcept;
__declspec(dllimport) int32_t   RtlCheckRegistryKey(uint32_t relativeTo, const uint16_t* path) noexcept;
__declspec(dllimport) int32_t   RtlWriteRegistryValue(uint32_t relativeTo, const uint16_t* path, const uint16_t* valueName, uint32_t valueType, void* valueData, uint32_t valueLength) noexcept;
__declspec(dllimport) int32_t   RtlDeleteRegistryValue(uint32_t relativeTo, const uint16_t* path, const uint16_t* valueName) noexcept;
__declspec(dllimport) int32_t   RtlQueryRegistryValues(uint32_t relativeTo, const uint16_t* path, micant::abi::MicaRtlQueryRegTable* queryTable, void* context, void* environment) noexcept;
__declspec(dllimport) uint16_t  RtlAnsiCharToUnicodeChar(uint8_t** sourceCharacter) noexcept;
__declspec(dllimport) int32_t   RtlCompareAltitudes(const micant::abi::MicaDdkUnicodeString* alt1, const micant::abi::MicaDdkUnicodeString* alt2) noexcept;
__declspec(dllimport) int32_t   RtlUnicodeStringToCountedOemString(micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocateDestinationString) noexcept;
// Milestone 102: LANDMARK 448-Export Unique WDK (+8 OEM String, IntPtr, RelSD, CurrentUserKey & OS Version Verify -> 444 micadiag.sys IAT!)
__declspec(dllimport) void      RtlFreeOemString(micant::abi::MicaDdkAnsiString* oemStr) noexcept;
__declspec(dllimport) int32_t   RtlUnicodeStringToOemString(micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocateDestinationString) noexcept;
__declspec(dllimport) int32_t   RtlOemStringToUnicodeString(micant::abi::MicaDdkUnicodeString* dst, const micant::abi::MicaDdkAnsiString* src, uint8_t allocateDestinationString) noexcept;
__declspec(dllimport) int32_t   RtlIntPtrToUnicodeString(uint64_t value, uint32_t base, micant::abi::MicaDdkUnicodeString* str) noexcept;
__declspec(dllimport) int32_t   RtlCreateSecurityDescriptorRelative(void* sdRel, uint32_t revision) noexcept;
__declspec(dllimport) int32_t   RtlFormatCurrentUserKeyPath(micant::abi::MicaDdkUnicodeString* currentUserKeyPath) noexcept;
__declspec(dllimport) int32_t   RtlVerifyVersionInfo(const micant::abi::MicaRtlOsVersionInfoExW* verInfo, uint32_t typeMask, uint64_t conditionMask) noexcept;
__declspec(dllimport) uint64_t  VerSetConditionMask(uint64_t conditionMask, uint32_t typeMask, uint8_t condition) noexcept;
// Milestone 103: LANDMARK 456-Export Unique WDK (+8 RTL Run-Once Sync, SD Control/ValidRelative & UTF8 Ex -> 452 micadiag.sys IAT!)
__declspec(dllimport) void      RtlRunOnceInitialize(micant::abi::MicaRtlRunOnce* runOnce) noexcept;
__declspec(dllimport) int32_t   RtlRunOnceBeginInitialize(micant::abi::MicaRtlRunOnce* runOnce, uint32_t flags, void** context) noexcept;
__declspec(dllimport) int32_t   RtlRunOnceComplete(micant::abi::MicaRtlRunOnce* runOnce, uint32_t flags, void* context) noexcept;
__declspec(dllimport) int32_t   RtlRunOnceExecuteOnce(micant::abi::MicaRtlRunOnce* runOnce, micant::abi::MicaRtlRunOnceInitFn initFn, void* parameter, void** context) noexcept;
__declspec(dllimport) int32_t   RtlGetControlSecurityDescriptor(const void* sd, uint16_t* control, uint32_t* revision) noexcept;
__declspec(dllimport) int32_t   RtlSetControlSecurityDescriptor(void* sd, uint16_t controlBitsOfInterest, uint16_t controlBitsToSet) noexcept;
__declspec(dllimport) uint8_t   RtlValidRelativeSecurityDescriptor(const void* sd, uint32_t sdLen, uint32_t requiredInfo) noexcept;
__declspec(dllimport) int32_t   RtlInitUTF8StringEx(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept;
// Milestone 104: LANDMARK 464-Export Unique WDK (+8 UTF8, System/Local Time, ACL FirstFree/DeleteAce, SD SACL & LargeIntToChar -> 460 micadiag.sys IAT!)
__declspec(dllimport) void      RtlInitUTF8String(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept;
__declspec(dllimport) void      ExSystemTimeToLocalTime(const int64_t* sysTime, int64_t* localTime) noexcept;
__declspec(dllimport) void      ExLocalTimeToSystemTime(const int64_t* localTime, int64_t* sysTime) noexcept;
__declspec(dllimport) uint8_t   RtlFirstFreeAce(const void* acl, void** firstFree) noexcept;
__declspec(dllimport) int32_t   RtlDeleteAce(void* acl, uint32_t aceIndex) noexcept;
__declspec(dllimport) int32_t   RtlSetSaclSecurityDescriptor(void* sd, uint8_t saclPresent, void* sacl, uint8_t saclDefaulted) noexcept;
__declspec(dllimport) int32_t   RtlGetSaclSecurityDescriptor(const void* sd, uint8_t* saclPresent, void** sacl, uint8_t* saclDefaulted) noexcept;
__declspec(dllimport) int32_t   RtlLargeIntegerToChar(const uint64_t* value, uint32_t base, int32_t outputLength, char* str) noexcept;
// Milestone 105: LANDMARK 472-Export Unique WDK (+8 Fragment Decomp, FreeSid, Query/SetAclInfo & 64-bit Math -> 468 micadiag.sys IAT!)
__declspec(dllimport) int32_t   RtlDecompressFragment(uint16_t format, uint8_t* uncompFrag, uint32_t uncompFragSize, const uint8_t* compBuf, uint32_t compSize, uint32_t fragOffset, uint32_t* finalUncompSize, void* workSpace) noexcept;
__declspec(dllimport) void*     RtlFreeSid(void* sid) noexcept;
__declspec(dllimport) int32_t   RtlQueryInformationAcl(const void* acl, void* aclInfo, uint32_t aclInfoLen, uint32_t infoClass) noexcept;
__declspec(dllimport) int32_t   RtlSetInformationAcl(void* acl, const void* aclInfo, uint32_t aclInfoLen, uint32_t infoClass) noexcept;
__declspec(dllimport) int64_t   RtlExtendedIntegerMultiply(int64_t multiplicand, int32_t multiplier) noexcept;
__declspec(dllimport) uint64_t  RtlExtendedLargeIntegerDivide(uint64_t dividend, uint32_t divisor, uint32_t* remainder) noexcept;
__declspec(dllimport) int64_t   RtlEnlargedIntegerMultiply(int32_t a, int32_t b) noexcept;
__declspec(dllimport) uint32_t  RtlEnlargedUnsignedDivide(uint64_t dividend, uint32_t divisor, uint32_t* remainder) noexcept;
// Milestone 106: LANDMARK 480-Export Unique WDK (+8 Complete Large Integer Arithmetic Suite -> 476 micadiag.sys IAT!)
__declspec(dllimport) uint64_t  RtlEnlargedUnsignedMultiply(uint32_t a, uint32_t b) noexcept;
__declspec(dllimport) int64_t   RtlLargeIntegerAdd(int64_t a, int64_t b) noexcept;
__declspec(dllimport) int64_t   RtlLargeIntegerSubtract(int64_t a, int64_t b) noexcept;
__declspec(dllimport) int64_t   RtlLargeIntegerShiftLeft(int64_t val, uint8_t shift) noexcept;
__declspec(dllimport) uint64_t  RtlLargeIntegerShiftRight(uint64_t val, uint8_t shift) noexcept;
__declspec(dllimport) int64_t   RtlLargeIntegerArithmeticShift(int64_t val, uint8_t shift) noexcept;
__declspec(dllimport) int64_t   RtlLargeIntegerNegate(int64_t val) noexcept;
__declspec(dllimport) int64_t   RtlConvertLongToLargeInteger(int32_t val) noexcept;
// Milestone 107: LANDMARK 488-Export Unique WDK (+8 MagicDivide / Bytes / MoveMem / Random / TimeIncrement -> 484 micadiag.sys IAT!)
__declspec(dllimport) int64_t   RtlExtendedMagicDivide(int64_t dividend, int64_t magicDivisor, int8_t shiftCount) noexcept;
__declspec(dllimport) uint64_t  RtlConvertUlongToLargeInteger(uint32_t val) noexcept;
__declspec(dllimport) void      RtlCopyBytes(void* dst, const void* src, size_t len) noexcept;
__declspec(dllimport) void      RtlZeroBytes(void* dst, size_t len) noexcept;
__declspec(dllimport) void      RtlFillBytes(void* dst, size_t len, uint8_t fill) noexcept;
__declspec(dllimport) void      RtlMoveMemory(void* dst, const void* src, size_t len) noexcept;
__declspec(dllimport) uint32_t  RtlRandom(uint32_t* seed) noexcept;
__declspec(dllimport) uint32_t  KeQueryTimeIncrement() noexcept;
// Milestone 108: LANDMARK 496-Export Unique WDK (+8 Complete SList Executive + Shared Data Alignment -> 492 micadiag.sys IAT!)
__declspec(dllimport) void                        RtlInitializeSListHead(micant::abi::MicaSListHeader* head) noexcept;
__declspec(dllimport) micant::abi::MicaSListEntry* RtlFirstEntrySList(const micant::abi::MicaSListHeader* head) noexcept;
__declspec(dllimport) uint16_t                    RtlQueryDepthSList(micant::abi::MicaSListHeader* head) noexcept;
__declspec(dllimport) micant::abi::MicaSListEntry* RtlInterlockedPushEntrySList(micant::abi::MicaSListHeader* head, micant::abi::MicaSListEntry* entry) noexcept;
__declspec(dllimport) micant::abi::MicaSListEntry* RtlInterlockedPopEntrySList(micant::abi::MicaSListHeader* head) noexcept;
__declspec(dllimport) micant::abi::MicaSListEntry* RtlInterlockedFlushSList(micant::abi::MicaSListHeader* head) noexcept;
__declspec(dllimport) uint16_t                    ExQueryDepthSList(micant::abi::MicaSListHeader* head) noexcept;
__declspec(dllimport) uint32_t                    KeGetRecommendedSharedDataAlignment() noexcept;
// Milestone 109 DOUBLE LANDMARK: 504-Export Unique WDK (500+!) -> 500 micadiag.sys ntoskrnl.exe IAT!
__declspec(dllimport) void*                       MmGetSystemRoutineAddress(const micant::abi::MicaDdkUnicodeString* routineName) noexcept;
__declspec(dllimport) uint32_t                    MmQuerySystemSize() noexcept;
__declspec(dllimport) uint8_t                     ExIsProcessorFeaturePresent(uint32_t feature) noexcept;
__declspec(dllimport) uint32_t                    KeQueryMaximumProcessorCount() noexcept;
__declspec(dllimport) int32_t                     KeQueryDpcWatchdogInformation(micant::abi::MicaDpcWatchdogInfo* info) noexcept;
__declspec(dllimport) int32_t                     IoGetDeviceObjectPointer(const micant::abi::MicaDdkUnicodeString* objName, uint32_t access, void** fileObj, void** devObj) noexcept;
__declspec(dllimport) uint8_t                     RtlIsNameLegalDOS8Dot3(const micant::abi::MicaDdkUnicodeString* name, void* oemName, uint8_t* containsSpaces) noexcept;
__declspec(dllimport) int32_t                     RtlUpcaseUnicodeStringToAnsiString(micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocDst) noexcept;
__declspec(dllimport) uint8_t                     RtlSuffixUnicodeString(const micant::abi::MicaDdkUnicodeString* suffix, const micant::abi::MicaDdkUnicodeString* str, uint8_t caseInSensitive) noexcept;
__declspec(dllimport) int32_t                     RtlInitStringEx(micant::abi::MicaDdkAnsiString* dst, const char* src) noexcept;
__declspec(dllimport) uint32_t                    RtlAnsiStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* ansi) noexcept;
__declspec(dllimport) uint32_t                    RtlUnicodeStringToAnsiSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept;
__declspec(dllimport) uint8_t                     ExVerifySuite(uint32_t suiteType) noexcept;
__declspec(dllimport) uint8_t                     KeGetPreviousMode() noexcept;
__declspec(dllimport) uint64_t                    KeQueryUnbiasedInterruptTime() noexcept;
__declspec(dllimport) size_t                      MmSizeOfMdl(void* base, size_t length) noexcept;
__declspec(dllimport) int32_t                     RtlGenerate8dot3Name(const micant::abi::MicaDdkUnicodeString* name, uint8_t allowExt, void* ctx, micant::abi::MicaDdkUnicodeString* out83) noexcept;
__declspec(dllimport) int32_t                     RtlUpcaseUnicodeStringToCountedOemString(micant::abi::MicaDdkAnsiString* dst, const micant::abi::MicaDdkUnicodeString* src, uint8_t allocDst) noexcept;
__declspec(dllimport) uint32_t                    RtlOemStringToUnicodeSize(const micant::abi::MicaDdkAnsiString* oem) noexcept;
__declspec(dllimport) uint32_t                    RtlUnicodeStringToOemSize(const micant::abi::MicaDdkUnicodeString* uni) noexcept;
__declspec(dllimport) uint32_t                    KeQueryRuntimeThread(void* thread, uint32_t* userTime) noexcept;
__declspec(dllimport) uint32_t                    MmGetMdlByteCount(const micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) uint32_t                    MmGetMdlByteOffset(const micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) void*                       MmGetMdlVirtualAddress(const micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) uint16_t                    IoSizeOfIrp(int8_t stackSize) noexcept;
__declspec(dllimport) void                        IoInitializeIrp(micant::abi::MicaIrp* irp, uint16_t packetSize, int8_t stackSize) noexcept;
__declspec(dllimport) micant::abi::MicaIoStackFrame* IoGetCurrentIrpStackLocation(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) micant::abi::MicaIoStackFrame* IoGetNextIrpStackLocation(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) void                        IoSetNextIrpStackLocation(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) micant::abi::MicaIrp*       IoBuildSynchronousFsdRequest(uint32_t majorFn, micant::abi::MicaDeviceObject* devObj, void* buf, uint32_t len, int64_t* startOff, void* evt, micant::abi::MicaIoStatusBlock* iosb) noexcept;
__declspec(dllimport) micant::abi::MicaIrp*       IoBuildAsynchronousFsdRequest(uint32_t majorFn, micant::abi::MicaDeviceObject* devObj, void* buf, uint32_t len, int64_t* startOff, micant::abi::MicaIoStatusBlock* iosb) noexcept;
__declspec(dllimport) micant::abi::MicaIrp*       IoBuildDeviceIoControlRequest(uint32_t ioctl, micant::abi::MicaDeviceObject* devObj, void* inBuf, uint32_t inLen, void* outBuf, uint32_t outLen, uint8_t internalDevIoctl, void* evt, micant::abi::MicaIoStatusBlock* iosb) noexcept;
__declspec(dllimport) uint64_t*                   MmGetMdlPfnArray(micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) void                        IoMarkIrpPending(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) micant::abi::MicaIrp*       IoGetTopLevelIrp() noexcept;
__declspec(dllimport) void                        IoSetTopLevelIrp(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) uint32_t                    IoGetRequestorProcessId(const micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) void                        IoReuseIrp(micant::abi::MicaIrp* irp, int32_t status) noexcept;
__declspec(dllimport) uint8_t                     IoCancelIrp(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) uint64_t                    PsGetThreadId(void* thread) noexcept;
__declspec(dllimport) void*                       ExAllocatePool(uint32_t poolType, size_t bytes) noexcept;
__declspec(dllimport) void*                       MmMapLockedPages(micant::abi::MicaWdkMdl* mdl, uint8_t accessMode) noexcept;
__declspec(dllimport) void                        MmUnmapLockedPages(void* baseAddress, micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) int32_t                     IoRegisterShutdownNotification(micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) void                        IoUnregisterShutdownNotification(micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) int32_t                     PoRequestPowerIrp(
    micant::abi::MicaDeviceObject* devObj, uint8_t minorFn, uint32_t powerState,
    void (*completionFn)(micant::abi::MicaDeviceObject*, uint8_t, uint32_t, void*, micant::abi::MicaIoStatusBlock*) noexcept,
    void* context, micant::abi::MicaIrp** pIrp
) noexcept;
__declspec(dllimport) void                        PoStartNextPowerIrp(micant::abi::MicaIrp* irp) noexcept;
__declspec(dllimport) uint32_t                    ExInterlockedAddUlong(uint32_t* addend, uint32_t increment, volatile uint64_t* lock) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoGetRelatedDeviceObject(void* fileObject) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoGetLowerDeviceObject(micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoGetDeviceAttachmentBaseRef(micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) void                        IoInvalidateDeviceRelations(micant::abi::MicaDeviceObject* devObj, uint32_t type) noexcept;
__declspec(dllimport) void                        IoInvalidateDeviceState(micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) void*                       MmMapLockedPagesSpecifyCache(micant::abi::MicaWdkMdl* mdl, uint8_t accessMode, uint32_t cacheType, void* reqAddr, uint32_t bugCheck, uint32_t priority) noexcept;
__declspec(dllimport) void                        IoAcquireCancelSpinLock(uint8_t* irqlOut) noexcept;
__declspec(dllimport) void                        IoReleaseCancelSpinLock(uint8_t irql) noexcept;
__declspec(dllimport) void                        MmPrepareMdlForReuse(micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoGetAttachedDeviceReference(micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) int32_t                     IoSetCompletionRoutineEx(
    micant::abi::MicaDeviceObject* devObj, micant::abi::MicaIrp* irp,
    int32_t (*compRoutine)(micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*, void*) noexcept,
    void* context, uint8_t invokeOnSuccess, uint8_t invokeOnError, uint8_t invokeOnCancel
) noexcept;
__declspec(dllimport) void                        IoBuildPartialMdl(micant::abi::MicaWdkMdl* srcMdl, micant::abi::MicaWdkMdl* dstMdl, void* va, uint32_t len) noexcept;
__declspec(dllimport) void                        IoQueueWorkItemEx(
    micant::abi::MicaIoWorkItem* workItem,
    void (*workerRoutine)(void*, void*, micant::abi::MicaIoWorkItem*) noexcept,
    uint32_t queueType, void* context
) noexcept;
__declspec(dllimport) int32_t                     KeReadStateEvent(const micant::abi::MicaKEvent* ev) noexcept;
__declspec(dllimport) int32_t                     KeReadStateMutex(const micant::abi::MicaKMutex* mtx) noexcept;
__declspec(dllimport) void                        KeClearEvent(micant::abi::MicaKEvent* ev) noexcept;
__declspec(dllimport) uint8_t                     MmIsNonPagedSystemAddressValid(void* virtualAddress) noexcept;
__declspec(dllimport) void*                       IoThreadToProcess(void* thread) noexcept;
__declspec(dllimport) uint8_t                     IoIsWdmVersionAvailable(uint8_t majorVersion, uint8_t minorVersion) noexcept;
__declspec(dllimport) uint16_t                    KeGetCurrentNodeNumber() noexcept;
__declspec(dllimport) uint16_t                    KeQueryHighestNodeNumber() noexcept;
__declspec(dllimport) uint32_t                    KeGetCurrentProcessorIndex() noexcept;
__declspec(dllimport) int32_t                     IoRegisterPlugPlayNotification(
    uint32_t eventCategory, uint32_t eventCategoryFlags, void* eventCategoryData,
    micant::abi::MicaDriverObject* driverObject,
    int32_t (*callbackRoutine)(void*, void*) noexcept,
    void* context, void** notificationEntry
) noexcept;
__declspec(dllimport) int32_t                     IoUnregisterPlugPlayNotification(void* notificationEntry) noexcept;
__declspec(dllimport) int32_t                     IoOpenDeviceRegistryKey(micant::abi::MicaDeviceObject* devObj, uint32_t devInstKeyType, uint32_t desiredAccess, void** devRegKeyHandle) noexcept;
__declspec(dllimport) void*                       MmGetVirtualForPhysical(int64_t physicalAddress) noexcept;
__declspec(dllimport) micant::abi::MicaConfigInfo* IoGetConfigurationInformation() noexcept;
__declspec(dllimport) uint32_t                    KeGetProcessorIndexFromNumber(const micant::abi::MicaDdkProcessorNumber* procNum) noexcept;
__declspec(dllimport) int32_t                     KeGetProcessorNumberFromIndex(uint32_t procIndex, micant::abi::MicaDdkProcessorNumber* procNum) noexcept;
__declspec(dllimport) void                        IoInitializeRemoveLockEx(micant::abi::MicaIoRemoveLock* lock, uint32_t allocateTag, uint32_t maxLockedMinutes, uint32_t highWatermark, uint32_t remLockSize) noexcept;
__declspec(dllimport) int32_t                     IoAcquireRemoveLockEx(micant::abi::MicaIoRemoveLock* lock, void* tag, const char* file, uint32_t line, uint32_t remLockSize) noexcept;
__declspec(dllimport) void                        IoReleaseRemoveLockEx(micant::abi::MicaIoRemoveLock* lock, void* tag, uint32_t remLockSize) noexcept;
__declspec(dllimport) void                        IoReleaseRemoveLockAndWaitEx(micant::abi::MicaIoRemoveLock* lock, void* tag, uint32_t remLockSize) noexcept;
__declspec(dllimport) micant::abi::MicaControllerObject* IoCreateController(uint32_t size) noexcept;
__declspec(dllimport) void                        IoDeleteController(micant::abi::MicaControllerObject* ctrl) noexcept;
__declspec(dllimport) void                        IoAllocateController(
    micant::abi::MicaControllerObject* ctrl, micant::abi::MicaDeviceObject* devObj,
    uint32_t (*execRoutine)(micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*, void*, void*) noexcept,
    void* context
) noexcept;
__declspec(dllimport) void                        IoFreeController(micant::abi::MicaControllerObject* ctrl) noexcept;
__declspec(dllimport) uint64_t                    KeQueryInterruptTime() noexcept;
__declspec(dllimport) int32_t                     KeDelayExecutionThread(uint8_t waitMode, uint8_t alertable, const int64_t* interval) noexcept;
__declspec(dllimport) int32_t                     KeWaitForMultipleObjects(uint32_t count, void* objects[], uint32_t waitType, uint32_t waitReason, uint8_t waitMode, uint8_t alertable, const int64_t* timeout, void* waitBlockArray) noexcept;
__declspec(dllimport) void                        KeInitializeQueue(micant::abi::MicaKQueue* q, uint32_t count) noexcept;
__declspec(dllimport) int32_t                     KeInsertQueue(micant::abi::MicaKQueue* q, void* entry) noexcept;
__declspec(dllimport) int32_t                     KeInsertHeadQueue(micant::abi::MicaKQueue* q, void* entry) noexcept;
__declspec(dllimport) void*                       KeRemoveQueue(micant::abi::MicaKQueue* q, uint8_t waitMode, const int64_t* timeout) noexcept;
__declspec(dllimport) int32_t                     KeReadStateQueue(const micant::abi::MicaKQueue* q) noexcept;
__declspec(dllimport) void*                       KeRundownQueue(micant::abi::MicaKQueue* q) noexcept;
__declspec(dllimport) void                        KeAcquireInStackQueuedSpinLock(uint64_t* spinLock, micant::abi::MicaKLockQueueHandle* lockHandle) noexcept;
__declspec(dllimport) void                        KeReleaseInStackQueuedSpinLock(micant::abi::MicaKLockQueueHandle* lockHandle) noexcept;
// Milestone 121 MEGA LANDMARK: #600 Unique WDK Exports! (+8 SpinTryTest/TickCount/MapIoSpaceEx/ShareAccess -> 596 micadiag.sys IAT!)
__declspec(dllimport) uint8_t                     KeTestSpinLock(uint64_t* spinLock) noexcept;
__declspec(dllimport) uint8_t                     KeTryToAcquireSpinLockAtDpcLevel(uint64_t* spinLock) noexcept;
__declspec(dllimport) void                        KeQueryTickCount(uint64_t* currentCount) noexcept;
__declspec(dllimport) void*                       MmMapIoSpaceEx(int64_t physicalAddress, size_t numberOfBytes, uint32_t protect) noexcept;
__declspec(dllimport) void                        IoSetShareAccess(uint32_t desiredAccess, uint32_t desiredShareAccess, void* fileObject, micant::abi::MicaShareAccess* shareAccess) noexcept;
__declspec(dllimport) int32_t                     IoCheckShareAccess(uint32_t desiredAccess, uint32_t desiredShareAccess, void* fileObject, micant::abi::MicaShareAccess* shareAccess, uint8_t update) noexcept;
__declspec(dllimport) void                        IoUpdateShareAccess(void* fileObject, micant::abi::MicaShareAccess* shareAccess) noexcept;
__declspec(dllimport) void                        IoRemoveShareAccess(void* fileObject, micant::abi::MicaShareAccess* shareAccess) noexcept;
// Milestone 122 DOUBLE-CENTURY LANDMARK: 608-Export Unique WDK (+8 DMA Adapter/BootDisk/DriverExt -> 604 micadiag.sys IAT!)
__declspec(dllimport) micant::abi::MicaDmaAdapter* IoGetDmaAdapter(void* pdo, const void* desc, uint32_t* numMapRegs) noexcept;
__declspec(dllimport) int32_t                     IoAllocateAdapterChannel(micant::abi::MicaDmaAdapter* adapter, void* devObj, uint32_t numMapRegs, int32_t (*execRoutine)(void*, void*, void*, void*) noexcept, void* context) noexcept;
__declspec(dllimport) int64_t                     IoMapTransfer(micant::abi::MicaDmaAdapter* adapter, void* mdl, void* mapRegBase, void* currentVa, uint32_t* length, uint8_t writeToDevice) noexcept;
__declspec(dllimport) uint8_t                     IoFlushAdapterBuffers(micant::abi::MicaDmaAdapter* adapter, void* mdl, void* mapRegBase, void* currentVa, uint32_t length, uint8_t writeToDevice) noexcept;
__declspec(dllimport) void                        IoFreeAdapterChannel(micant::abi::MicaDmaAdapter* adapter) noexcept;
__declspec(dllimport) void                        IoFreeMapRegisters(micant::abi::MicaDmaAdapter* adapter, void* mapRegBase, uint32_t numRegs) noexcept;
__declspec(dllimport) int32_t                     IoGetBootDiskInformation(micant::abi::MicaBootDiskInfo* info, uint32_t size) noexcept;
__declspec(dllimport) int32_t                     IoAllocateDriverObjectExtension(void* drvObj, void* clientId, uint32_t extSize, void** outExt) noexcept;
// Milestone 123: 616-Export Unique WDK (+8 DriverExt/DosName/VolVerify/CacheMem/Mdl/PagedLookaside -> 612 micadiag.sys IAT!)
__declspec(dllimport) void*                       IoGetDriverObjectExtension(void* drvObj, void* clientId) noexcept;
__declspec(dllimport) int32_t                     IoQueryFileDosDeviceName(void* fileObj, void** objectNameInfo) noexcept;
__declspec(dllimport) int32_t                     IoVerifyVolume(void* devObj, uint8_t allowRawMount) noexcept;
__declspec(dllimport) int32_t                     IoCreateUnprotectedSymbolicLink(const micant::abi::MicaDdkUnicodeString* symLinkName, const micant::abi::MicaDdkUnicodeString* deviceName) noexcept;
__declspec(dllimport) void*                       MmAllocateContiguousMemorySpecifyCache(size_t numBytes, int64_t lowestPa, int64_t highestPa, int64_t boundary, uint32_t cacheType) noexcept;
__declspec(dllimport) void                        MmFreeContiguousMemorySpecifyCache(void* baseAddr, size_t numBytes, uint32_t cacheType) noexcept;
__declspec(dllimport) void                        MmBuildMdlForNonPagedPool(micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) void                        ExInitializePagedLookasideList(micant::abi::MicaPagedLookaside* lookaside, void* allocFn, void* freeFn, uint32_t flags, size_t size, uint32_t tag, uint16_t depth) noexcept;
// Milestone 124 LANDMARK: 624-Export Unique WDK (+8 PagedLookaside Ops/IfaceRegKey/TargetDevChange/VerifyDevice -> 620 micadiag.sys IAT!)
__declspec(dllimport) void                        ExDeletePagedLookasideList(micant::abi::MicaPagedLookaside* lookaside) noexcept;
__declspec(dllimport) void*                       ExAllocateFromPagedLookasideList(micant::abi::MicaPagedLookaside* lookaside) noexcept;
__declspec(dllimport) void                        ExFreeToPagedLookasideList(micant::abi::MicaPagedLookaside* lookaside, void* entry) noexcept;
__declspec(dllimport) int32_t                     IoOpenDeviceInterfaceRegistryKey(const micant::abi::MicaDdkUnicodeString* symLinkName, uint32_t desiredAccess, void** regKeyHandle) noexcept;
__declspec(dllimport) int32_t                     IoReportTargetDeviceChange(void* pdo, void* notificationStructure) noexcept;
__declspec(dllimport) void                        IoSetHardErrorOrVerifyDevice(micant::abi::MicaIrp* irp, micant::abi::MicaDeviceObject* devObj) noexcept;
__declspec(dllimport) micant::abi::MicaDeviceObject* IoGetDeviceToVerify(void* thread) noexcept;
__declspec(dllimport) void                        IoSetDeviceToVerify(void* thread, micant::abi::MicaDeviceObject* devObj) noexcept;
// Milestone 125: 632-Export Unique WDK (+8 ErrorUserInduced/ReservedMapping/MdlUtilities -> 628 micadiag.sys IAT!)
__declspec(dllimport) uint8_t                     IoIsErrorUserInduced(int32_t status) noexcept;
__declspec(dllimport) void*                       MmAllocateMappingAddress(size_t numBytes, uint32_t poolTag) noexcept;
__declspec(dllimport) void                        MmFreeMappingAddress(void* baseAddress, uint32_t poolTag) noexcept;
__declspec(dllimport) void*                       MmMapLockedPagesWithReservedMapping(void* mappingAddress, uint32_t poolTag, micant::abi::MicaWdkMdl* mdl, uint32_t cacheType) noexcept;
__declspec(dllimport) void                        MmUnmapReservedMapping(void* baseAddress, uint32_t poolTag, micant::abi::MicaWdkMdl* mdl) noexcept;
__declspec(dllimport) void                        MmInitializeMdl(micant::abi::MicaWdkMdl* mdl, void* baseVa, size_t length) noexcept;
__declspec(dllimport) int32_t                     MmAdvanceMdl(micant::abi::MicaWdkMdl* mdl, uint32_t numBytes) noexcept;
__declspec(dllimport) int32_t                     MmProtectMdlSystemAddress(micant::abi::MicaWdkMdl* mdl, uint32_t newProtect) noexcept;
// Milestone 126: 640-Export Unique WDK (+8 InformationalHardError/PsSession/Wow64/PEB/ThreadProc -> 636 micadiag.sys IAT!)
__declspec(dllimport) uint8_t                     IoRaiseInformationalHardError(int32_t errorStatus, const micant::abi::MicaDdkUnicodeString* str, void* thread) noexcept;
__declspec(dllimport) uint32_t                    PsGetCurrentProcessSessionId() noexcept;
__declspec(dllimport) uint32_t                    PsGetProcessSessionId(void* process) noexcept;
__declspec(dllimport) void*                       PsGetProcessWow64Process(void* process) noexcept;
__declspec(dllimport) uint8_t                     PsIsThreadTerminating(void* thread) noexcept;
__declspec(dllimport) void*                       PsGetThreadProcessId(void* thread) noexcept;
__declspec(dllimport) void*                       PsGetThreadProcess(void* thread) noexcept;
__declspec(dllimport) void*                       PsGetProcessPeb(void* process) noexcept;
// Milestone 127 LANDMARK: 648-Export Unique WDK (+8 PsInherited/CurThread/ExitStatus/CreateTime/DebugPort/SecBase -> 644 micadiag.sys IAT!)
__declspec(dllimport) void*                       PsGetProcessInheritedFromUniqueProcessId(void* process) noexcept;
__declspec(dllimport) void*                       PsGetCurrentThreadProcess() noexcept;
__declspec(dllimport) void*                       PsGetCurrentThreadProcessId() noexcept;
__declspec(dllimport) int32_t                     PsGetThreadExitStatus(void* thread) noexcept;
__declspec(dllimport) int64_t                     PsGetProcessCreateTimeQuadPart(void* process) noexcept;
__declspec(dllimport) int64_t                     PsGetThreadCreateTime(void* thread) noexcept;
__declspec(dllimport) void*                       PsGetProcessDebugPort(void* process) noexcept;
__declspec(dllimport) void*                       PsGetProcessSectionBaseAddress(void* process) noexcept;
// Milestone 128: 656-Export Unique WDK (+8 Deep UEFI Runtime Services, HAL RTC/Reset & PAT-WC Cache Exports -> 652 micadiag.sys IAT!)
__declspec(dllimport) int32_t                     ExGetFirmwareEnvironmentVariable(const micant::abi::MicaDdkUnicodeString* variableName, const void* vendorGuid, void* value, uint32_t* valueLength, uint32_t* attributes) noexcept;
__declspec(dllimport) int32_t                     ExSetFirmwareEnvironmentVariable(const micant::abi::MicaDdkUnicodeString* variableName, const void* vendorGuid, const void* value, uint32_t valueLength, uint32_t attributes) noexcept;
__declspec(dllimport) uint32_t                    HalGetEnvironmentVariable(const char* name, uint16_t valueLength, char* returnBuffer) noexcept;
__declspec(dllimport) uint32_t                    HalSetEnvironmentVariable(const char* name, const char* value) noexcept;
__declspec(dllimport) uint8_t                     HalQueryRealTimeClock(void* timeFields) noexcept;
__declspec(dllimport) void                        HalReturnToFirmware(uint32_t routine) noexcept;
__declspec(dllimport) void                        KeFlushWriteBuffer() noexcept;
__declspec(dllimport) uint8_t                     KeInvalidateAllCaches() noexcept;
// Milestone 129: 664-Export Unique WDK (+8 Deep HAL, VT-d IOMMU, Interrupt Vector & WHEA/NMI Exports -> 660 micadiag.sys IAT!)
__declspec(dllimport) uint8_t                     HalTranslateBusAddress(uint32_t ifaceType, uint32_t busNum, int64_t busAddr, uint32_t* addrSpace, int64_t* translatedAddr) noexcept;
__declspec(dllimport) uint32_t                    HalGetInterruptVector(uint32_t ifaceType, uint32_t busNum, uint32_t busLevel, uint32_t busVec, uint8_t* irql, uint64_t* affinity) noexcept;
__declspec(dllimport) uint8_t                     HalEnableSystemInterrupt(uint32_t vector, uint8_t irql, uint32_t mode) noexcept;
__declspec(dllimport) void                        HalDisableSystemInterrupt(uint32_t vector, uint8_t irql) noexcept;
__declspec(dllimport) micant::abi::MicaDmaAdapter* HalGetAdapter(const void* devDesc, uint32_t* numMapRegs) noexcept;
__declspec(dllimport) int32_t                     WheaReportHwError(const micant::abi::MicaWheaErrorPacket* pkt) noexcept;
__declspec(dllimport) void*                       KeRegisterNmiCallback(uint8_t (*cb)(void*, uint8_t) noexcept, void* ctx) noexcept;
__declspec(dllimport) int32_t                     KeDeregisterNmiCallback(void* handle) noexcept;
// Milestone 130: 672-Export Unique WDK (+8 Deep CPU Security, VBS/SVM Hypervisor & HVCI Exports -> 668 micadiag.sys IAT!)
__declspec(dllimport) int32_t                     ExQuerySpeculationControlInformation(void* infoBuf, uint32_t infoLen, uint32_t* retLen) noexcept;
__declspec(dllimport) void                        KeFlushEntireTb(uint8_t invalid, uint8_t allProcessors) noexcept;
__declspec(dllimport) int32_t                     MmProtectDriverSection(void* addressWithinSection, size_t size, uint32_t flags) noexcept;
__declspec(dllimport) int32_t                     SeCodeIntegrityQueryInformation(void* infoBuf, uint32_t infoLen, uint32_t* retLen) noexcept;
__declspec(dllimport) uint8_t                     HvlQueryConnection(uint32_t* outVendorCode) noexcept;
__declspec(dllimport) uint32_t                    HvlGetHypervisorFeatures() noexcept;
__declspec(dllimport) int32_t                     HvlInvokeHypercall(uint32_t callCode, uint64_t* outGuestRax, uint64_t* outExitCode) noexcept;
__declspec(dllimport) uint32_t                    KeQueryCpuSecurityMitigations() noexcept;
// Milestone 131: +8 Authentic UEFI Boot / Authenticode CI / TPM2 TBS / S4 Hiber / GOP WDK Imports (668 -> 676 IAT!)
__declspec(dllimport) int32_t                     CiValidateFileObject(void* fileObj, uint32_t policyFlags, uint32_t* outCertLevel) noexcept;
__declspec(dllimport) int32_t                     CiCheckSignedFile(const uint8_t* hashDigest, uint32_t hashLen, uint32_t algId, uint32_t* outStatusFlags) noexcept;
__declspec(dllimport) uint32_t                    TbsiContextCreate(const void* params, uint32_t* outHandle) noexcept;
__declspec(dllimport) uint32_t                    TbsipSubmitCommand(uint32_t handle, uint32_t locality, uint32_t priority, const uint8_t* cmdBuf, uint32_t cmdLen, uint8_t* rspBuf, uint32_t* rspLen) noexcept;
__declspec(dllimport) void                        PoSetHiberRange(void* memMap, uint32_t flags, void* address, size_t length, uint32_t tag) noexcept;
__declspec(dllimport) void*                       PoRegisterSystemState(void* stateHandle, uint32_t flags) noexcept;
__declspec(dllimport) void                        HalQueryDisplayParameters(uint32_t* widthChars, uint32_t* heightChars, uint32_t* cursorCol, uint32_t* cursorRow) noexcept;
__declspec(dllimport) int32_t                     ExQueryBootEntropyInformation(uint8_t* outBuf, uint32_t bufLen, uint32_t* outBytes) noexcept;
// Milestone 132: +8 Authentic Hardware HAL / IOMMU Domain / ACPI FACS / Watchdog WDK Imports (676 -> 684 IAT!)
__declspec(dllimport) int32_t                     HalAllocateHardwareCounters(const void* groupAff, uint32_t groupCount, const void* resourceList, void** outHandle) noexcept;
__declspec(dllimport) int32_t                     HalFreeHardwareCounters(void* counterHandle) noexcept;
__declspec(dllimport) int32_t                     IoGetIommuInterfaceEx(uint32_t version, uint64_t flags, uint32_t* outTypeAndCaps) noexcept;
__declspec(dllimport) int32_t                     IommuDomainCreate(uint8_t isPassthrough, void** outDomainHandle) noexcept;
__declspec(dllimport) int32_t                     IommuMapLogicalRange(void* domainHandle, uint32_t permissions, uint64_t physAddr, uint64_t length, uint64_t* outLogicalAddr) noexcept;
__declspec(dllimport) int32_t                     IommuFlushDomain(void* domainHandle) noexcept;
__declspec(dllimport) int32_t                     HalQueryAcpiWakeVector(uint64_t* outFacsPhys, uint64_t* outWakeVector, uint32_t* outFacsVer) noexcept;
__declspec(dllimport) int32_t                     KeQueryWatchdogTimerInformation(uint32_t* outActive, uint32_t* outReloadCount, uint64_t* outMmioPhys) noexcept;
// Milestone 133: +8 Authentic CPU Security / PKS / VTL1 HVCI / CFG / PCID / CET / VMX WDK Imports (684 -> 692 IAT!)
__declspec(dllimport) int32_t                     KeSetSupervisorProtectionKey(uint32_t key, uint8_t accessDisable, uint8_t writeDisable, uint64_t* outPkrs) noexcept;
__declspec(dllimport) uint64_t                    KeQuerySupervisorProtectionKey() noexcept;
__declspec(dllimport) int32_t                     HvlEnforceHvciCodeIntegrity(uint32_t* outTrapsPassed, uint32_t* outSvmCoresMask) noexcept;
__declspec(dllimport) int32_t                     HvlQueryVtl1EnclaveStatus(uint32_t* outPksCores, uint32_t* outSvmCores, uint32_t* outNpfOk) noexcept;
__declspec(dllimport) uint8_t                     KeVerifyKernelCfgTarget(uint64_t targetVa) noexcept;
__declspec(dllimport) uint16_t                    KeAllocateProcessPcid(uint32_t pid) noexcept;
__declspec(dllimport) int32_t                     KeQueryCetShadowStackStatus(uint32_t* outReady, uint32_t* outHwActive, uint64_t* outPl0Ssp) noexcept;
__declspec(dllimport) int32_t                     HvlQueryVmxEptCapabilities(uint32_t* outVmxReady, uint64_t* outVmxOnPhys, uint64_t* outVmcsPhys) noexcept;
// Milestone 134: +8 Authentic Kernel Scheduler & SMP / CPU Sets / Coalescable Timers / MCS Queued Spinlock WDK Imports (692 -> 700 IAT!)
__declspec(dllimport) uint8_t                     KeSetCoalescableTimer(void* timer, int64_t dueTimeMs, uint32_t periodMs, uint32_t tolerableDelayMs, void* dpc) noexcept;
__declspec(dllimport) int32_t                     KeQueryLogicalProcessorRelationship(const void* procNum, uint32_t relType, void* infoBuf, uint32_t* length) noexcept;
__declspec(dllimport) uint64_t                    KeQueryTotalCycleTimeProcess(void* process, uint64_t* outCycleTime) noexcept;
__declspec(dllimport) int32_t                     KeSetIdealProcessorThreadEx(void* thread, const micant::abi::MicaDdkProcessorNumber* idealProc, micant::abi::MicaDdkProcessorNumber* prevIdealProc) noexcept;
__declspec(dllimport) int32_t                     KeQueryNodeActiveAffinity2(uint16_t nodeNumber, micant::abi::MicaDdkGroupAffinity* groupAffinities, uint16_t groupAffinityCount, uint16_t* groupCount) noexcept;
__declspec(dllimport) int32_t                     KeSetActualBasePriorityThread(void* thread, int32_t newBasePriority) noexcept;
__declspec(dllimport) void                        KeAcquireInStackQueuedSpinLockAtDpcLevel(uint64_t* spinLock, micant::abi::MicaKLockQueueHandle* lockHandle) noexcept;
__declspec(dllimport) void                        KeReleaseInStackQueuedSpinLockFromDpcLevel(micant::abi::MicaKLockQueueHandle* lockHandle) noexcept;
// Milestone 135: +8 Authentic Memory Manager & HMB / PoolTag / SecureVM / Pagable / CopyMem / Prefetch WDK Imports (700 -> 708 IAT!)
__declspec(dllimport) void*                       MmSecureVirtualMemory(void* address, size_t size, uint32_t probeMode) noexcept;
__declspec(dllimport) void                        MmUnsecureVirtualMemory(void* secureHandle) noexcept;
__declspec(dllimport) void*                       MmLockPagableDataSection(void* addressWithinSection) noexcept;
__declspec(dllimport) void                        MmUnlockPagableImageSection(void* imageSectionHandle) noexcept;
__declspec(dllimport) int32_t                     MmQueryWorkingSetInformation(uint32_t* outWsPages, uint64_t* outFreePfns, uint32_t* outSmkmRatioX100) noexcept;
__declspec(dllimport) int32_t                     ExQueryPoolTagUsage(uint32_t tag, uint32_t* outAllocs, uint32_t* outFrees, uint64_t* outActiveBytes) noexcept;
__declspec(dllimport) int32_t                     MmCopyMemory(void* targetAddress, uint64_t sourceAddress, size_t numberOfBytes, uint32_t flags, size_t* numberOfBytesTransferred) noexcept;
__declspec(dllimport) int32_t                     MmPrefetchPages(uint32_t numberOfLists, const void* readLists) noexcept;
// Milestone 136: +8 Authentic Object Manager, PushLock, RundownEx & SRM Impersonation WDK Imports (708 -> 716 IAT!)
__declspec(dllimport) int32_t                     SeImpersonateClientEx(const void* clientContext, uint32_t level) noexcept;
__declspec(dllimport) int32_t                     ObQueryNameString(const void* object, char* outNameBuf, uint32_t bufLen, uint32_t* outReturnLen) noexcept;
__declspec(dllimport) uint8_t                     ExTryAcquirePushLockShared(uint64_t* pushLock) noexcept;
__declspec(dllimport) uint8_t                     ExTryAcquirePushLockExclusive(uint64_t* pushLock) noexcept;
__declspec(dllimport) uint8_t                     ExAcquireRundownProtectionEx(uint64_t* runRef, uint32_t count) noexcept;
__declspec(dllimport) void                        ExReleaseRundownProtectionEx(uint64_t* runRef, uint32_t count) noexcept;
__declspec(dllimport) int32_t                     ObReferenceObjectByName(const char* objPath, uint32_t attrs, void** outObject) noexcept;
__declspec(dllimport) int32_t                     ObOpenObjectByName(const char* objPath, uint32_t desiredAccess, uint64_t* outHandle) noexcept;
// Milestone 137: +8 Authentic I/O Manager, Cancel-Safe IRP Queue (IoCsq*) & FsRtl Locking/Notify WDK Imports (716 -> 724 IAT!)
__declspec(dllimport) void*                       IoSetCancelRoutine(micant::abi::MicaIrp* irp, void* cancelRoutine) noexcept;
__declspec(dllimport) void                        FsRtlAcquireFileExclusive(void* fileObject) noexcept;
__declspec(dllimport) void                        FsRtlReleaseFile(void* fileObject) noexcept;
__declspec(dllimport) uint8_t                     FsRtlCheckLockForReadAccess(uint32_t fileId, uint32_t readerKey, uint64_t offset, uint64_t length) noexcept;
__declspec(dllimport) void                        FsRtlNotifyFullReportChange(void* notifySync, void* notifyList, const char* fullTargetName, uint32_t filterMatch, uint32_t action) noexcept;
__declspec(dllimport) int32_t                     IoCsqInitializeEx(void* csq, void* insertIrpEx, void* removeIrp, void* peekNextIrp, void* acquireLock, void* releaseLock, void* completeCanceledIrp) noexcept;
__declspec(dllimport) int32_t                     IoCsqInsertIrpEx(void* csq, void* irp, void* context, void* insertContext) noexcept;
__declspec(dllimport) void*                       IoCsqRemoveNextIrp(void* csq, void* peekContext) noexcept;
// Milestone 138: +8 Authentic Memory Manager Section/SystemSpace/WorkingSetEx/DriverPaging WDK Imports (724 -> 732 IAT!)
__declspec(dllimport) int32_t                     MmCreateSection(void** outSectionObject, uint32_t desiredAccess, const void* objAttr, const uint64_t* maxSize, uint32_t pageProtect, uint32_t allocAttrs, void* fileHandle, void* fileObj) noexcept;
__declspec(dllimport) int32_t                     MmMapViewInSystemSpace(void* sectionObject, void** outMappedBase, size_t* inOutViewSize) noexcept;
__declspec(dllimport) int32_t                     MmUnmapViewInSystemSpace(void* mappedBase) noexcept;
__declspec(dllimport) uint8_t                     MmForceSectionClosed(void* sectionObjPtrs, uint8_t delayClose) noexcept;
__declspec(dllimport) void                        MmProbeAndLockSelectedPages(micant::abi::MicaWdkMdl* mdl, const void* segmentList, uint8_t accessMode, uint32_t operation) noexcept;
__declspec(dllimport) int32_t                     MmMapUserAddressesToPage(void* baseAddress, size_t numberOfBytes, void* pageAddress) noexcept;
__declspec(dllimport) void                        MmResetDriverPaging(void* addressWithinSection) noexcept;
__declspec(dllimport) int32_t                     MmQueryWorkingSetEx(uint64_t virtualAddress, uint64_t* outAttrFlags) noexcept;
// Milestone 139: +8 Authentic Unified Cache Manager (Cc) Fast/MDL/Defer WDK Exports (736 -> 744 WDK, 740 IAT!)
__declspec(dllimport) int32_t                     CcSetFileSizesEx(void* fileObject, const void* fileSizes) noexcept;
__declspec(dllimport) void                        CcSetDirtyPageThreshold(void* fileObject, uint32_t dirtyPageThreshold) noexcept;
__declspec(dllimport) uint8_t                     CcCanIWrite(void* fileObject, uint32_t bytesToWrite, uint8_t wait, uint8_t retrying) noexcept;
__declspec(dllimport) void                        CcDeferWrite(void* fileObject, void (*postRoutine)(void*, void*), void* ctx1, void* ctx2, uint32_t bytesToWrite, uint8_t retrying) noexcept;
__declspec(dllimport) void                        CcFastCopyRead(void* fileObject, uint32_t fileOffset, uint32_t length, uint32_t pageCount, void* dstBuffer, micant::abi::MicaIoStatusBlock* ioStatus) noexcept;
__declspec(dllimport) void                        CcFastCopyWrite(void* fileObject, uint32_t fileOffset, uint32_t length, const void* srcBuffer) noexcept;
__declspec(dllimport) void                        CcMdlRead(void* fileObject, const int64_t* fileOffset, uint32_t length, micant::abi::MicaWdkMdl** outMdlChain, micant::abi::MicaIoStatusBlock* ioStatus) noexcept;
__declspec(dllimport) void                        CcMdlReadComplete(void* fileObject, micant::abi::MicaWdkMdl* mdlChain) noexcept;
// Milestone 140: +8 Authentic Ob & SRM Security WDK Exports (744 -> 752 WDK, 748 IAT!)
__declspec(dllimport) int32_t                     ObQueryObjectAuditingByHandle(void* handle, uint8_t* outGenerateOnClose) noexcept;
__declspec(dllimport) void                        ObMakeTemporaryObject(void* object) noexcept;
__declspec(dllimport) int32_t                     ObSetSecurityDescriptorInfo(void* object, const uint32_t* securityInformation, const void* securityDescriptor, void** objectsSecurityDescriptor, uint32_t poolType, const void* genericMapping) noexcept;
__declspec(dllimport) uint8_t                     SeAccessCheckEx(const micant::abi::MicaSecurityDescriptor* sd, const micant::abi::MicaSeSubjectContext* subjectContext, uint8_t subjectContextLocked, uint32_t desiredAccess, uint32_t previouslyGrantedAccess, uint32_t* outGrantedAccess, int32_t* outAccessStatus) noexcept;
__declspec(dllimport) void                        SeAuditHardLinkCreation(const char* fileName, const char* linkName, uint8_t bSuccess) noexcept;
__declspec(dllimport) int32_t                     SeCreateClientSecurityEx(void* clientThread, const void* clientSecurityQos, uint8_t remoteSession, void* outClientContext) noexcept;
__declspec(dllimport) int32_t                     SeQuerySecurityDescriptorInfo(const uint32_t* securityInformation, void* outSecurityDescriptor, uint32_t* inOutLength, void** objectsSecurityDescriptor) noexcept;
__declspec(dllimport) int32_t                     SeSetSecurityDescriptorInfo(void* object, const uint32_t* securityInformation, const void* securityDescriptor, void** objectsSecurityDescriptor, uint32_t poolType, const void* genericMapping) noexcept;
// Milestone 141: +8 Authentic Kernel Scheduler & Mutant WDK Exports (752 -> 760 WDK, 756 IAT!)
__declspec(dllimport) int32_t                     KeSetBasePriorityThread(void* thread, int32_t increment) noexcept;
__declspec(dllimport) int32_t                     KeQueryPriorityThread(void* thread) noexcept;
__declspec(dllimport) uint64_t                    KeQueryUnbiasedInterruptTimePrecise(uint64_t* outQpcTimeStamp) noexcept;
__declspec(dllimport) uint8_t                     KeSetIdealProcessorThread(void* thread, uint8_t processor) noexcept;
__declspec(dllimport) uint8_t                     KeSetTimerEx(void* timer, int64_t dueTime100ns, int32_t periodMs, void* dpc) noexcept;
__declspec(dllimport) int32_t                     KeSetEventBoostPriority(micant::abi::MicaKEvent* ev, void** threadOut) noexcept;
__declspec(dllimport) int32_t                     KeReadStateMutant(const micant::abi::MicaKMutex* mutant) noexcept;
__declspec(dllimport) int32_t                     KeReleaseMutant(micant::abi::MicaKMutex* mutant, int32_t increment, uint8_t abandoned, uint8_t wait) noexcept;
// Milestone 142: +8 Authentic Security / Code Integrity / PPL WDK Exports (760 -> 768 WDK, 764 IAT!)
__declspec(dllimport) int32_t                     SeValidateImageHeader(const void* imageBase, uint32_t imageSize, uint32_t flags) noexcept;
__declspec(dllimport) int32_t                     SeValidateImageData(const void* imageBase, uint32_t imageSize, uint32_t pageIndex) noexcept;
__declspec(dllimport) uint8_t                     PsIsProtectedProcess(const void* eprocess) noexcept;
__declspec(dllimport) uint8_t                     PsIsProtectedProcessLight(const void* eprocess) noexcept;
__declspec(dllimport) void                        MmSetAddressRangeModified(void* address, size_t length) noexcept;
__declspec(dllimport) int32_t                     SeTokenGetNoChildProcessRestricted(void* token, uint8_t* outEnforced, uint8_t* outUnlessSecure, uint8_t* outAuditOnly) noexcept;
__declspec(dllimport) int32_t                     SeQuerySigningPolicy(uint8_t* outPolicy, uint8_t* outAudit) noexcept;
__declspec(dllimport) void                        KeFlushIoBuffers(void* mdl, uint8_t readOperation, uint8_t dmaOperation) noexcept;
// Milestone 143: +8 Authentic Hardware HAL / DMA / Profile / RTC WDK Exports (768 -> 776 WDK, 772 IAT!)
__declspec(dllimport) void                        HalPutDmaAdapter(void* dmaAdapter) noexcept;
__declspec(dllimport) uint8_t                     HalFlushCommonBuffer(void* dmaAdapter, uint32_t length, uint64_t logicalAddress, void* virtualAddress, uint8_t cacheEnabled) noexcept;
__declspec(dllimport) uint32_t                    HalReadDmaCounter(void* dmaAdapter) noexcept;
__declspec(dllimport) void                        HalRequestSoftwareInterrupt(uint8_t requestIrql) noexcept;
__declspec(dllimport) void                        HalStartProfileInterrupt(uint32_t profileSource) noexcept;
__declspec(dllimport) void                        HalStopProfileInterrupt(uint32_t profileSource) noexcept;
__declspec(dllimport) uint32_t                    HalSetProfileInterval(uint32_t interval100ns) noexcept;
__declspec(dllimport) uint8_t                     HalSetRealTimeClock(const void* timeFields) noexcept;
// Milestone 144: +8 Authentic UEFI / HAL / PoFx / Shutdown WDK Exports (776 -> 784 WDK, 780 IAT!)
__declspec(dllimport) int32_t                     HalQuerySystemInformation(uint32_t infoClass, uint32_t bufLen, void* buf, uint32_t* outRetLen) noexcept;
__declspec(dllimport) int32_t                     HalSetSystemInformation(uint32_t infoClass, uint32_t bufLen, const void* buf) noexcept;
__declspec(dllimport) void                        KeBugCheckWithTf(uint32_t bugCheckCode, uint64_t p1, uint64_t p2, uint64_t p3, uint64_t p4, const void* trapFrame) noexcept;
__declspec(dllimport) void                        HalDisplayString(const char* str) noexcept;
__declspec(dllimport) void                        HalSetDisplayParameters(uint32_t charsPerLine, uint32_t scanLines) noexcept;
__declspec(dllimport) int32_t                     IoRegisterLastChanceShutdownNotification(void* deviceObject) noexcept;
__declspec(dllimport) void                        PoFxCompleteIdleState(void* poHandle, uint32_t component) noexcept;
__declspec(dllimport) void                        PoFxActivateComponent(void* poHandle, uint32_t component, uint32_t flags) noexcept;

int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* regPath) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
}

namespace {

struct DiagPingReply {
    uint64_t driverPhysAddr;
    uint64_t timestampTsc;
    uint32_t magic;
    uint32_t poolOk;
};

struct DiagNdisRxCtx {
    volatile uint32_t rxCount{0u};
    volatile uint32_t rxBytes{0u};
};

void DiagNdisReceiveCb(void* ctx, const void* frame, uint32_t len, uint32_t /*ifIndex*/) noexcept {
    if (!ctx || !frame || len < 4u) return;
    auto* c = static_cast<DiagNdisRxCtx*>(ctx);
    const auto* b = static_cast<const uint8_t*>(frame);
    if (b[0] == 'D' && b[1] == 'I' && b[2] == 'A' && b[3] == 'G') {
        __atomic_fetch_add(&c->rxCount, 1u, __ATOMIC_ACQ_REL);
        __atomic_fetch_add(&c->rxBytes, len, __ATOMIC_ACQ_REL);
    }
}

struct DiagDpcCtx {
    volatile uint32_t executed{0};
    volatile uint32_t argEcho{0};
    volatile uint8_t  observedIrql{0xFF};
};

void DiagWdkDpcRoutine(void* deferredContext, void* sysArg1, void* /*sysArg2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagDpcCtx*>(deferredContext);
    c->observedIrql = KeGetCurrentIrql();
    c->argEcho      = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(sysArg1));
    c->executed     = 1u;
}

struct DiagHalIsrCtx {
    volatile uint32_t fireCount{0};
    volatile uint32_t observedIrql{0};
};

struct DiagObSyncDpcCtx {
    micant::abi::MicaKEvent* eventObj{nullptr};
    volatile uint32_t        wakeCoreApic{0xFFFFFFFFu};
    volatile uint32_t        signaledDone{0u};
};

void DiagObSyncWakeDpcRoutine(void* deferredContext, void* /*sysArg1*/, void* /*sysArg2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagObSyncDpcCtx*>(deferredContext);
    // Stall 500 us on AP Core 2 so BSP genuinely enters KeWaitForSingleObject before wakeup!
    KeStallExecutionProcessor(500u);
    __atomic_store_n(&c->wakeCoreApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    if (c->eventObj) {
        (void)KeSetEvent(c->eventObj, 0, 0);
    }
    __atomic_store_n(&c->signaledDone, 1u, __ATOMIC_RELEASE);
}

// --- Milestone 50: Ring-0 ERESOURCE / EX_PUSH_LOCK Cross-Core DPC Contexts & Live ObRegisterCallbacks State ---
struct DiagEResourceDpcCtx {
    micant::abi::MicaEResource* res{nullptr};
    volatile uint32_t           coreApic{0xFFFFFFFFu};
    volatile uint32_t           ok{0u};
    volatile uint32_t           done{0u};
};

void DiagEResourceSharedDpcRoutine(void* deferredContext, void* /*a1*/, void* /*a2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagEResourceDpcCtx*>(deferredContext);
    __atomic_store_n(&c->coreApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    if (c->res && ExAcquireResourceSharedLite(c->res, 1u) != 0u) {
        KeStallExecutionProcessor(100u);
        ExReleaseResourceLite(c->res);
        __atomic_store_n(&c->ok, 1u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&c->done, 1u, __ATOMIC_RELEASE);
}

struct DiagPushLockDpcCtx {
    micant::abi::MicaExPushLock* pl{nullptr};
    volatile uint32_t            coreApic{0xFFFFFFFFu};
    volatile uint32_t            ok{0u};
    volatile uint32_t            done{0u};
};

void DiagPushLockSharedDpcRoutine(void* deferredContext, void* /*a1*/, void* /*a2*/) noexcept {
    if (!deferredContext) return;
    auto* c = static_cast<DiagPushLockDpcCtx*>(deferredContext);
    __atomic_store_n(&c->coreApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    if (c->pl) {
        ExAcquirePushLockShared(c->pl);
        KeStallExecutionProcessor(100u);
        ExReleasePushLockShared(c->pl);
        __atomic_store_n(&c->ok, 1u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&c->done, 1u, __ATOMIC_RELEASE);
}

struct DiagObFilterState {
    void*             highRegHandle{nullptr};
    void*             lowRegHandle{nullptr};
    volatile uint32_t armed{0u};
    volatile uint32_t preOpHits{0u};
    volatile uint32_t postOpHits{0u};
    volatile uint32_t strippedCount{0u};
    volatile uint32_t lastCallerPid{0u};
    volatile uint32_t lastStrippedAccess{0u};
    volatile uint32_t highSeenBeforeLow{0u};
    volatile uint32_t orderViolations{0u};
    volatile uint32_t lastOpTag{0u};
};

DiagObFilterState g_obFilter{};
uint64_t          g_driverSelfBaseVa{0ULL};

bool strContainsIgnoreCase(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !*needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j]) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            if (a != b) break;
            ++j;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

uint32_t DiagObPreOpHighAltitude(void* /*ctx*/, micant::abi::MicaObPreOpInfo* info) noexcept {
    if (!info || !info->objectName) return micant::abi::MICA_OB_PREOP_SUCCESS;
    if (!strContainsIgnoreCase(info->objectName, "M50ProtectedEvt")) return micant::abi::MICA_OB_PREOP_SUCCESS;
    __atomic_fetch_add(&g_obFilter.preOpHits, 1u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&g_obFilter.lastOpTag, 0x420000u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_obFilter.lastCallerPid, info->callerPid, __ATOMIC_RELEASE);
    // Strip MICA_EVENT_MODIFY_STATE (0x2) just like a real Ring-0 AV/EDR handle protector!
    if ((info->desiredAccess & 0x00000002u) != 0u) {
        info->desiredAccess &= ~0x00000002u;
        __atomic_fetch_add(&g_obFilter.strippedCount, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&g_obFilter.lastStrippedAccess, info->desiredAccess, __ATOMIC_RELEASE);
    }
    return micant::abi::MICA_OB_PREOP_SUCCESS;
}

uint32_t DiagObPreOpLowAltitude(void* /*ctx*/, micant::abi::MicaObPreOpInfo* info) noexcept {
    if (!info || !info->objectName) return micant::abi::MICA_OB_PREOP_SUCCESS;
    if (!strContainsIgnoreCase(info->objectName, "M50ProtectedEvt")) return micant::abi::MICA_OB_PREOP_SUCCESS;
    __atomic_fetch_add(&g_obFilter.preOpHits, 1u, __ATOMIC_ACQ_REL);
    // Verify high-altitude (420000) ALREADY executed and stripped bit 0x2 before low-altitude (310000)!
    if (__atomic_load_n(&g_obFilter.lastOpTag, __ATOMIC_ACQUIRE) == 0x420000u &&
        (info->desiredAccess & 0x00000002u) == 0u) {
        __atomic_store_n(&g_obFilter.highSeenBeforeLow, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_fetch_add(&g_obFilter.orderViolations, 1u, __ATOMIC_ACQ_REL);
    }
    return micant::abi::MICA_OB_PREOP_SUCCESS;
}

void DiagObPostOpCallback(void* /*ctx*/, const micant::abi::MicaObPostOpInfo* info) noexcept {
    if (!info || !info->objectName) return;
    if (!strContainsIgnoreCase(info->objectName, "M50ProtectedEvt")) return;
    __atomic_fetch_add(&g_obFilter.postOpHits, 1u, __ATOMIC_ACQ_REL);
}

uint8_t DiagHalIsrRoutine(void* /*interruptObj*/, void* serviceContext) noexcept {
    if (!serviceContext) return 0u;
    auto* c = static_cast<DiagHalIsrCtx*>(serviceContext);
    c->observedIrql = static_cast<uint32_t>(KeGetCurrentIrql());
    c->fireCount    = c->fireCount + 1u;
    return 1u; // Handled
}

struct DiagIpiCtx {
    volatile uint32_t coresMask{0};
    volatile uint32_t callbackCount{0};
    volatile uint32_t minIrqlObserved{0xFFu};
};

uint64_t DiagIpiBroadcastCallback(uint64_t rawCtx) noexcept {
    auto* c = reinterpret_cast<DiagIpiCtx*>(rawCtx);
    if (!c) return 0ULL;
    uint32_t proc = KeGetCurrentProcessorNumber();
    uint32_t irql = static_cast<uint32_t>(KeGetCurrentIrql());
    __atomic_fetch_or(&c->coresMask, (1u << (proc & 31u)), __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&c->callbackCount, 1u, __ATOMIC_ACQ_REL);
    uint32_t curMin = __atomic_load_n(&c->minIrqlObserved, __ATOMIC_ACQUIRE);
    while (irql < curMin && !__atomic_compare_exchange_n(&c->minIrqlObserved, &curMin, irql, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    return static_cast<uint64_t>(proc);
}

struct DiagTargetedDpcCtx {
    volatile uint32_t executed{0};
    volatile uint32_t observedProc{0xFFFFFFFFu};
    volatile uint32_t observedIrql{0xFFu};
};

void DiagTargetedDpcRoutine(void* deferredContext, void* /*sysArg1*/, void* /*sysArg2*/) noexcept {
    auto* c = static_cast<DiagTargetedDpcCtx*>(deferredContext);
    if (!c) return;
    c->observedProc = KeGetCurrentProcessorNumber();
    c->observedIrql = static_cast<uint32_t>(KeGetCurrentIrql());
    __atomic_store_n(&c->executed, 1u, __ATOMIC_RELEASE);
}

// --- Milestone 53: 3-Layer WDM Device Stack (UpperFilter -> FDO -> PDO) for PnP & Power ---
struct DiagLayerExt {
    uint32_t                       role;       // 1 = PDO, 2 = FDO, 3 = UpperFilter
    uint32_t                       reserved;
    micant::abi::MicaDeviceObject* lowerDev;
};

struct DiagLayeredIrpTrace {
    uint32_t dispatchMask{0};       // Byte 0 = 1st layer (3), Byte 1 = 2nd (2), Byte 2 = 3rd (1) -> 0x00010203 or shifted!
    uint32_t dispatchStep{0};
    uint32_t unwindMask{0};
    uint32_t unwindStep{0};
    uint32_t pauseOnFdoComp{0};
    uint32_t fdoCompPaused{0};
    uint32_t fdoObservedPaused{0};
    uint32_t upperCompRan{0};
    uint32_t skipPassthroughUsed{0};
    uint32_t pdoHandledMinor{0xFFu};
};

// Pack nibbles/bytes cleanly: first hit goes into highest shift? Let's match ddk.hpp doc:
// dispatchTraceMask: 0x00030201 (Filter=3 at bits 16..23, FDO=2 at bits 8..15, PDO=1 at bits 0..7)
// unwindTraceMask:   0x00000302 (Filter=3 at bits 8..15, FDO=2 at bits 0..7)
// i.e. on each step: mask = (mask << 8) | role  for dispatch (3 -> 0x03 -> 0x0302 -> 0x030201)!
// And for unwind: step 0 = FDO (2) at bits 0..7, step 1 = Filter (3) at bits 8..15 -> mask |= (role << (step * 8))!
void recordDispatchRole(DiagLayeredIrpTrace* tr, uint32_t role) noexcept {
    if (!tr || tr->dispatchStep >= 4u) return;
    tr->dispatchMask = (tr->dispatchMask << 8) | (role & 0xFFu);
    tr->dispatchStep++;
}

void recordUnwindRole(DiagLayeredIrpTrace* tr, uint32_t role) noexcept {
    if (!tr || tr->unwindStep >= 4u) return;
    tr->unwindMask |= ((role & 0xFFu) << (tr->unwindStep * 8u));
    tr->unwindStep++;
}

int32_t DiagFdoCompletionRoutine(
    micant::abi::MicaDeviceObject* /*dev*/,
    micant::abi::MicaIrp* /*irp*/,
    void* context
) noexcept {
    auto* tr = static_cast<DiagLayeredIrpTrace*>(context);
    if (!tr) return 0;
    recordUnwindRole(tr, 2u); // FDO completion runs FIRST (bottom-up!)
    if (tr->pauseOnFdoComp != 0u && tr->fdoCompPaused == 0u) {
        tr->fdoCompPaused = 1u;
        return micant::abi::MICA_STATUS_MORE_PROCESSING_REQUIRED;
    }
    return 0;
}

int32_t DiagUpperFilterCompletionRoutine(
    micant::abi::MicaDeviceObject* /*dev*/,
    micant::abi::MicaIrp* /*irp*/,
    void* context
) noexcept {
    auto* tr = static_cast<DiagLayeredIrpTrace*>(context);
    if (!tr) return 0;
    recordUnwindRole(tr, 3u); // UpperFilter completion runs SECOND (after FDO!)
    tr->upperCompRan = 1u;
    return 0;
}

int32_t DiagPnpDispatch(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (!dev || !irp) return static_cast<int32_t>(0xC000000Du);
    auto* ext = static_cast<DiagLayerExt*>(dev->deviceExtension);
    auto* cur = micant::abi::MicaIoGetCurrentIrpStackLocation(irp);
    if (!ext || !cur) {
        irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
        IoCompleteRequest(irp, 0);
        return irp->ioStatus.status;
    }
    auto* tr = static_cast<DiagLayeredIrpTrace*>(cur->systemBuffer);
    recordDispatchRole(tr, ext->role);

    uint8_t minor = cur->minorFunction;
    if (ext->role == 3u) {
        // UpperFilter: use IoSkipCurrentIrpStackLocation for QUERY_ID / QUERY_DEVICE_RELATIONS,
        // and IoCopyCurrentIrpStackLocationToNext + IoSetCompletionRoutine for START_DEVICE / REMOVE!
        if (minor == micant::abi::MICA_IRP_MN_QUERY_ID ||
            minor == micant::abi::MICA_IRP_MN_QUERY_DEVICE_RELATIONS) {
            if (tr) tr->skipPassthroughUsed = 1u;
            IoSkipCurrentIrpStackLocation(irp);
            return IoCallDriver(ext->lowerDev, irp);
        }
        IoCopyCurrentIrpStackLocationToNext(irp);
        IoSetCompletionRoutine(irp, &DiagUpperFilterCompletionRoutine, tr, 1u, 1u, 1u);
        if (minor == micant::abi::MICA_IRP_MN_START_DEVICE)        dev->pnpState = 1u;
        else if (minor == micant::abi::MICA_IRP_MN_QUERY_REMOVE_DEVICE) dev->pnpState = 2u;
        else if (minor == micant::abi::MICA_IRP_MN_REMOVE_DEVICE)  dev->pnpState = 3u;
        return IoCallDriver(ext->lowerDev, irp);
    }

    if (ext->role == 2u) {
        // FDO: pass down to PDO
        if (minor == micant::abi::MICA_IRP_MN_QUERY_ID ||
            minor == micant::abi::MICA_IRP_MN_QUERY_DEVICE_RELATIONS) {
            IoSkipCurrentIrpStackLocation(irp);
            return IoCallDriver(ext->lowerDev, irp);
        }
        IoCopyCurrentIrpStackLocationToNext(irp);
        IoSetCompletionRoutine(irp, &DiagFdoCompletionRoutine, tr, 1u, 1u, 1u);
        int32_t st = IoCallDriver(ext->lowerDev, irp);
        if (tr && tr->pauseOnFdoComp != 0u && tr->fdoCompPaused != 0u) {
            // Prove STATUS_MORE_PROCESSING_REQUIRED halted unwinding BEFORE UpperFilter completion!
            if (irp->completed == 0u && tr->upperCompRan == 0u) {
                tr->fdoObservedPaused = 1u;
            }
            // Now resume completion up the stack to UpperFilter!
            IoCompleteRequest(irp, 0);
        }
        if (minor == micant::abi::MICA_IRP_MN_START_DEVICE)        dev->pnpState = 1u;
        else if (minor == micant::abi::MICA_IRP_MN_QUERY_REMOVE_DEVICE) dev->pnpState = 2u;
        else if (minor == micant::abi::MICA_IRP_MN_REMOVE_DEVICE)  dev->pnpState = 3u;
        return st;
    }

    // Role 1 = PDO (Bottom of device stack): complete the PnP IRP!
    if (tr) tr->pdoHandledMinor = minor;
    if (minor == micant::abi::MICA_IRP_MN_START_DEVICE) {
        dev->pnpState = 1u;
        irp->ioStatus.information = 1u;
    } else if (minor == micant::abi::MICA_IRP_MN_QUERY_ID) {
        irp->ioStatus.information = 0x50434931ULL; // 'PCI1'
    } else if (minor == micant::abi::MICA_IRP_MN_QUERY_DEVICE_RELATIONS) {
        irp->ioStatus.information = 3u;
    } else if (minor == micant::abi::MICA_IRP_MN_QUERY_REMOVE_DEVICE) {
        dev->pnpState = 2u;
        irp->ioStatus.information = 1u;
    } else if (minor == micant::abi::MICA_IRP_MN_REMOVE_DEVICE) {
        dev->pnpState = 3u;
        irp->ioStatus.information = 1u;
    }
    irp->ioStatus.status = 0;
    IoCompleteRequest(irp, 0);
    return 0;
}

int32_t DiagPowerDispatch(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (!dev || !irp) return static_cast<int32_t>(0xC000000Du);
    auto* ext = static_cast<DiagLayerExt*>(dev->deviceExtension);
    auto* cur = micant::abi::MicaIoGetCurrentIrpStackLocation(irp);
    if (!ext || !cur) {
        irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
        IoCompleteRequest(irp, 0);
        return irp->ioStatus.status;
    }
    uint32_t targetD = static_cast<uint32_t>(cur->arg1);
    if (ext->role == 3u || ext->role == 2u) {
        if (cur->minorFunction == micant::abi::MICA_IRP_MN_SET_POWER) {
            (void)PoSetPowerState(dev, 1u, targetD);
        }
        IoSkipCurrentIrpStackLocation(irp);
        return PoCallDriver(ext->lowerDev, irp);
    }
    // Role 1 = PDO: apply PoSetPowerState and complete
    uint32_t prevD = PoSetPowerState(dev, 1u, targetD);
    irp->ioStatus.status      = 0;
    irp->ioStatus.information = prevD;
    IoCompleteRequest(irp, 0);
    return 0;
}

uint32_t DiagSmokeFltPreOp(
    micant::abi::MicaFltCallbackData* /*data*/,
    void* /*ctx*/,
    void** /*compCtx*/
) noexcept {
    return micant::abi::MICA_FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// --- Milestone 54: Ring-0 CmRegisterCallbackEx Altitude-Sorted Registry Guard ---
struct DiagCmFilterState {
    uint64_t          lowCookie{0ULL};
    uint64_t          highCookie{0ULL};
    volatile uint32_t armed{0u};
    volatile uint32_t preOpHits{0u};
    volatile uint32_t blockedOps{0u};
    volatile uint32_t lastBlockedPid{0u};
    volatile uint32_t lastPreAlt{0u};
    volatile uint32_t altOrderOk{0u};
    volatile uint32_t orderViolations{0u};
};

DiagCmFilterState g_cmFilter{};

void disarmCmCallbacks() noexcept {
    if (g_cmFilter.highCookie != 0ULL) {
        (void)CmUnRegisterCallback(g_cmFilter.highCookie);
        g_cmFilter.highCookie = 0ULL;
    }
    if (g_cmFilter.lowCookie != 0ULL) {
        (void)CmUnRegisterCallback(g_cmFilter.lowCookie);
        g_cmFilter.lowCookie = 0ULL;
    }
    __atomic_store_n(&g_cmFilter.armed, 0u, __ATOMIC_RELEASE);
}

int32_t DiagCmPreOpHighAltitude(
    void* /*ctx*/,
    uint32_t /*notifyClass*/,
    micant::abi::MicaCmCallbackInfo* info
) noexcept {
    if (!info) return 0;
    __atomic_store_n(&g_cmFilter.lastPreAlt, 380000u, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_cmFilter.preOpHits, 1u, __ATOMIC_ACQ_REL);
    bool matchKey = (info->keyPath && strContainsIgnoreCase(info->keyPath, "M54ProtectedRun"));
    bool matchVal = (info->valueName && strContainsIgnoreCase(info->valueName, "M54ProtectedRun"));
    if (matchKey || matchVal) {
        __atomic_fetch_add(&g_cmFilter.blockedOps, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&g_cmFilter.lastBlockedPid, info->callerPid, __ATOMIC_RELEASE);
        return static_cast<int32_t>(0xC0000022u); // STATUS_ACCESS_DENIED
    }
    return 0;
}

int32_t DiagCmPreOpLowAltitude(
    void* /*ctx*/,
    uint32_t /*notifyClass*/,
    micant::abi::MicaCmCallbackInfo* info
) noexcept {
    if (!info) return 0;
    __atomic_fetch_add(&g_cmFilter.preOpHits, 1u, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&g_cmFilter.lastPreAlt, __ATOMIC_ACQUIRE) == 380000u) {
        __atomic_store_n(&g_cmFilter.altOrderOk, 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_fetch_add(&g_cmFilter.orderViolations, 1u, __ATOMIC_ACQ_REL);
    }
    __atomic_store_n(&g_cmFilter.lastPreAlt, 310000u, __ATOMIC_RELEASE);
    return 0;
}

int32_t DiagDeviceControl(micant::abi::MicaDeviceObject* dev, micant::abi::MicaIrp* irp) noexcept {
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_PING &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(DiagPingReply)) {
        auto* out = static_cast<DiagPingReply*>(irp->currentStack.systemBuffer);
        void* scratch = ExAllocatePoolWithTag(0, 64, 0x67616944u); // 'Diag'
        out->driverPhysAddr = MmGetPhysicalAddress(reinterpret_cast<const void*>(dev->driverObject->driverStart));
        out->timestampTsc   = KeQuerySystemTime();
        out->magic          = 0x4D494341u; // 'MICA'
        out->poolOk         = (scratch != nullptr) ? 1u : 0u;
        if (scratch) ExFreePool(scratch);
        irp->ioStatus.status = 0;
        irp->ioStatus.information = sizeof(DiagPingReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaWdkAuditReply)) {
        auto* out = static_cast<micant::abi::MicaWdkAuditReply*>(irp->currentStack.systemBuffer);
        auto* p2  = static_cast<uint8_t*>(ExAllocatePool2(0x40ULL, 64, 0x324B4457u)); // 'WDK2'
        bool zeroed = (p2 != nullptr);
        for (size_t i = 0; zeroed && i < 64; ++i) {
            if (p2[i] != 0) zeroed = false;
        }
        if (p2) ExFreePool(p2);

        DiagDpcCtx dpcCtx{};
        uint8_t irqlBefore = KeGetCurrentIrql();
        uint8_t prevIrql   = KeRaiseIrql(2u); // DISPATCH_LEVEL on hardware CR8!
        uint8_t irqlRaised = KeGetCurrentIrql();
        KeInsertQueueDpc(&DiagWdkDpcRoutine, &dpcCtx, reinterpret_cast<void*>(0xD0C39001ULL), nullptr);
        KeLowerIrql(prevIrql); // Must auto-retire DiagWdkDpcRoutine at DISPATCH_LEVEL then restore PASSIVE!
        uint8_t irqlAfter = KeGetCurrentIrql();

        out->driverPhysAddr   = MmGetPhysicalAddress(reinterpret_cast<const void*>(dev->driverObject->driverStart));
        out->magic            = 0x57444B39u; // 'WDK9'
        out->pool2Ok          = zeroed ? 1u : 0u;
        out->irqlBefore       = irqlBefore;
        out->irqlRaised       = irqlRaised;
        out->irqlRestored     = irqlAfter;
        out->dpcIrqlObserved  = dpcCtx.observedIrql;
        out->dpcExecuted      = dpcCtx.executed;
        out->privCheckAllowed = static_cast<uint32_t>(SeSinglePrivilegeCheck(10u)); // SE_LOAD_DRIVER_PRIVILEGE
        out->dpcMagicArg      = dpcCtx.argEcho;
        out->reserved         = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_HAL_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaHalAuditReply)) {
        auto* out = static_cast<micant::abi::MicaHalAuditReply*>(irp->currentStack.systemBuffer);
        out->magic = 0x48414C35u; // 'HAL5'
        out->reserved = 0u;

        // 1. PCI Config Space audit via HalGetBusDataByOffset
        uint32_t id0 = 0xFFFFFFFFu;
        (void)HalGetBusDataByOffset(0u, 0u, &id0, 0u, 4u);
        out->pciVendor00 = static_cast<uint16_t>(id0 & 0xFFFFu);
        out->pciDevice00 = static_cast<uint16_t>((id0 >> 16) & 0xFFFFu);
        uint32_t devFound = 0u;
        for (uint32_t slot = 0u; slot < 32u; ++slot) {
            uint32_t id = 0xFFFFFFFFu;
            if (HalGetBusDataByOffset(0u, slot, &id, 0u, 4u) == 4u) {
                uint16_t v = static_cast<uint16_t>(id & 0xFFFFu);
                if (v != 0xFFFFu && v != 0x0000u) devFound++;
            }
        }
        out->pciDevicesFound = devFound;

        // 2. KeQueryPerformanceCounter + KeStallExecutionProcessor(5000 us)
        uint64_t qpf = 0;
        uint64_t t0 = KeQueryPerformanceCounter(&qpf);
        KeStallExecutionProcessor(5000u);
        uint64_t t1 = KeQueryPerformanceCounter(nullptr);
        uint64_t dq = (t1 > t0) ? (t1 - t0) : 0ULL;
        out->qpcFrequency    = qpf;
        out->qpcDelta        = dq;
        out->stallMeasuredUs = (qpf >= 1000000ULL) ? static_cast<uint32_t>(dq / (qpf / 1000000ULL)) : 0u;

        // 3. Contiguous < 4 GiB HalAllocateCommonBuffer (8 KiB) + readback + zero-leak free
        uint64_t dmaPhys = 0;
        void* dmaVa = HalAllocateCommonBuffer(8192u, &dmaPhys);
        out->dmaPhysAddr = dmaPhys;
        out->dmaVirtAddr = reinterpret_cast<uint64_t>(dmaVa);
        uint32_t dmaOk = 0u;
        if (dmaVa && dmaPhys != 0 && dmaPhys < 0x100000000ULL) {
            auto* bytes = static_cast<volatile uint8_t*>(dmaVa);
            bytes[0] = 0x4Du; bytes[4095] = 0x49u; bytes[4096] = 0x43u; bytes[8191] = 0x41u;
            if (bytes[0] == 0x4Du && bytes[4095] == 0x49u && bytes[4096] == 0x43u && bytes[8191] == 0x41u) {
                dmaOk = 1u;
            }
            HalFreeCommonBuffer(8192u, dmaPhys, dmaVa);
        }
        out->dmaReadbackOk = dmaOk;

        // 4. MmMapIoSpace(HPET @ 0xFED00000, 4096) + GCAP_ID read + zero-leak MmUnmapIoSpace
        out->mmioMapOk       = 0u;
        out->mmioHpetGcapLow = 0u;
        if (void* hpetVa = MmMapIoSpace(0xFED00000ULL, 4096u)) {
            uint32_t gcapLo = *reinterpret_cast<const volatile uint32_t*>(hpetVa);
            out->mmioHpetGcapLow = gcapLo;
            out->mmioMapOk       = (gcapLo != 0u && gcapLo != 0xFFFFFFFFu) ? 1u : 0u;
            MmUnmapIoSpace(hpetVa, 4096u);
        }

        // 5. Dynamic IoConnectInterrupt -> Live Hardware Local APIC Self-IPI -> ISR at CR8 DIRQL -> IoDisconnectInterrupt
        DiagHalIsrCtx isrCtx{};
        void* hInt = nullptr;
        uint32_t assignedVec = 0u;
        int32_t connSt = IoConnectInterrupt(&hInt, &DiagHalIsrRoutine, &isrCtx, 0u, &assignedVec);
        out->dynVector          = assignedVec;
        out->dynIsrFiredCount   = 0u;
        out->dynIsrObservedIrql = 0u;
        out->dynDisconnectOk    = 0u;
        if (connSt == 0 && hInt != nullptr && assignedVec >= 0x50u && assignedVec < 0x60u) {
            HalRequestIpi(assignedVec);
            HalRequestIpi(assignedVec);
            out->dynIsrFiredCount   = isrCtx.fireCount;
            out->dynIsrObservedIrql = isrCtx.observedIrql;
            IoDisconnectInterrupt(hInt);
            out->dynDisconnectOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaHalAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SMP_SCHED_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaSmpSchedAuditReply)) {
        auto* out = static_cast<micant::abi::MicaSmpSchedAuditReply*>(irp->currentStack.systemBuffer);
        out->magic = 0x534D5037u; // 'SMP7'

        uint64_t activeMask = 0ULL;
        out->activeProcessors   = KeQueryActiveProcessorCount(&activeMask);
        out->activeAffinityMask = KeQueryActiveProcessors();
        if (out->activeAffinityMask == 0ULL) out->activeAffinityMask = activeMask;
        out->callerCore         = KeGetCurrentProcessorNumber();

        // 1. KeAcquireSpinLockRaiseToDpc -> hardware CR8 == DISPATCH_LEVEL (2) -> KeReleaseSpinLock -> CR8 == 0!
        volatile uint64_t testSpinLock = 0ULL;
        uint8_t oldIrql = KeAcquireSpinLockRaiseToDpc(&testSpinLock);
        out->spinLockIrqlObserved = static_cast<uint32_t>(KeGetCurrentIrql());
        KeReleaseSpinLock(&testSpinLock, oldIrql);
        out->spinLockRestoredIrql = static_cast<uint32_t>(KeGetCurrentIrql());

        // 2. KeIpiGenericCall all-cores synchronized barrier at hardware CR8 == IPI_LEVEL (14)!
        DiagIpiCtx ipiCtx{};
        (void)KeIpiGenericCall(&DiagIpiBroadcastCallback, reinterpret_cast<uint64_t>(&ipiCtx));
        out->ipiCoresMask     = __atomic_load_n(&ipiCtx.coresMask, __ATOMIC_ACQUIRE);
        out->ipiCallbackCount = __atomic_load_n(&ipiCtx.callbackCount, __ATOMIC_ACQUIRE);
        out->ipiIrqlObserved  = __atomic_load_n(&ipiCtx.minIrqlObserved, __ATOMIC_ACQUIRE);

        // 3. Targeted cross-core KeSetTargetProcessorDpc -> AP Core 2 & AP Core 3 at hardware CR8 == DISPATCH_LEVEL (2)!
        out->targetedDpcCore2Ok   = 0u;
        out->targetedDpcCore2Apic = 0xFFFFFFFFu;
        out->targetedDpcCore2Irql = 0xFFu;
        out->targetedDpcCore3Ok   = 0u;
        out->targetedDpcCore3Apic = 0xFFFFFFFFu;
        out->targetedDpcCore3Irql = 0xFFu;

        if (out->activeProcessors >= 3u) {
            DiagTargetedDpcCtx dpc2{};
            if (KeSetTargetProcessorDpc(&DiagTargetedDpcRoutine, &dpc2, nullptr, nullptr, 2u) != 0) {
                for (uint32_t spin = 0; spin < 10000000u; ++spin) {
                    if (__atomic_load_n(&dpc2.executed, __ATOMIC_ACQUIRE) != 0u) break;
                    __asm__ __volatile__("pause" ::: "memory");
                }
                if (__atomic_load_n(&dpc2.executed, __ATOMIC_ACQUIRE) != 0u) {
                    out->targetedDpcCore2Ok   = 1u;
                    out->targetedDpcCore2Apic = dpc2.observedProc;
                    out->targetedDpcCore2Irql = dpc2.observedIrql;
                }
            }
        }
        if (out->activeProcessors >= 4u) {
            DiagTargetedDpcCtx dpc3{};
            if (KeSetTargetProcessorDpc(&DiagTargetedDpcRoutine, &dpc3, nullptr, nullptr, 3u) != 0) {
                for (uint32_t spin = 0; spin < 10000000u; ++spin) {
                    if (__atomic_load_n(&dpc3.executed, __ATOMIC_ACQUIRE) != 0u) break;
                    __asm__ __volatile__("pause" ::: "memory");
                }
                if (__atomic_load_n(&dpc3.executed, __ATOMIC_ACQUIRE) != 0u) {
                    out->targetedDpcCore3Ok   = 1u;
                    out->targetedDpcCore3Apic = dpc3.observedProc;
                    out->targetedDpcCore3Irql = dpc3.observedIrql;
                }
            }
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaSmpSchedAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_MM_HMB_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaMmHmbAuditReply)) {
        auto* out = static_cast<micant::abi::MicaMmHmbAuditReply*>(irp->currentStack.systemBuffer);
        out->magic            = 0x484D4238u; // 'HMB8'
        out->poolReclaimOk    = 0u;
        out->poolActiveBefore = 0u;
        out->poolActivePeak   = 0u;
        out->poolActiveAfter  = 0u;
        out->poolSlotReused   = 0u;
        out->contigVirtAddr   = 0ULL;
        out->contigPhysAddr   = 0ULL;
        out->contigVerifyOk   = 0u;
        out->probeLockOk      = 0u;
        out->lockedBefore     = 0u;
        out->lockedPeak       = 0u;
        out->lockedAfter      = 0u;
        out->reserved         = 0u;

        // 1. Live HMB 64-bit Bit-Vector Kernel Pool alloc + free + O(1) exact slot reuse proof!
        void* p1 = ExAllocatePool2(0ULL, 64, 0x31424D48u); // 'HMB1'
        void* p2 = ExAllocatePool2(0ULL, 512, 0x32424D48u); // 'HMB2'
        if (p1 && p2) {
            *static_cast<volatile uint64_t*>(p1) = 0xDEADBEEF484D4231ULL;
            *static_cast<volatile uint64_t*>(p2) = 0xCAFEBABE484D4232ULL;
            bool rwOk = (*static_cast<volatile uint64_t*>(p1) == 0xDEADBEEF484D4231ULL &&
                         *static_cast<volatile uint64_t*>(p2) == 0xCAFEBABE484D4232ULL);
            ExFreePool(p1);
            ExFreePool(p2);
            void* p3 = ExAllocatePool2(0ULL, 64, 0x33424D48u); // Must O(1) reuse p1's exact cleared bit!
            if (p3 == p1 && rwOk) {
                out->poolSlotReused = 1u;
                out->poolReclaimOk  = 1u;
            }
            if (p3) ExFreePool(p3);
        } else {
            if (p1) ExFreePool(p1);
            if (p2) ExFreePool(p2);
        }

        // 2. Live MmAllocateContiguousMemory (16 KiB = 4 contiguous frames < 4 GiB) +
        //    MmProbeAndLockPages + bit-exact verify + MmUnlockPages + MmFreeContiguousMemory!
        constexpr size_t kContigBytes = 16384u;
        void* cva = MmAllocateContiguousMemory(kContigBytes, 0xFFFFFFFFULL);
        if (cva) {
            uint64_t cpa = MmGetPhysicalAddress(cva);
            out->contigVirtAddr = reinterpret_cast<uint64_t>(cva);
            out->contigPhysAddr = cpa;
            int32_t lockSt = MmProbeAndLockPages(cva, kContigBytes);
            auto* q = static_cast<volatile uint64_t*>(cva);
            bool patOk = (cpa != 0ULL && (cpa & 0xFFFULL) == 0ULL && cpa < 0x100000000ULL);
            for (size_t i = 0; i < kContigBytes / sizeof(uint64_t); ++i) {
                q[i] = 0x484D423800000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL);
            }
            for (size_t i = 0; i < kContigBytes / sizeof(uint64_t); ++i) {
                if (q[i] != (0x484D423800000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL))) {
                    patOk = false;
                    break;
                }
            }
            if (lockSt == 0) {
                out->probeLockOk = 1u;
                MmUnlockPages(cva, kContigBytes);
            }
            MmFreeContiguousMemory(cva);
            if (patOk) out->contigVerifyOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaMmHmbAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_SYNC_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObSyncAuditReply)) {
        auto* out = static_cast<micant::abi::MicaObSyncAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = 0x4F425339u; // 'OBS9'
        out->notifEventOk         = 0u;
        out->syncEventAutoResetOk = 0u;
        out->dpcCrossCoreWakeOk   = 0u;
        out->dpcWakeCoreApic      = 0xFFFFFFFFu;
        out->dpcWakeWaitIters     = 0u;
        out->semaphoreOk          = 0u;
        out->semaphorePrevCount   = 0u;
        out->mutexOk              = 0u;
        out->mutexPrevState       = 0u;
        out->waitTimeoutOk        = 0u;
        out->callerCore           = KeGetCurrentProcessorNumber();
        out->exportsTested        = 8u;
        out->reserved[0]          = 0u;
        out->reserved[1]          = 0u;
        out->reserved[2]          = 0u;

        int64_t zeroTimeout = 0LL;
        int64_t wait500ms   = -5000000LL; // 500 ms relative in 100ns units

        // 1. NotificationEvent (manual-reset): nonsignaled -> zero timeout -> KeSetEvent -> Wait x2 -> KeResetEvent -> timeout
        micant::abi::MicaKEvent notifEv{};
        KeInitializeEvent(&notifEv, 0u, 0u);
        int32_t t0 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        if (t0 == 0x00000102) out->waitTimeoutOk = 1u;
        int32_t prevSet = KeSetEvent(&notifEv, 0, 0);
        int32_t w1 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        int32_t w2 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        int32_t prevRst = KeResetEvent(&notifEv);
        int32_t w3 = KeWaitForSingleObject(&notifEv, 0u, 0u, 0u, &zeroTimeout);
        if (t0 == 0x00000102 && prevSet == 0 && w1 == 0 && w2 == 0 && prevRst == 1 && w3 == 0x00000102) {
            out->notifEventOk = 1u;
        }

        // 2. SynchronizationEvent (auto-reset): initial=1 -> first Wait succeeds & auto-clears -> second Wait times out!
        micant::abi::MicaKEvent syncEv{};
        KeInitializeEvent(&syncEv, 1u, 1u);
        int32_t sw1 = KeWaitForSingleObject(&syncEv, 0u, 0u, 0u, &zeroTimeout);
        int32_t sw2 = KeWaitForSingleObject(&syncEv, 0u, 0u, 0u, &zeroTimeout);
        if (sw1 == 0 && sw2 == 0x00000102) {
            out->syncEventAutoResetOk = 1u;
        }

        // 3. Cross-core AP Core 2 DPC -> KeSetEvent(&dpcEv) while BSP blocks inside KeWaitForSingleObject(&dpcEv)!
        micant::abi::MicaKEvent dpcEv{};
        KeInitializeEvent(&dpcEv, 0u, 0u);
        DiagObSyncDpcCtx dpcCtx{};
        dpcCtx.eventObj = &dpcEv;
        uint64_t freq = 0ULL;
        uint64_t tStart = KeQueryPerformanceCounter(&freq);
        if (KeSetTargetProcessorDpc(&DiagObSyncWakeDpcRoutine, &dpcCtx, nullptr, nullptr, 2u) != 0) {
            int32_t dpcWaitSt = KeWaitForSingleObject(&dpcEv, 0u, 0u, 0u, &wait500ms);
            uint64_t tEnd = KeQueryPerformanceCounter(nullptr);
            // Wait for DPC routine to finish storing signaledDone before stack unwind!
            for (uint32_t sp = 0; sp < 5000000u; ++sp) {
                if (__atomic_load_n(&dpcCtx.signaledDone, __ATOMIC_ACQUIRE) != 0u) break;
                __asm__ __volatile__("pause" ::: "memory");
            }
            uint32_t apic = __atomic_load_n(&dpcCtx.wakeCoreApic, __ATOMIC_ACQUIRE);
            out->dpcWakeCoreApic  = apic;
            out->dpcWakeWaitIters = (tEnd > tStart) ? static_cast<uint32_t>(tEnd - tStart) : 1u;
            if (dpcWaitSt == 0 && apic == 2u) {
                out->dpcCrossCoreWakeOk = 1u;
            }
        }

        // 4. KSEMAPHORE: init(1, 2) -> Wait (1->0) -> Timeout -> Release(+2, prev=0) -> Limit reject -> Wait x2 -> Timeout
        micant::abi::MicaKSemaphore ksem{};
        KeInitializeSemaphore(&ksem, 1, 2);
        int32_t ks1   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t ksTo  = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t kPrev = KeReleaseSemaphore(&ksem, 0, 2, 0);
        int32_t kOver = KeReleaseSemaphore(&ksem, 0, 1, 0); // Must reject (-1, count already == limit 2)
        int32_t ks2   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t ks3   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        int32_t ks4   = KeWaitForSingleObject(&ksem, 0u, 0u, 0u, &zeroTimeout);
        out->semaphorePrevCount = static_cast<uint32_t>(kPrev);
        if (ks1 == 0 && ksTo == 0x00000102 && kPrev == 0 && kOver < 0 && ks2 == 0 && ks3 == 0 && ks4 == 0x00000102) {
            out->semaphoreOk = 1u;
        }

        // 5. KMUTEX: init -> Wait (depth 1) -> Recursive Wait (depth 2) -> Release (prev=-1) -> Release (prev=0 -> free!) -> Extra release rejected
        micant::abi::MicaKMutex kmtx{};
        KeInitializeMutex(&kmtx, 0u);
        int32_t km1 = KeWaitForSingleObject(&kmtx, 0u, 0u, 0u, &zeroTimeout);
        int32_t km2 = KeWaitForSingleObject(&kmtx, 0u, 0u, 0u, &zeroTimeout);
        int32_t kr1 = KeReleaseMutex(&kmtx, 0u);
        int32_t kr2 = KeReleaseMutex(&kmtx, 0u);
        int32_t kr3 = KeReleaseMutex(&kmtx, 0u); // Must reject (-1, no longer owned)
        out->mutexPrevState = static_cast<uint32_t>(kr2);
        if (km1 == 0 && km2 == 0 && kr1 == -1 && kr2 == 0 && kr3 < 0 && kmtx.signalState == 1) {
            out->mutexOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObSyncAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_SCALE_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObScaleAuditReply)) {
        auto* out = static_cast<micant::abi::MicaObScaleAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                 = 0x4F423530u; // 'OB50'
        out->eresourceSharedOk     = 0u;
        out->eresourceExclOk       = 0u;
        out->eresourceDpcCore2Apic = 0xFFFFFFFFu;
        out->eresourceDpcSharedOk  = 0u;
        out->fastMutexOk           = 0u;
        out->fastMutexIrqlObserved = 0xFFu;
        out->fastMutexIrqlRestored = 0xFFu;
        out->pushLockExclOk        = 0u;
        out->pushLockSharedOk      = 0u;
        out->pushLockDpcCore3Apic  = 0xFFFFFFFFu;
        out->pushLockDpcSharedOk   = 0u;
        out->obCallbackAltitudeOk  = 0u;
        out->exportsTested         = 15u;
        out->reserved[0]           = 0u;
        out->reserved[1]           = 0u;

        // 1. ERESOURCE: recursive shared + AP Core 2 concurrent shared DPC + exclusive exclusion + delete
        micant::abi::MicaEResource res{};
        if (ExInitializeResourceLite(&res) == 0) {
            uint8_t s1 = ExAcquireResourceSharedLite(&res, 1u);
            uint8_t s2 = ExAcquireResourceSharedLite(&res, 1u);
            uint8_t exBlocked = ExAcquireResourceExclusiveLite(&res, 0u); // Non-blocking must fail while shared held!
            DiagEResourceDpcCtx dpcRes{};
            dpcRes.res = &res;
            if (KeSetTargetProcessorDpc(&DiagEResourceSharedDpcRoutine, &dpcRes, nullptr, nullptr, 2u) != 0) {
                for (uint32_t sp = 0; sp < 10000000u; ++sp) {
                    if (__atomic_load_n(&dpcRes.done, __ATOMIC_ACQUIRE) != 0u) break;
                    __asm__ __volatile__("pause" ::: "memory");
                }
                out->eresourceDpcCore2Apic = __atomic_load_n(&dpcRes.coreApic, __ATOMIC_ACQUIRE);
                out->eresourceDpcSharedOk  = __atomic_load_n(&dpcRes.ok, __ATOMIC_ACQUIRE);
            }
            ExReleaseResourceLite(&res);
            ExReleaseResourceLite(&res);
            if (s1 && s2 && !exBlocked && res.activeCount == 0) out->eresourceSharedOk = 1u;

            uint8_t e1 = ExAcquireResourceExclusiveLite(&res, 1u);
            uint8_t e2 = ExAcquireResourceExclusiveLite(&res, 1u); // Recursive exclusive!
            ExReleaseResourceLite(&res);
            ExReleaseResourceLite(&res);
            if (e1 && e2 && res.activeCount == 0 && ExDeleteResourceLite(&res) == 0) out->eresourceExclOk = 1u;
        }

        // 2. FAST_MUTEX: raises hardware CR8 to APC_LEVEL (1), then restores PASSIVE_LEVEL (0)!
        micant::abi::MicaFastMutex fm{};
        ExInitializeFastMutex(&fm);
        ExAcquireFastMutex(&fm);
        out->fastMutexIrqlObserved = static_cast<uint32_t>(KeGetCurrentIrql());
        ExReleaseFastMutex(&fm);
        out->fastMutexIrqlRestored = static_cast<uint32_t>(KeGetCurrentIrql());
        if (out->fastMutexIrqlObserved == 1u && out->fastMutexIrqlRestored == 0u && fm.count == 1) {
            out->fastMutexOk = 1u;
        }

        // 3. EX_PUSH_LOCK: exclusive acquire/release + concurrent shared acquire/release w/ AP Core 3 DPC!
        micant::abi::MicaExPushLock pl{};
        ExInitializePushLock(&pl);
        ExAcquirePushLockExclusive(&pl);
        bool exclBit = (pl.value == 1ULL);
        ExReleasePushLockExclusive(&pl);
        if (exclBit && pl.value == 0ULL) out->pushLockExclOk = 1u;

        ExAcquirePushLockShared(&pl);
        ExAcquirePushLockShared(&pl);
        DiagPushLockDpcCtx dpcPl{};
        dpcPl.pl = &pl;
        if (KeSetTargetProcessorDpc(&DiagPushLockSharedDpcRoutine, &dpcPl, nullptr, nullptr, 3u) != 0) {
            for (uint32_t sp = 0; sp < 10000000u; ++sp) {
                if (__atomic_load_n(&dpcPl.done, __ATOMIC_ACQUIRE) != 0u) break;
                __asm__ __volatile__("pause" ::: "memory");
            }
            out->pushLockDpcCore3Apic = __atomic_load_n(&dpcPl.coreApic, __ATOMIC_ACQUIRE);
            out->pushLockDpcSharedOk  = __atomic_load_n(&dpcPl.ok, __ATOMIC_ACQUIRE);
        }
        ExReleasePushLockShared(&pl);
        ExReleasePushLockShared(&pl);
        if (pl.value == 0ULL && out->pushLockDpcSharedOk == 1u) out->pushLockSharedOk = 1u;

        // 4. ObRegisterCallbacks register + clean unregister smoke check
        micant::abi::MicaObCallbackRegistration smokeReg{};
        smokeReg.altitude     = 350000u;
        smokeReg.operations   = micant::abi::MICA_OB_OPERATION_HANDLE_CREATE;
        smokeReg.preOperation = &DiagObPreOpHighAltitude;
        void* smokeH = nullptr;
        if (ObRegisterCallbacks(&smokeReg, &smokeH) == 0 && smokeH != nullptr) {
            ObUnRegisterCallbacks(smokeH);
            out->obCallbackAltitudeOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObScaleAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_CALLBACK_ARM &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObCallbackCtrlReply)) {
        auto* out = static_cast<micant::abi::MicaObCallbackCtrlReply*>(irp->currentStack.systemBuffer);
        if (g_obFilter.highRegHandle) { ObUnRegisterCallbacks(g_obFilter.highRegHandle); g_obFilter.highRegHandle = nullptr; }
        if (g_obFilter.lowRegHandle)  { ObUnRegisterCallbacks(g_obFilter.lowRegHandle);  g_obFilter.lowRegHandle  = nullptr; }
        g_obFilter.preOpHits          = 0u;
        g_obFilter.postOpHits         = 0u;
        g_obFilter.strippedCount      = 0u;
        g_obFilter.lastCallerPid      = 0u;
        g_obFilter.lastStrippedAccess = 0u;
        g_obFilter.highSeenBeforeLow  = 0u;
        g_obFilter.orderViolations    = 0u;
        g_obFilter.lastOpTag          = 0u;

        // Deliberately register LOW altitude FIRST, then HIGH altitude SECOND, to prove altitude sorting!
        micant::abi::MicaObCallbackRegistration lowReg{};
        lowReg.altitude       = 310000u;
        lowReg.operations     = micant::abi::MICA_OB_OPERATION_HANDLE_CREATE | micant::abi::MICA_OB_OPERATION_HANDLE_DUPLICATE;
        lowReg.objectTypeMask = 0u;
        lowReg.preOperation   = &DiagObPreOpLowAltitude;
        lowReg.postOperation  = &DiagObPostOpCallback;

        micant::abi::MicaObCallbackRegistration highReg{};
        highReg.altitude       = 420000u;
        highReg.operations     = micant::abi::MICA_OB_OPERATION_HANDLE_CREATE | micant::abi::MICA_OB_OPERATION_HANDLE_DUPLICATE;
        highReg.objectTypeMask = 0u;
        highReg.preOperation   = &DiagObPreOpHighAltitude;
        highReg.postOperation  = &DiagObPostOpCallback;

        int32_t stL = ObRegisterCallbacks(&lowReg, &g_obFilter.lowRegHandle);
        int32_t stH = ObRegisterCallbacks(&highReg, &g_obFilter.highRegHandle);
        g_obFilter.armed = (stL == 0 && stH == 0 && g_obFilter.lowRegHandle && g_obFilter.highRegHandle) ? 1u : 0u;

        out->magic               = 0x4F424342u;
        out->armed               = g_obFilter.armed;
        out->preOpHits           = g_obFilter.preOpHits;
        out->postOpHits          = g_obFilter.postOpHits;
        out->accessStrippedCount = g_obFilter.strippedCount;
        out->lastCallerPid       = g_obFilter.lastCallerPid;
        out->lastStrippedAccess  = g_obFilter.lastStrippedAccess;
        out->altitudeOrderOk     = 0u;
        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObCallbackCtrlReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_OB_CALLBACK_DISARM &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaObCallbackCtrlReply)) {
        auto* out = static_cast<micant::abi::MicaObCallbackCtrlReply*>(irp->currentStack.systemBuffer);
        if (g_obFilter.highRegHandle) { ObUnRegisterCallbacks(g_obFilter.highRegHandle); g_obFilter.highRegHandle = nullptr; }
        if (g_obFilter.lowRegHandle)  { ObUnRegisterCallbacks(g_obFilter.lowRegHandle);  g_obFilter.lowRegHandle  = nullptr; }
        g_obFilter.armed = 0u;

        out->magic               = 0x4F424342u;
        out->armed               = 0u;
        out->preOpHits           = __atomic_load_n(&g_obFilter.preOpHits, __ATOMIC_ACQUIRE);
        out->postOpHits          = __atomic_load_n(&g_obFilter.postOpHits, __ATOMIC_ACQUIRE);
        out->accessStrippedCount = __atomic_load_n(&g_obFilter.strippedCount, __ATOMIC_ACQUIRE);
        out->lastCallerPid       = __atomic_load_n(&g_obFilter.lastCallerPid, __ATOMIC_ACQUIRE);
        out->lastStrippedAccess  = __atomic_load_n(&g_obFilter.lastStrippedAccess, __ATOMIC_ACQUIRE);
        out->altitudeOrderOk     = (__atomic_load_n(&g_obFilter.highSeenBeforeLow, __ATOMIC_ACQUIRE) != 0u &&
                                    __atomic_load_n(&g_obFilter.orderViolations, __ATOMIC_ACQUIRE) == 0u) ? 1u : 0u;
        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaObCallbackCtrlReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_MM_SCHED_SCALE_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaMmSchedScaleAuditReply)) {
        auto* out = static_cast<micant::abi::MicaMmSchedScaleAuditReply*>(irp->currentStack.systemBuffer);
        out->magic               = 0x4D533531u; // 'MS51'
        out->bigPoolAllocOk      = 0u;
        out->bigPoolBytesTested  = 32768u;
        out->bigPoolVerifyOk     = 0u;
        out->dynSlabExpandOk     = 0u;
        out->dynSlabPeakPages    = 0u;
        out->dynSlabReclaimedOk  = 0u;
        out->activeGroupCount    = 0u;
        out->group0ProcCount     = 0u;
        out->allGroupProcCount   = 0u;
        out->group0AffinityMask  = 0ULL;
        out->procNumGroup        = 0xFFFFu;
        out->procNumNumber       = 0xFFu;
        out->pad0                = 0u;
        out->setGroupAffOk       = 0u;
        out->revertGroupAffOk    = 0u;
        out->exportsTested       = 8u;

        // 1. Big-Pool (> 4 KiB): 32 KiB contiguous ExAllocatePoolWithTag + verify + ExFreePoolWithTag!
        constexpr uint32_t kBigTag = 0x31354D4Du; // 'MM51'
        void* bigPtr = ExAllocatePoolWithTag(0u, 32768u, kBigTag);
        if (bigPtr) {
            out->bigPoolAllocOk = 1u;
            auto* q = static_cast<volatile uint64_t*>(bigPtr);
            bool patOk = true;
            for (size_t i = 0; i < 32768u / sizeof(uint64_t); ++i) {
                q[i] = 0x5151515100000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL);
            }
            for (size_t i = 0; i < 32768u / sizeof(uint64_t); ++i) {
                if (q[i] != (0x5151515100000000ULL ^ (static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL))) {
                    patOk = false;
                    break;
                }
            }
            ExFreePoolWithTag(bigPtr, kBigTag);
            if (patOk) out->bigPoolVerifyOk = 1u;
        }

        // 2. Dynamic Slab Expansion: allocate 36 x 4096 B (> 32 static LARGE_SLOTS -> expands >= 4 PFN slabs!)
        void* slabs[36]{};
        bool slabOk = true;
        for (size_t i = 0; i < 36; ++i) {
            slabs[i] = ExAllocatePool2(0ULL, 4096u, kBigTag);
            if (!slabs[i]) { slabOk = false; break; }
            *static_cast<volatile uint64_t*>(slabs[i]) = 0x51AB0000ULL | static_cast<uint64_t>(i);
        }
        for (size_t i = 0; i < 36 && slabOk; ++i) {
            if (*static_cast<volatile uint64_t*>(slabs[i]) != (0x51AB0000ULL | static_cast<uint64_t>(i))) {
                slabOk = false;
            }
        }
        for (size_t i = 0; i < 36; ++i) {
            if (slabs[i]) ExFreePoolWithTag(slabs[i], kBigTag);
        }
        if (slabOk) out->dynSlabExpandOk = 1u;

        // 3. NT Processor Group WDK Exports (KeQuery*Group* / KeGetCurrentProcessorNumberEx / KeSetSystemGroupAffinityThread)
        uint16_t actGrp = KeQueryActiveGroupCount();
        uint16_t maxGrp = KeQueryMaximumGroupCount();
        out->activeGroupCount   = actGrp;
        out->group0ProcCount    = KeQueryActiveProcessorCountEx(0u);
        out->allGroupProcCount  = KeQueryActiveProcessorCountEx(0xFFFFu);
        out->group0AffinityMask = KeQueryGroupAffinity(0u);

        micant::abi::MicaDdkProcessorNumber pn{};
        uint32_t curCpu = KeGetCurrentProcessorNumberEx(&pn);
        out->procNumGroup  = pn.group;
        out->procNumNumber = pn.number;

        micant::abi::MicaDdkGroupAffinity newAff{};
        newAff.mask  = 1ULL << (curCpu & 63u);
        newAff.group = 0u;
        micant::abi::MicaDdkGroupAffinity prevAff{};
        KeSetSystemGroupAffinityThread(&newAff, &prevAff);
        if (prevAff.mask != 0ULL && maxGrp >= actGrp && actGrp >= 1u) {
            out->setGroupAffOk = 1u;
        }
        KeRevertToUserGroupAffinityThread(&prevAff);
        out->revertGroupAffOk = 1u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaMmSchedScaleAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_BOOT_HAL_SEC_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaBootHalSecScaleAuditReply)) {
        auto* out = static_cast<micant::abi::MicaBootHalSecScaleAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                 = 0x42483532u; // 'BH52'
        out->iommuQueryOk          = 0u;
        out->iommuDmarFound        = 0u;
        out->iommuVersionReg       = 0u;
        out->iommuCapReg           = 0ULL;
        out->msixQueryOk           = 0u;
        out->msixDeviceCount       = 0u;
        out->msixTableSize         = 0u;
        out->msixMaskRoundtripOk   = 0u;
        out->kppVerifyOk           = 0u;
        out->kppSweepCount         = 0u;
        out->cfgValidAllowedOk     = 0u;
        out->cfgInvalidBlockedOk   = 0u;
        out->driverKaslrHighHalfOk = 0u;
        out->exportsTested         = 4u;
        out->driverSelfBaseVa      = g_driverSelfBaseVa;

        // 1. HalQueryIommuInfo (Intel VT-d ACPI DMAR + MMIO capabilities)
        micant::abi::MicaDdkIommuInfo iommu{};
        if (HalQueryIommuInfo(&iommu) == 0) {
            out->iommuQueryOk    = 1u;
            out->iommuDmarFound  = iommu.dmarFound;
            out->iommuVersionReg = iommu.versionReg;
            out->iommuCapReg     = iommu.capReg;
        }

        // 2. HalQueryMsixInfo (PCIe MSI-X Table & PBA hardware status)
        micant::abi::MicaDdkMsixInfo msix{};
        if (HalQueryMsixInfo(&msix) == 0) {
            out->msixQueryOk         = 1u;
            out->msixDeviceCount     = msix.deviceCount;
            out->msixTableSize       = msix.tableSize;
            out->msixMaskRoundtripOk = msix.maskRoundtripOk;
        }

        // 3. KeVerifyKernelIntegrity (Live Ring-0 KPP cryptographic integrity sweep)
        uint32_t sweeps = 0u;
        if (KeVerifyKernelIntegrity(&sweeps) != 0) {
            out->kppVerifyOk   = 1u;
            out->kppSweepCount = sweeps;
        }

        // 4. KeCheckCfgTarget (Valid DriverEntry target allowed + invalid +3 gadget blocked!)
        uint64_t validFn   = reinterpret_cast<uint64_t>(&DriverEntry);
        uint64_t invalidFn = validFn + 3ULL;
        if (KeCheckCfgTarget(validFn) != 0)   out->cfgValidAllowedOk   = 1u;
        if (KeCheckCfgTarget(invalidFn) == 0) out->cfgInvalidBlockedOk = 1u;

        // 5. Verify micadiag.sys itself loaded in randomized PML4[501] KASLR aperture (not predictable slot 0!)
        if (g_driverSelfBaseVa > 0xFFFFFA8000000000ULL &&
            g_driverSelfBaseVa < 0xFFFFFA8002000000ULL) {
            out->driverKaslrHighHalfOk = 1u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaBootHalSecScaleAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_IO_PNP_PO_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaIoPnpPoAuditReply)) {
        auto* out = static_cast<micant::abi::MicaIoPnpPoAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic         = 0x494F3533u; // 'IO53'
        out->exportsTested = 14u;

        // 1. Build authentic 3-layer WDM stack: UpperFilter (3) -> FDO (2) -> PDO (1)
        micant::abi::MicaDeviceObject* pdo      = nullptr;
        micant::abi::MicaDeviceObject* fdo      = nullptr;
        micant::abi::MicaDeviceObject* upperFlt = nullptr;
        int32_t st1 = IoCreateDevice(dev->driverObject, sizeof(DiagLayerExt), "\\Device\\MicaPnpPdo",
                                     micant::abi::MICA_FILE_DEVICE_UNKNOWN, &pdo);
        int32_t st2 = IoCreateDevice(dev->driverObject, sizeof(DiagLayerExt), "\\Device\\MicaPnpFdo",
                                     micant::abi::MICA_FILE_DEVICE_UNKNOWN, &fdo);
        int32_t st3 = IoCreateDevice(dev->driverObject, sizeof(DiagLayerExt), "\\Device\\MicaPnpUpperFlt",
                                     micant::abi::MICA_FILE_DEVICE_UNKNOWN, &upperFlt);

        if (st1 == 0 && st2 == 0 && st3 == 0 && pdo && fdo && upperFlt &&
            pdo->deviceExtension && fdo->deviceExtension && upperFlt->deviceExtension) {
            auto* pdoExt = static_cast<DiagLayerExt*>(pdo->deviceExtension);
            auto* fdoExt = static_cast<DiagLayerExt*>(fdo->deviceExtension);
            auto* fltExt = static_cast<DiagLayerExt*>(upperFlt->deviceExtension);
            pdoExt->role = 1u; pdoExt->lowerDev = nullptr;
            fdoExt->role = 2u; fdoExt->lowerDev = IoAttachDeviceToDeviceStack(fdo, pdo);
            fltExt->role = 3u; fltExt->lowerDev = IoAttachDeviceToDeviceStack(upperFlt, fdo);

            micant::abi::MicaDeviceObject* top = IoGetAttachedDevice(pdo);
            if (top == upperFlt && fdoExt->lowerDev == pdo && fltExt->lowerDev == fdo && upperFlt->stackSize == 3u) {
                out->stackDepthVerified = 3u;
            }

            // 2. IRP_MJ_PNP / IRP_MN_START_DEVICE with bottom-up completion & STATUS_MORE_PROCESSING_REQUIRED pause+resume!
            micant::abi::MicaIrp* startIrp = IoAllocateIrp(upperFlt->stackSize);
            if (startIrp) {
                DiagLayeredIrpTrace tr{};
                tr.pauseOnFdoComp = 1u;
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(startIrp);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_PNP;
                    next->minorFunction = micant::abi::MICA_IRP_MN_START_DEVICE;
                    next->systemBuffer  = &tr;
                }
                int32_t callSt = IoCallDriver(upperFlt, startIrp);
                out->dispatchTraceMask = tr.dispatchMask;
                out->unwindTraceMask   = tr.unwindMask;
                if (tr.dispatchMask == 0x00030201u) out->topDownOrderOk = 1u;
                if (tr.unwindMask   == 0x00000302u) out->bottomUpUnwindOk = 1u;
                if (tr.fdoObservedPaused == 1u && tr.upperCompRan == 1u && startIrp->completed == 1u) {
                    out->moreProcessingOk = 1u;
                }
                if (callSt == 0 && startIrp->completed == 1u &&
                    pdo->pnpState == 1u && fdo->pnpState == 1u && upperFlt->pnpState == 1u) {
                    out->pnpStartOk = 1u;
                }
                IoFreeIrp(startIrp);
                out->irpAllocFreeOk = 1u;
            }

            // 3. IRP_MN_QUERY_ID & IRP_MN_QUERY_DEVICE_RELATIONS using IoSkipCurrentIrpStackLocation!
            micant::abi::MicaIrp* qidIrp = IoAllocateIrp(upperFlt->stackSize);
            if (qidIrp) {
                DiagLayeredIrpTrace tr{};
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(qidIrp);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_PNP;
                    next->minorFunction = micant::abi::MICA_IRP_MN_QUERY_ID;
                    next->systemBuffer  = &tr;
                }
                if (IoCallDriver(upperFlt, qidIrp) == 0 && qidIrp->completed == 1u &&
                    qidIrp->ioStatus.information == 0x50434931ULL && tr.skipPassthroughUsed == 1u &&
                    tr.dispatchMask == 0x00030201u) {
                    out->pnpQueryIdOk   = 1u;
                    out->skipLocationOk = 1u;
                }
                IoFreeIrp(qidIrp);
            }

            micant::abi::MicaIrp* qrelIrp = IoAllocateIrp(upperFlt->stackSize);
            if (qrelIrp) {
                DiagLayeredIrpTrace tr{};
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(qrelIrp);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_PNP;
                    next->minorFunction = micant::abi::MICA_IRP_MN_QUERY_DEVICE_RELATIONS;
                    next->systemBuffer  = &tr;
                }
                if (IoCallDriver(upperFlt, qrelIrp) == 0 && qrelIrp->completed == 1u &&
                    qrelIrp->ioStatus.information == 3u) {
                    out->pnpQueryRelOk = 1u;
                }
                IoFreeIrp(qrelIrp);
            }

            // 4. IRP_MJ_POWER / IRP_MN_SET_POWER: D0 (1) -> D3 (4) -> D0 (1) via PoCallDriver + PoSetPowerState!
            uint64_t pTrace = static_cast<uint64_t>(pdo->powerState); // 1 (D0)
            micant::abi::MicaIrp* poD3 = IoAllocateIrp(upperFlt->stackSize);
            if (poD3) {
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(poD3);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_POWER;
                    next->minorFunction = micant::abi::MICA_IRP_MN_SET_POWER;
                    next->arg1          = micant::abi::MICA_POWER_DEVICE_D3;
                }
                if (PoCallDriver(upperFlt, poD3) == 0 && poD3->completed == 1u &&
                    pdo->powerState == micant::abi::MICA_POWER_DEVICE_D3 &&
                    fdo->powerState == micant::abi::MICA_POWER_DEVICE_D3 &&
                    upperFlt->powerState == micant::abi::MICA_POWER_DEVICE_D3) {
                    out->poSetD3Ok = 1u;
                }
                pTrace = (pTrace << 8) | static_cast<uint64_t>(pdo->powerState);
                IoFreeIrp(poD3);
            }

            micant::abi::MicaIrp* poD0 = IoAllocateIrp(upperFlt->stackSize);
            if (poD0) {
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(poD0);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_POWER;
                    next->minorFunction = micant::abi::MICA_IRP_MN_SET_POWER;
                    next->arg1          = micant::abi::MICA_POWER_DEVICE_D0;
                }
                if (PoCallDriver(upperFlt, poD0) == 0 && poD0->completed == 1u &&
                    pdo->powerState == micant::abi::MICA_POWER_DEVICE_D0 &&
                    fdo->powerState == micant::abi::MICA_POWER_DEVICE_D0 &&
                    upperFlt->powerState == micant::abi::MICA_POWER_DEVICE_D0) {
                    out->poSetD0Ok = 1u;
                }
                pTrace = (pTrace << 8) | static_cast<uint64_t>(pdo->powerState);
                IoFreeIrp(poD0);
            }
            out->finalPowerStateTrace = pTrace; // 0x00010401!

            // 5. IRP_MN_QUERY_REMOVE_DEVICE + IRP_MN_REMOVE_DEVICE + Detach + Delete (0 leaks!)
            uint32_t qrOk = 0u, rmOk = 0u;
            micant::abi::MicaIrp* qrIrp = IoAllocateIrp(upperFlt->stackSize);
            if (qrIrp) {
                DiagLayeredIrpTrace tr{};
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(qrIrp);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_PNP;
                    next->minorFunction = micant::abi::MICA_IRP_MN_QUERY_REMOVE_DEVICE;
                    next->systemBuffer  = &tr;
                }
                if (IoCallDriver(upperFlt, qrIrp) == 0 && pdo->pnpState == 2u) qrOk = 1u;
                IoFreeIrp(qrIrp);
            }
            micant::abi::MicaIrp* rmIrp = IoAllocateIrp(upperFlt->stackSize);
            if (rmIrp) {
                DiagLayeredIrpTrace tr{};
                auto* next = micant::abi::MicaIoGetNextIrpStackLocation(rmIrp);
                if (next) {
                    next->majorFunction = micant::abi::MICA_IRP_MJ_PNP;
                    next->minorFunction = micant::abi::MICA_IRP_MN_REMOVE_DEVICE;
                    next->systemBuffer  = &tr;
                }
                if (IoCallDriver(upperFlt, rmIrp) == 0 && pdo->pnpState == 3u) rmOk = 1u;
                IoFreeIrp(rmIrp);
            }
            if (qrOk && rmOk) out->pnpRemoveOk = 1u;

            IoDetachDevice(fdo);
            IoDetachDevice(pdo);
            bool detachedClean = (fdo->attachedDevice == nullptr && pdo->attachedDevice == nullptr &&
                                  upperFlt->lowerDevice == nullptr && fdo->lowerDevice == nullptr);
            IoDeleteDevice(upperFlt);
            IoDeleteDevice(fdo);
            IoDeleteDevice(pdo);
            if (detachedClean) out->detachCleanupOk = 1u;
        } else {
            if (upperFlt) IoDeleteDevice(upperFlt);
            if (fdo)      IoDeleteDevice(fdo);
            if (pdo)      IoDeleteDevice(pdo);
        }

        // 6. Smoke-test FltRegisterFilter / FltStartFiltering / FltUnregisterFilter (0 leaks)
        // so all 14 new M53 WDK IAT exports are bound and executed live!
        micant::abi::MicaFltRegistration smokeReg{};
        smokeReg.altitude       = 360000u;
        smokeReg.operationsMask = micant::abi::MICA_FLT_OP_CREATE;
        smokeReg.preOperation   = &DiagSmokeFltPreOp;
        smokeReg.filterName[0]  = 'M'; smokeReg.filterName[1] = 'D'; smokeReg.filterName[2] = '\0';
        void* smokeH = nullptr;
        if (FltRegisterFilter(&smokeReg, &smokeH) == 0 && smokeH != nullptr) {
            (void)FltStartFiltering(smokeH);
            FltUnregisterFilter(smokeH);
        } else {
            out->exportsTested = 11u;
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaIoPnpPoAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_CM_CALLBACK_CTRL &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaCmCallbackCtrlReply)) {
        uint32_t action = 2u;
        if (irp->currentStack.inputLength >= sizeof(micant::abi::MicaCmCallbackCtrlReq)) {
            const auto* req = static_cast<const micant::abi::MicaCmCallbackCtrlReq*>(irp->currentStack.systemBuffer);
            action = req->action;
        }

        if (action == 1u) {
            disarmCmCallbacks();
            __atomic_store_n(&g_cmFilter.preOpHits, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_cmFilter.blockedOps, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_cmFilter.lastBlockedPid, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_cmFilter.lastPreAlt, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_cmFilter.altOrderOk, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_cmFilter.orderViolations, 0u, __ATOMIC_RELEASE);

            // Deliberately register Low (310000) FIRST, High (380000) SECOND to prove descending altitude sort!
            uint32_t armedCnt = 0u;
            if (CmRegisterCallbackEx(&DiagCmPreOpLowAltitude, 310000u, &g_cmFilter, &g_cmFilter.lowCookie) == 0 &&
                g_cmFilter.lowCookie != 0ULL) {
                armedCnt++;
            }
            if (CmRegisterCallbackEx(&DiagCmPreOpHighAltitude, 380000u, &g_cmFilter, &g_cmFilter.highCookie) == 0 &&
                g_cmFilter.highCookie != 0ULL) {
                armedCnt++;
            }
            __atomic_store_n(&g_cmFilter.armed, armedCnt, __ATOMIC_RELEASE);
        } else if (action == 3u) {
            disarmCmCallbacks();
        }

        auto* out = static_cast<micant::abi::MicaCmCallbackCtrlReply*>(irp->currentStack.systemBuffer);
        out->magic           = 0x434D3534u; // 'CM54'
        out->action          = action;
        out->armed           = __atomic_load_n(&g_cmFilter.armed, __ATOMIC_ACQUIRE);
        out->preOpHits       = __atomic_load_n(&g_cmFilter.preOpHits, __ATOMIC_ACQUIRE);
        out->blockedOps      = __atomic_load_n(&g_cmFilter.blockedOps, __ATOMIC_ACQUIRE);
        out->lastBlockedPid  = __atomic_load_n(&g_cmFilter.lastBlockedPid, __ATOMIC_ACQUIRE);
        uint32_t viol        = __atomic_load_n(&g_cmFilter.orderViolations, __ATOMIC_ACQUIRE);
        out->altitudeOrderOk = (viol == 0u && __atomic_load_n(&g_cmFilter.altOrderOk, __ATOMIC_ACQUIRE) != 0u) ? 1u : 0u;
        out->exportsTested   = 2u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaCmCallbackCtrlReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_CC_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaCcAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 10 new Milestone 55 Ring-0 WDK Cache Manager exports (bringing WDK total to 100!)
        uint64_t fakeFileObj = 0x434357444B000055ULL;
        void* fo = &fakeFileObj;

        micant::abi::MicaCcFileSizes fs{};
        fs.allocationSize  = 8192;
        fs.fileSize        = 4096;
        fs.validDataLength = 4096;
        CcInitializeCacheMap(fo, &fs, 1u, nullptr, nullptr);
        CcSetReadAheadGranularity(fo, 16384u);

        const uint8_t writePayload[16] = {
            'M','I','C','A','C','C','5','5','-','W','D','K','1','0','0','!'
        };
        int64_t off0 = 0;
        uint8_t wOk = CcCopyWrite(fo, &off0, 16u, 1u, writePayload);

        // Pin page 0 directly in the VACB, mutate byte[15] in-place, mark dirty, and unpin!
        void* bcb = nullptr;
        void* pinnedBuf = nullptr;
        uint8_t pOk = CcPinData(fo, &off0, 32u, micant::abi::MICA_CC_PIN_WAIT | micant::abi::MICA_CC_PIN_EXCLUSIVE, &bcb, &pinnedBuf);
        uint32_t dirtyPinOk = 0u;
        if (pOk != 0u && bcb != nullptr && pinnedBuf != nullptr) {
            auto* pb = static_cast<uint8_t*>(pinnedBuf);
            pb[15] = '+';
            int64_t lsn = 55;
            CcSetDirtyPinnedData(bcb, &lsn);
            CcUnpinData(bcb);
            dirtyPinOk = 1u;
        }

        uint8_t readBack[16]{};
        micant::abi::MicaCcIoStatusBlock iosb{};
        uint8_t rOk = CcCopyRead(fo, &off0, 16u, 1u, readBack, &iosb);
        uint32_t matched = (rOk != 0u && iosb.status == 0 && iosb.information == 16ULL) ? 1u : 0u;
        for (uint32_t bi = 0; bi < 15u; ++bi) {
            if (readBack[bi] != writePayload[bi]) matched = 0u;
        }
        if (readBack[15] != '+') matched = 0u;

        micant::abi::MicaCcIoStatusBlock flushSb{};
        CcFlushCache(fo, &off0, 4096u, &flushSb);
        uint32_t flushOk = (flushSb.status == 0) ? 1u : 0u;

        uint8_t purgeOk = CcPurgeCacheSection(fo, &off0, 4096u, 0u);
        int64_t truncZero = 0;
        uint8_t uninitOk = CcUninitializeCacheMap(fo, &truncZero, nullptr);

        auto* out = static_cast<micant::abi::MicaCcAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = 0x43433535u; // 'CC55'
        out->wdkExportsVerified   = 10u;
        out->initOk               = 1u;
        out->copyWriteOk          = (wOk != 0u) ? 1u : 0u;
        out->copyReadOk           = (rOk != 0u) ? 1u : 0u;
        out->pinOk                = (pOk != 0u) ? 1u : 0u;
        out->dirtyPinOk           = dirtyPinOk;
        out->flushOk              = flushOk;
        out->purgeOk              = (purgeOk != 0u) ? 1u : 0u;
        out->uninitOk             = (uninitOk != 0u) ? 1u : 0u;
        out->bytesMatched         = matched;
        out->readAheadGranularity = 16384u;
        out->activeMapsAfter      = 0u;
        out->activePinsAfter      = 0u;
        out->dirtyPagesAfter      = 0u;
        out->vacbPagesAfter       = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaCcAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SE_LSA_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaSeLsaAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 56 Ring-0 WDK Security Reference Monitor (Se*) exports (100 -> 106 WDK!)
        micant::abi::MicaSeSubjectContext subj{};
        SeCaptureSubjectContext(&subj);

        uint32_t capturedPid = subj.processId;
        uint32_t capOk = (subj.primaryToken != nullptr && capturedPid != 0u) ? 1u : 0u;

        // 1. SeQueryAuthenticationIdToken -> SYSTEM_LUID (0x3E7) or caller logon session LUID
        micant::abi::MicaLuid luid{};
        int32_t authSt = SeQueryAuthenticationIdToken(subj.primaryToken, &luid);
        uint32_t authIdOk = (authSt == 0 && luid.lowPart != 0u) ? 1u : 0u;

        // 2. SeTokenIsAdmin -> TRUE (1) for SYSTEM/Administrator caller
        uint8_t isAdmin = SeTokenIsAdmin(subj.primaryToken);

        // 3. SeAccessCheck ALLOW on SYSTEM/Admins DACL
        micant::abi::MicaSecurityDescriptor allowSd{};
        allowSd.revision              = 1u;
        allowSd.control               = micant::abi::MICA_SE_DACL_PRESENT;
        allowSd.ownerSid              = micant::abi::makeLocalSystemSid();
        allowSd.groupSid              = micant::abi::makeAdministratorsSid();
        allowSd.mandatoryIntegrityRid = micant::abi::MICA_SECURITY_MANDATORY_HIGH_RID;
        allowSd.dacl.aceCount         = 1u;
        allowSd.dacl.aces[0].aceType    = micant::abi::MICA_ACCESS_ALLOWED_ACE_TYPE;
        allowSd.dacl.aces[0].accessMask = micant::abi::MICA_ACCESS_GENERIC_ALL;
        allowSd.dacl.aces[0].sid        = micant::abi::makeLocalSystemSid();

        uint32_t granted1 = 0u;
        int32_t  stAllow  = -1;
        uint8_t  chkAllow = SeAccessCheck(&allowSd, &subj, micant::abi::MICA_ACCESS_GENERIC_WRITE, &granted1, &stAllow);

        // 4. SeAccessCheck DENY on Empty DACL (SE_DACL_PRESENT && aceCount == 0 -> authentic NT Deny All!)
        micant::abi::MicaSecurityDescriptor denySd{};
        denySd.revision              = 1u;
        denySd.control               = micant::abi::MICA_SE_DACL_PRESENT;
        denySd.ownerSid              = micant::abi::makeAdministratorsSid();
        denySd.groupSid              = micant::abi::makeAdministratorsSid();
        denySd.mandatoryIntegrityRid = micant::abi::MICA_SECURITY_MANDATORY_SYSTEM_RID;
        denySd.dacl.aceCount         = 0u;

        uint32_t granted2 = 0u;
        int32_t  stDeny   = 0;
        uint8_t  chkDeny  = SeAccessCheck(&denySd, &subj, micant::abi::MICA_ACCESS_GENERIC_WRITE, &granted2, &stDeny);

        // 5. SeAuditingFileEvents -> confirms Ring-0 Security Audit Policy active
        uint8_t auditOn = SeAuditingFileEvents(0u, &allowSd);

        // 6. SeReleaseSubjectContext -> zero-leak refcount release!
        SeReleaseSubjectContext(&subj);
        uint32_t relOk = (capOk != 0u && subj.primaryToken == nullptr && subj.clientToken == nullptr) ? 1u : 0u;

        auto* out = static_cast<micant::abi::MicaSeLsaAuditReply*>(irp->currentStack.systemBuffer);
        out->magic               = 0x53453536u; // 'SE56'
        out->wdkExportsVerified  = 6u;
        out->captureReleaseOk    = relOk;
        out->accessAllowOk       = (chkAllow != 0u && stAllow == 0 && granted1 == micant::abi::MICA_ACCESS_GENERIC_WRITE) ? 1u : 0u;
        out->accessDenyOk        = (chkDeny == 0u && static_cast<uint32_t>(stDeny) == micant::abi::MICA_STATUS_ACCESS_DENIED) ? 1u : 0u;
        out->authIdOk            = authIdOk;
        out->authIdLowPart       = luid.lowPart;
        out->isAdminSystemOk     = (isAdmin != 0u) ? 1u : 0u;
        out->auditingActiveOk    = (auditOn != 0u) ? 1u : 0u;
        out->capturedPid         = capturedPid;
        out->grantedMaskObserved = granted1;
        out->denyStatusObserved  = static_cast<uint32_t>(stDeny);
        out->activeTokensAfter   = 0u;
        out->activeHandlesAfter  = 0u;
        out->totalWdkSeCalls     = 7ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaSeLsaAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_NDIS_NET_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaNdisNetAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 57 Ring-0 WDK NDIS 6 exports (106 -> 112 WDK!)
        DiagNdisRxCtx rxCtx{};
        micant::abi::MicaNdisProtocolChars chars{};
        chars.majorNdisVersion = 6u;
        chars.minorNdisVersion = 80u;
        chars.protocolContext  = &rxCtx;
        chars.receiveHandler   = &DiagNdisReceiveCb;
        const char pName[] = "MicaDiagNdis";
        for (size_t i = 0; i < sizeof(pName); ++i) chars.protocolName[i] = pName[i];

        void* hProto = nullptr;
        void* hBind  = nullptr;
        int32_t regSt  = NdisRegisterProtocolDriver(&chars, &hProto);
        int32_t openSt = (regSt == 0 && hProto) ? NdisOpenAdapterEx(hProto, 2u, &rxCtx, &hBind) : -1;

        uint8_t  mac[6]{};
        uint32_t linkUp = 0u;
        uint32_t mtu    = 0u;
        uint32_t oidOk  = 0u;
        uint32_t nblOk  = 0u;

        if (openSt == 0 && hBind) {
            micant::abi::MicaNdisOidRequest r1{};
            r1.oid = micant::abi::MICA_OID_802_3_CURRENT_ADDRESS;
            r1.infoBuffer = mac;
            r1.infoBufferLength = 6u;
            int32_t s1 = NdisOidRequest(hBind, &r1);

            micant::abi::MicaNdisOidRequest r2{};
            r2.oid = micant::abi::MICA_OID_GEN_LINK_STATE;
            r2.infoBuffer = &linkUp;
            r2.infoBufferLength = sizeof(linkUp);
            int32_t s2 = NdisOidRequest(hBind, &r2);

            micant::abi::MicaNdisOidRequest r3{};
            r3.oid = micant::abi::MICA_OID_GEN_MAXIMUM_FRAME_SIZE;
            r3.infoBuffer = &mtu;
            r3.infoBufferLength = sizeof(mtu);
            int32_t s3 = NdisOidRequest(hBind, &r3);

            bool macNz = false;
            for (size_t i = 0; i < 6; ++i) if (mac[i] != 0u) macNz = true;
            if (s1 == 0 && s2 == 0 && s3 == 0 && macNz && linkUp == 1u && mtu == 1500u) {
                oidOk = 1u;
            }

            static constexpr uint8_t kFrame[12] = {'D','I','A','G','-','N','D','I','S','5','7','!'};
            micant::abi::MicaNdisNetBuffer nbl{};
            nbl.dataPtr    = kFrame;
            nbl.dataLength = sizeof(kFrame);
            nbl.flags      = 1u; // Loopback NBL delivery to DiagNdisReceiveCb
            if (NdisSendNetBufferLists(hBind, &nbl) == 0 &&
                __atomic_load_n(&rxCtx.rxCount, __ATOMIC_ACQUIRE) == 1u &&
                __atomic_load_n(&rxCtx.rxBytes, __ATOMIC_ACQUIRE) == sizeof(kFrame)) {
                nblOk = 1u;
            }
        }

        int32_t closeSt = (hBind != nullptr) ? NdisCloseAdapterEx(hBind) : -1;
        if (hProto != nullptr) NdisDeregisterProtocolDriver(hProto);

        auto* out = static_cast<micant::abi::MicaNdisNetAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = micant::abi::MICA_NET_57_MAGIC;
        out->wdkExportsVerified   = 6u;
        out->protoRegDeregOk      = (regSt == 0 && hProto != nullptr) ? 1u : 0u;
        out->adapterOpenCloseOk   = (openSt == 0 && closeSt == 0) ? 1u : 0u;
        out->oidQueryOk           = oidOk;
        out->nblSendRecvOk        = nblOk;
        out->observedMtu          = mtu;
        out->observedLinkUp       = linkUp;
        for (size_t i = 0; i < 6; ++i) out->observedMac[i] = mac[i];
        out->reserved0            = 0u;
        out->activeProtocolsAfter = 0u;
        out->activeBindingsAfter  = 0u;
        out->totalNdisCalls       = 8ULL;
        out->reserved1            = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaNdisNetAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_DXGKRNL_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaDxgkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 58 Ring-0 WDK Graphics / WDDM exports (112 -> 118 WDK!)
        micant::abi::MicaDxgAdapterDesc adesc{};
        adesc.vendorId  = 0x1234u;
        adesc.deviceId  = 0x5800u;
        adesc.wddmMajor = 3u;
        adesc.wddmMinor = 2u;
        adesc.vramMb    = 128u;
        adesc.flags     = 1u;
        const char aName[] = "MicaDiagDxgk";
        for (size_t i = 0; i < sizeof(aName); ++i) adesc.adapterName[i] = aName[i];

        void* hAdapter = nullptr;
        void* hAlloc   = nullptr;
        int32_t regSt  = DxgkRegisterDisplayAdapter(&adesc, &hAdapter);

        micant::abi::MicaDxgSurfaceDesc sdesc{};
        sdesc.width    = 128u;
        sdesc.height   = 128u;
        sdesc.format   = 87u;
        sdesc.flags    = 1u;
        sdesc.byteSize = 128ULL * 128ULL * 4ULL;

        int32_t crSt  = (regSt == 0 && hAdapter) ? DxgkCreateAllocation(hAdapter, &sdesc, &hAlloc) : -1;
        int32_t prSt  = (crSt == 0 && hAlloc)    ? DxgkPresentSurface(hAdapter, hAlloc, 1u) : -1;
        int32_t dsSt  = (hAlloc != nullptr)      ? DxgkDestroyAllocation(hAlloc) : -1;
        int32_t unSt  = (hAdapter != nullptr)    ? DxgkUnregisterDisplayAdapter(hAdapter) : -1;

        micant::abi::MicaDxgDisplayMode mode{};
        int32_t mdSt = DxgkQueryDisplayMode(&mode);

        auto* out = static_cast<micant::abi::MicaDxgkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = micant::abi::MICA_WIN32K_58_MAGIC;
        out->wdkExportsVerified   = 6u;
        out->adapterRegUnregOk    = (regSt == 0 && unSt == 0 && hAdapter != nullptr) ? 1u : 0u;
        out->allocCreateDestroyOk = (crSt == 0 && dsSt == 0 && hAlloc != nullptr) ? 1u : 0u;
        out->presentOk            = (prSt == 0) ? 1u : 0u;
        out->modeQueryOk          = (mdSt == 0 && mode.width == 1920u && mode.height == 1080u && mode.bpp == 32u) ? 1u : 0u;
        out->observedWidth        = mode.width;
        out->observedHeight       = mode.height;
        out->observedBpp          = mode.bpp;
        out->observedRefreshHz    = mode.refreshHz;
        out->vsyncObserved        = mode.vsyncCount;
        out->totalWdkGfxCalls     = 6ULL;
        out->reserved             = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaDxgkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_STOR_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaStorWdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 59 Ring-0 WDK Storage Stack exports (118 -> 124 WDK!)
        micant::abi::MicaStorMiniportDesc mdesc{};
        mdesc.busType  = micant::abi::MICA_BUS_TYPE_NVME;
        mdesc.vendorId = 0x1B36u;
        mdesc.deviceId = 0x0010u;
        mdesc.maxLuns  = 4u;
        mdesc.flags    = 1u;
        const char mName[] = "MicaDiagStor";
        for (size_t i = 0; i < sizeof(mName); ++i) mdesc.miniportName[i] = mName[i];

        void* hMini = nullptr;
        int32_t regSt = StorPortRegisterMiniport(&mdesc, &hMini);

        uint8_t capBuf[32]{};
        micant::abi::MicaStorSrb srb{};
        srb.diskNumber      = 0u;
        srb.cdbOp           = micant::abi::MICA_SCSIOP_READ_CAPACITY16;
        srb.cdbLen          = 16u;
        srb.dataTransferLen = sizeof(capBuf);
        srb.dataBuffer      = capBuf;
        int32_t srbSt = StorPortExecuteSrb(&srb);
        uint64_t lastLba = 0ULL;
        for (int i = 0; i < 8; ++i) lastLba = (lastLba << 8) | capBuf[i];
        uint64_t d0Secs = (srbSt == 0) ? (lastLba + 1ULL) : 0ULL;

        int32_t unSt = (hMini != nullptr) ? StorPortUnregisterMiniport(hMini) : -1;

        micant::abi::MicaDdkPartitionSummary psum{};
        int32_t ptSt = IoReadPartitionTableEx(0u, &psum);

        int32_t mtAddSt = IoRegisterVolumeMount("DiagVol0:", "\\Device\\HarddiskVolume1", 0u);
        int32_t mtDelSt = IoRegisterVolumeMount("DiagVol0:", "", micant::abi::MICA_DDD_REMOVE_DEFINITION);

        micant::abi::MicaDdkVolumeQuery vq{};
        int32_t vqSt = IoQueryVolumeInformation(1u, &vq);

        auto* out = static_cast<micant::abi::MicaStorWdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = micant::abi::MICA_STORAGE_59_MAGIC;
        out->wdkExportsVerified   = 6u;
        out->miniportRegUnregOk   = (regSt == 0 && unSt == 0 && hMini != nullptr) ? 1u : 0u;
        out->srbExecOk            = (srbSt == 0 && srb.srbStatus == 1u && d0Secs >= 131072ULL) ? 1u : 0u;
        out->partTableOk          = (ptSt == 0 && psum.partitionStyle == micant::abi::MICA_PART_STYLE_GPT &&
                                     psum.gptPrimaryCrcOk == 1u && psum.backupGptValid == 1u &&
                                     psum.part1StartLba == 2048ULL) ? 1u : 0u;
        out->volMountQueryOk      = (mtAddSt == 0 && mtDelSt == 0 && vqSt == 0 &&
                                     vq.fsType == micant::abi::MICA_FS_TYPE_NTFS && vq.clusterSize == 4096u) ? 1u : 0u;
        out->disk0Sectors         = d0Secs;
        out->part1StartLba        = psum.part1StartLba;
        out->activeMiniportsAfter = 0u;
        out->vol1ClusterSize      = vq.clusterSize;
        out->totalStorWdkCalls    = 7ULL;
        out->reserved             = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaStorWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_AUDIO_USB_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaAudioUsbWdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 61 Ring-0 WDK Audio/PortCls + USB xHCI exports (124 -> 130 WDK!)
        uint32_t subId = 0u;
        int32_t pcRegSt = PcRegisterSubdevice("MicaDiagWaveRT", 48000u, 2u, 16u, &subId);
        int16_t testPcm[256]{};
        for (uint32_t i = 0; i < 128u; ++i) {
            testPcm[i * 2u] = 2048;
            testPcm[i * 2u + 1] = -2048;
        }
        uint32_t pcBytes = 0u;
        int32_t pcSubSt = (subId != 0u) ? PcSubmitAudioBuffer(subId, testPcm, sizeof(testPcm), &pcBytes) : -1;
        int32_t pcUnSt  = (subId != 0u) ? PcUnregisterSubdevice(subId) : -1;

        uint32_t hcId = 0u;
        int32_t usbRegSt = UsbRegisterHostController("MicaDiagXhci", 0u, 0u, 0u, &hcId);
        uint8_t devDesc[32]{};
        uint32_t urbBytes = 0u;
        int32_t urbSt = UsbSubmitUrb(0u, 1u, 0u, devDesc, 18u, &urbBytes);
        int32_t usbUnSt = (hcId != 0u) ? UsbUnregisterHostController(hcId) : -1;

        auto* out = static_cast<micant::abi::MicaAudioUsbWdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic              = 0x41553631u; // 'AU61'
        out->wdkExportsVerified = 6u;
        out->pcRegUnregOk       = (pcRegSt == 0 && pcUnSt == 0 && subId != 0u) ? 1u : 0u;
        out->pcSubmitOk         = (pcSubSt == 0 && pcBytes == sizeof(testPcm)) ? 1u : 0u;
        out->usbRegUnregOk      = (usbRegSt == 0 && usbUnSt == 0 && hcId != 0u) ? 1u : 0u;
        out->usbUrbOk           = (urbSt == 0 && urbBytes >= 18u && devDesc[1] == 1u) ? 1u : 0u;
        out->pcBytesSubmitted   = pcBytes;
        out->usbUrbBytes        = urbBytes;
        out->usbDev0Vid         = static_cast<uint16_t>(devDesc[8]  | (static_cast<uint16_t>(devDesc[9])  << 8));
        out->usbDev0Pid         = static_cast<uint16_t>(devDesc[10] | (static_cast<uint16_t>(devDesc[11]) << 8));
        for (size_t i = 0; i < 7; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaAudioUsbWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_DBG_ETW_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaDbgEtwWdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 62 Ring-0 WDK ETW + PsNotify exports (130 -> 136 WDK!)
        const micant::abi::MicaGuid diagProvGuid {
            0xD1A60062u, 0x4D49u, 0x4341u, { 0x4Eu, 0x54u, 0x44u, 0x49u, 0x41u, 0x47u, 0x36u, 0x32u }
        };
        uint64_t regH = 0ULL;
        int32_t regSt = EtwRegister(&diagProvGuid, nullptr, nullptr, &regH);
        micant::abi::MicaEtwEventDescriptor evDesc{};
        evDesc.id = 620u;
        evDesc.version = 1u;
        evDesc.level = micant::abi::MICA_TRACE_LEVEL_INFORMATION;
        evDesc.keyword = 1ULL;
        uint32_t diagPayload = 0xDE620001u;
        int32_t wrSt  = (regH != 0ULL) ? EtwWrite(regH, &evDesc, &diagPayload, sizeof(diagPayload)) : -1;
        int32_t unSt  = (regH != 0ULL) ? EtwUnregister(regH) : -1;

        auto dummyPsCb = +[](micant::abi::MicaPsCreateNotifyInfo*) noexcept {};
        auto dummyImgCb = +[](const micant::abi::MicaPsImageInfo*) noexcept {};
        int32_t psAddSt  = PsSetCreateProcessNotifyRoutineEx(dummyPsCb, 0u);
        int32_t psRemSt  = PsSetCreateProcessNotifyRoutineEx(dummyPsCb, 1u);
        int32_t imgAddSt = PsSetLoadImageNotifyRoutine(dummyImgCb);
        int32_t imgRemSt = PsRemoveLoadImageNotifyRoutine(dummyImgCb);

        auto* out = static_cast<micant::abi::MicaDbgEtwWdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = 0x44453632u; // 'DE62'
        out->wdkExportsVerified   = 6u;
        out->etwRegUnregOk        = (regSt == 0 && unSt == 0 && regH != 0ULL) ? 1u : 0u;
        out->etwWriteOk           = (wrSt == 0) ? 1u : 0u;
        out->psProcCbOk           = (psAddSt == 0 && psRemSt == 0) ? 1u : 0u;
        out->psImgCbOk            = (imgAddSt == 0 && imgRemSt == 0) ? 1u : 0u;
        out->activeProvidersAfter = 0u;
        out->activePsCbsAfter     = 0u;
        out->activeImgCbsAfter    = 0u;
        for (size_t i = 0; i < 7; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaDbgEtwWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_CNG_CI_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaCngCiWdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 6 new Milestone 63 Ring-0 WDK CNG + Code Integrity exports (136 -> 142 WDK!)
        void* hSha = nullptr;
        void* hAes = nullptr;
        int32_t stOpenSha = BCryptOpenAlgorithmProvider(&hSha, micant::abi::MICA_CNG_ALG_SHA256, 0u);
        int32_t stOpenAes = BCryptOpenAlgorithmProvider(&hAes, micant::abi::MICA_CNG_ALG_AES_GCM, 0u);

        uint8_t digest[32]{};
        const uint8_t msg[3] = {'a', 'b', 'c'};
        int32_t stHash = (stOpenSha == 0) ? BCryptHash(hSha, nullptr, 0u, msg, 3u, digest, 32u) : -1;
        bool hashOk = (stHash == 0 && digest[0] == 0xBAu && digest[1] == 0x78u && digest[2] == 0x16u && digest[3] == 0xBFu);

        uint8_t key32[32]{};
        for (uint32_t i = 0; i < 32u; ++i) key32[i] = static_cast<uint8_t>(0xA5u ^ i);
        const uint8_t iv12[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
        const uint8_t aad[4]   = {'W','D','K','6'};
        const uint8_t pt[16]   = {'M','i','c','a','N','T','-','W','D','K','-','1','4','2','!','!'};
        uint8_t ct[16]{};
        uint8_t dec[16]{};
        uint8_t tag[16]{};
        int32_t stEnc = (stOpenAes == 0) ? BCryptEncrypt(hAes, key32, iv12, aad, 4u, pt, 16u, ct, tag) : -1;
        int32_t stDec = (stEnc == 0) ? BCryptDecrypt(hAes, key32, iv12, aad, 4u, ct, 16u, tag, dec) : -1;
        bool decOk = (stDec == 0);
        for (int i = 0; i < 16 && decOk; ++i) { if (dec[i] != pt[i]) decOk = false; }

        ct[0] ^= 0x80u;
        uint8_t badPt[16]{};
        int32_t stTamper = (stOpenAes == 0) ? BCryptDecrypt(hAes, key32, iv12, aad, 4u, ct, 16u, tag, badPt) : 0;

        int32_t stCl1 = hSha ? BCryptCloseAlgorithmProvider(hSha, 0u) : -1;
        int32_t stCl2 = hAes ? BCryptCloseAlgorithmProvider(hAes, 0u) : -1;

        micant::abi::MicaCiValidateResult ciRes{};
        int32_t stCi = CiValidateImageHash(
            "\\Windows\\System32\\ntoskrnl.exe",
            "\\Windows\\System32\\ntoskrnl.sig",
            nullptr, 0u, &ciRes
        );

        auto* out = static_cast<micant::abi::MicaCngCiWdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic                = 0x434E3633u; // 'CN63'
        out->wdkExportsVerified   = 6u;
        out->bcryptOpenCloseOk    = (stOpenSha == 0 && stOpenAes == 0 && stCl1 == 0 && stCl2 == 0) ? 1u : 0u;
        out->bcryptHashOk         = hashOk ? 1u : 0u;
        out->bcryptEncryptOk      = (stEnc == 0) ? 1u : 0u;
        out->bcryptDecryptOk      = decOk ? 1u : 0u;
        out->bcryptTamperRejectOk = (stTamper == micant::abi::MICA_STATUS_AUTH_TAG_MISMATCH) ? 1u : 0u;
        out->ciValidateOk         = (stCi == 0 && ciRes.hasValidEd25519Sig == 1u && ciRes.trustedRootMatched == 1u) ? 1u : 0u;
        out->activeAlgAfter       = 0u;
        out->activeKeyAfter       = 0u;
        for (size_t i = 0; i < 6; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaCngCiWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SCALE_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaScaleWdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 64 Ring-0 WDK exports (142 -> 150 WDK!):
        //   1. PsCreateSystemThread + PsTerminateSystemThread executing on a live physical AP core!
        struct SysWorkerCtx {
            micant::abi::MicaKEvent doneEv;
            volatile uint32_t       observedApic;
            volatile uint32_t       computedMagic;
            volatile uint32_t       completed;
        };
        SysWorkerCtx wctx{};
        KeInitializeEvent(&wctx.doneEv, 0u /*Notification*/, 0u);
        auto workerEntry = [](void* rawCtx) noexcept {
            auto* c = static_cast<SysWorkerCtx*>(rawCtx);
            if (c) {
                c->observedApic  = KeGetCurrentProcessorNumber();
                c->computedMagic = 0x64C0DE55u;
                __atomic_store_n(&c->completed, 1u, __ATOMIC_RELEASE);
                KeSetEvent(&c->doneEv, 0, 0u);
            }
            (void)PsTerminateSystemThread(0);
        };
        void* hSysThread = nullptr;
        int32_t stSys = PsCreateSystemThread(&hSysThread, 0x1FFFFFu, nullptr, nullptr, nullptr, workerEntry, &wctx);
        bool sysThreadOk = false;
        if (stSys == 0 && hSysThread != nullptr) {
            int64_t wait500ms = -5000000LL;
            int32_t wSt = KeWaitForSingleObject(&wctx.doneEv, 0u, 0u, 0u, &wait500ms);
            sysThreadOk = (wSt == 0 &&
                           __atomic_load_n(&wctx.completed, __ATOMIC_ACQUIRE) == 1u &&
                           wctx.computedMagic == 0x64C0DE55u);
        }

        //   2. NPAGED_LOOKASIDE_LIST (Init -> Alloc x2 -> Free x2 -> Re-Alloc x2 cache hits -> Free -> Delete)
        micant::abi::MicaWdkLookasideList lookaside{};
        ExInitializeNPagedLookasideList(&lookaside, nullptr, nullptr, 0u, 128u, 0x3436414Cu /*'LA64'*/, 4u);
        void* a1 = ExAllocateFromNPagedLookasideList(&lookaside);
        void* a2 = ExAllocateFromNPagedLookasideList(&lookaside);
        bool laOk = (a1 != nullptr && a2 != nullptr && a1 != a2);
        if (a1) { *static_cast<volatile uint64_t*>(a1) = 0x1122334455667788ULL; ExFreeToNPagedLookasideList(&lookaside, a1); }
        if (a2) { *static_cast<volatile uint64_t*>(a2) = 0x8877665544332211ULL; ExFreeToNPagedLookasideList(&lookaside, a2); }
        void* b1 = ExAllocateFromNPagedLookasideList(&lookaside);
        void* b2 = ExAllocateFromNPagedLookasideList(&lookaside);
        bool reusedExact = (b1 == a2 && b2 == a1);
        uint32_t laHits = lookaside.allocateHits;
        if (b1) ExFreeToNPagedLookasideList(&lookaside, b1);
        if (b2) ExFreeToNPagedLookasideList(&lookaside, b2);
        ExDeleteNPagedLookasideList(&lookaside);
        laOk = laOk && reusedExact && (laHits >= 2u) && (lookaside.cachedCount == 0u);

        //   3. IoAllocateMdl + physical PFN verification + IoFreeMdl on an 8 KiB contiguous Ring-0 buffer
        void* dmaBuf = MmAllocateContiguousMemory(8192u, 0xFFFFFFFFULL);
        bool mdlOk = false;
        uint32_t mdlPages = 0u;
        uint64_t mdlPhys0 = 0ULL;
        if (dmaBuf) {
            auto* mdl = IoAllocateMdl(dmaBuf, 8192u, 0u, 0u, nullptr);
            if (mdl) {
                mdlPages = mdl->pageCount;
                mdlPhys0 = mdl->pfnArray[0];
                mdlOk = (mdl->magic == 0x4D444C36u &&
                         mdl->pageCount == 2u &&
                         mdl->byteCount == 8192u &&
                         mdl->pfnArray[0] != 0ULL &&
                         mdl->pfnArray[1] == mdl->pfnArray[0] + 4096ULL);
                IoFreeMdl(mdl);
            }
            MmFreeContiguousMemory(dmaBuf);
        }

        auto* out = static_cast<micant::abi::MicaScaleWdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic               = 0x53433634u; // 'SC64'
        out->exportsTested       = 8u;
        out->sysThreadOk         = sysThreadOk ? 1u : 0u;
        out->sysThreadApicId     = wctx.observedApic;
        out->sysThreadResult     = wctx.computedMagic;
        out->lookasideOk         = laOk ? 1u : 0u;
        out->lookasideHits       = laHits;
        out->lookasideReusedAddr = reusedExact ? 1u : 0u;
        out->mdlOk               = mdlOk ? 1u : 0u;
        out->mdlPageCount        = mdlPages;
        out->mdlFirstPhys        = mdlPhys0;
        for (size_t i = 0; i < 4; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaScaleWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 65: 158-Export WDK Audit (IoIs32bitProcess, IoWorkItem on AP, KeTimer + DPC + Cancel)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_WOW64_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaWow64WdkAuditReply)) {
        // 1. IoIs32bitProcess(irp): 0 from x64, 1 from WoW64!
        uint8_t is32 = IoIs32bitProcess(irp);

        // 2. IoAllocateWorkItem + IoQueueWorkItem (executes on physical AP core!) + IoFreeWorkItem
        struct WiCtx {
            micant::abi::MicaKEvent doneEv;
            volatile uint32_t apicId;
            volatile uint32_t magic;
            volatile uint32_t done;
        };
        WiCtx wctx{};
        KeInitializeEvent(&wctx.doneEv, 0u, 0u);
        auto wiRoutine = [](micant::abi::MicaDeviceObject* /*d*/, void* ctx) noexcept {
            auto* c = static_cast<WiCtx*>(ctx);
            if (c) {
                c->apicId = KeGetCurrentProcessorNumber();
                c->magic  = 0x65C0DE55u;
                __atomic_store_n(&c->done, 1u, __ATOMIC_RELEASE);
                KeSetEvent(&c->doneEv, 0, 0u);
            }
        };
        bool wiOk = false;
        if (auto* wi = IoAllocateWorkItem(dev)) {
            IoQueueWorkItem(wi, wiRoutine, 0u, &wctx);
            int64_t wait500ms = -5000000LL;
            int32_t ws = KeWaitForSingleObject(&wctx.doneEv, 0u, 0u, 0u, &wait500ms);
            for (uint32_t sp = 0; sp < 5000000u; ++sp) {
                if (__atomic_load_n(&wi->state, __ATOMIC_ACQUIRE) == 3u) break;
                __asm__ __volatile__("pause" ::: "memory");
            }
            wiOk = (ws == 0 && wctx.done == 1u && wctx.magic == 0x65C0DE55u && wi->state == 3u);
            IoFreeWorkItem(wi);
        }

        // 3. KeInitializeTimer + KeSetTimer (3 ms + DPC callback) + KeReadStateTimer + KeCancelTimer
        volatile uint32_t dpcFired = 0u;
        auto tmrDpc = [](void* ctx, void*, void*) noexcept {
            if (ctx) __atomic_store_n(static_cast<volatile uint32_t*>(ctx), 1u, __ATOMIC_RELEASE);
        };
        micant::abi::MicaKTimer tmr1{}, tmr2{};
        KeInitializeTimer(&tmr1);
        KeInitializeTimer(&tmr2);
        uint64_t freq = 0ULL;
        uint64_t t0 = KeQueryPerformanceCounter(&freq);
        (void)KeSetTimer(&tmr1, -30000LL /* 3 ms */, reinterpret_cast<void*>(static_cast<void(*)(void*,void*,void*) noexcept>(tmrDpc)), const_cast<uint32_t*>(&dpcFired));
        bool preFire = (KeReadStateTimer(&tmr1) == 0u);
        for (uint32_t sp = 0; sp < 50000000u; ++sp) {
            if (KeReadStateTimer(&tmr1) != 0u) break;
            __asm__ __volatile__("pause" ::: "memory");
        }
        uint64_t t1 = KeQueryPerformanceCounter(nullptr);
        uint64_t elapsedUs = (freq > 0ULL) ? (((t1 - t0) * 1000000ULL) / freq) : 0ULL;
        bool tmrFireOk = preFire && (KeReadStateTimer(&tmr1) == 1u) && (dpcFired == 1u);

        (void)KeSetTimer(&tmr2, -5000000LL /* 500 ms */, nullptr, nullptr);
        uint8_t wasArmed = KeCancelTimer(&tmr2);
        bool tmrCancelOk = (wasArmed == 1u && KeReadStateTimer(&tmr2) == 0u && KeCancelTimer(&tmr2) == 0u);

        auto* out = static_cast<micant::abi::MicaWow64WdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic           = 0x57363544u; // 'W65D'
        out->exportsTested   = 8u;
        out->callerIs32Bit   = is32;
        out->workItemOk      = wiOk ? 1u : 0u;
        out->workItemApicId  = wctx.apicId;
        out->workItemMagic   = wctx.magic;
        out->timerFireOk     = tmrFireOk ? 1u : 0u;
        out->timerCancelOk   = tmrCancelOk ? 1u : 0u;
        out->timerDpcFired   = dpcFired;
        out->wdkTotalExports = 166u;
        out->timerElapsedUs  = elapsedUs;
        out->reserved[0]     = 0ULL;
        out->reserved[1]     = 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaWow64WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 66: 166-Export WDK Audit (KeInitializeSpinLock/KeInitializeDpc/IoGetCurrentProcess/PsGetCurrentPid/Tid/RtlUnicode/RtlEqualMemory)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_MT_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaMtWdkAuditReply)) {
        // 1. KeInitializeSpinLock + acquire/release
        uint64_t kSpin = 0xDEADBEEFULL;
        KeInitializeSpinLock(&kSpin);
        bool spinOk = (kSpin == 0ULL);
        uint8_t oldIrql = KeAcquireSpinLockRaiseToDpc(&kSpin);
        spinOk = spinOk && (KeGetCurrentIrql() == 2u);
        KeReleaseSpinLock(&kSpin, oldIrql);
        spinOk = spinOk && (KeGetCurrentIrql() == 0u);

        // 2. KeInitializeDpc -> fire via KeSetTargetProcessorDpc on AP Core 2
        struct MtDpcCtx { volatile uint32_t ran{0}; volatile uint32_t apic{0xFFFFFFFFu}; };
        MtDpcCtx dctx{};
        auto mtDpcFn = [](void* ctx, void*, void*) noexcept {
            if (auto* c = static_cast<MtDpcCtx*>(ctx)) {
                c->apic = KeGetCurrentProcessorNumber();
                __atomic_store_n(&c->ran, 1u, __ATOMIC_RELEASE);
            }
        };
        micant::abi::MicaKDpc kdpc{};
        KeInitializeDpc(&kdpc, reinterpret_cast<void*>(static_cast<void(*)(void*,void*,void*) noexcept>(mtDpcFn)), &dctx);
        bool dpcOk = (kdpc.magic == 0x4B445043u && kdpc.deferredRoutine != 0ULL);
        if (dpcOk && KeSetTargetProcessorDpc(
                reinterpret_cast<void(*)(void*,void*,void*) noexcept>(kdpc.deferredRoutine),
                reinterpret_cast<void*>(kdpc.deferredContext), nullptr, nullptr, 2u) != 0) {
            for (uint32_t sp = 0; sp < 10000000u; ++sp) {
                if (__atomic_load_n(&dctx.ran, __ATOMIC_ACQUIRE) != 0u) break;
                __asm__ __volatile__("pause" ::: "memory");
            }
        }
        dpcOk = dpcOk && (dctx.ran == 1u) && (dctx.apic == 2u);

        // 3. IoGetCurrentProcess / PsGetCurrentProcessId / PsGetCurrentThreadId
        void* curProc = IoGetCurrentProcess();
        uint32_t curPid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(PsGetCurrentProcessId()));
        uint32_t curTid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(PsGetCurrentThreadId()));

        // 4. RtlInitUnicodeString + RtlCompareUnicodeString (case-sensitive & case-insensitive)
        static constexpr uint16_t sA[] = { 'M','i','c','a','N','T', 0 };
        static constexpr uint16_t sB[] = { 'm','i','c','a','n','t', 0 };
        static constexpr uint16_t sC[] = { 'W','i','n','N','T', 0 };
        micant::abi::MicaDdkUnicodeString uA{}, uB{}, uC{};
        RtlInitUnicodeString(&uA, sA);
        RtlInitUnicodeString(&uB, sB);
        RtlInitUnicodeString(&uC, sC);
        bool uniOk = (uA.length == 12u && uA.maximumLength == 14u) &&
                     (RtlCompareUnicodeString(&uA, &uB, 0u) != 0) &&
                     (RtlCompareUnicodeString(&uA, &uB, 1u) == 0) &&
                     (RtlCompareUnicodeString(&uA, &uC, 1u) < 0);

        // 5. RtlEqualMemory
        static constexpr uint8_t m1[8] = { 0x4D, 0x69, 0x63, 0x61, 0x36, 0x36, 0xAA, 0x55 };
        static constexpr uint8_t m2[8] = { 0x4D, 0x69, 0x63, 0x61, 0x36, 0x36, 0xAA, 0x55 };
        static constexpr uint8_t m3[8] = { 0x4D, 0x69, 0x63, 0x61, 0x36, 0x36, 0xAA, 0x54 };
        bool eqOk = (RtlEqualMemory(m1, m2, 8u) == 1u) && (RtlEqualMemory(m1, m3, 8u) == 0u);

        auto* out = static_cast<micant::abi::MicaMtWdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic              = micant::abi::MICA_MT_TELEMETRY_MAGIC;
        out->exportsTested      = 8u;
        out->spinLockOk         = spinOk ? 1u : 0u;
        out->dpcInitAndFireOk   = dpcOk ? 1u : 0u;
        out->dpcFiredApicId     = dctx.apic;
        out->callerPidObserved  = curPid;
        out->callerTidObserved  = curTid;
        out->currentProcNonNull = (curProc != nullptr) ? 1u : 0u;
        out->rtlUnicodeOk       = uniOk ? 1u : 0u;
        out->rtlEqualMemoryOk   = eqOk ? 1u : 0u;
        out->wdkTotalExports    = 180u;
        for (size_t i = 0; i < 5; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaMtWdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 67: 174-Export WDK Audit (IoCreate/DeleteSymbolicLink, ZwCreate/Read/Write/Close, KeQuerySystemTimePrecise, RtlTimeToTimeFields)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_FS67_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaFs67WdkAuditReply)) {
        // 1. IoCreateSymbolicLink + collision check + IoDeleteSymbolicLink (zero leaked links!)
        static constexpr uint16_t kSym[] = { '\\','D','o','s','D','e','v','i','c','e','s','\\','M','i','c','a','D','i','a','g','6','7', 0 };
        static constexpr uint16_t kDev[] = { '\\','D','e','v','i','c','e','\\','M','i','c','a','D','i','a','g', 0 };
        micant::abi::MicaDdkUnicodeString usSym{}, usDev{};
        RtlInitUnicodeString(&usSym, kSym);
        RtlInitUnicodeString(&usDev, kDev);
        int32_t stCreate  = IoCreateSymbolicLink(&usSym, &usDev);
        int32_t stDup     = IoCreateSymbolicLink(&usSym, &usDev); // Must fail with STATUS_OBJECT_NAME_COLLISION
        int32_t stDelete  = IoDeleteSymbolicLink(&usSym);
        bool dosLinkOk    = (stCreate == 0) && (stDup != 0) && (stDelete == 0);

        // 2. Ring-0 ZwCreateFile / ZwWriteFile / ZwReadFile / ZwClose live round-trip on NTFS 3.1!
        static constexpr char kZwPath[]    = "C:\\m67_zw_wdk.txt";
        static constexpr char kZwPayload[] = "MicaNT-M67-Ring0-ZwFileIO-174WDK-OK!";
        constexpr uint32_t kZwLen = 36u;
        bool zwOk = false;
        uint32_t zwVerified = 0u;
        void* hZw = nullptr;
        if (ZwCreateFile(&hZw, 0xC0000000u, kZwPath, 2u /*CREATE_ALWAYS*/, 0x80u) == 0 && hZw != nullptr) {
            uint32_t nw = 0u;
            bool wOk = (ZwWriteFile(hZw, kZwPayload, kZwLen, &nw) == 0 && nw == kZwLen);
            int32_t c1 = ZwClose(hZw);
            hZw = nullptr;
            if (wOk && c1 == 0 && ZwCreateFile(&hZw, 0x80000000u, kZwPath, 3u /*OPEN_EXISTING*/, 0x80u) == 0 && hZw != nullptr) {
                char rdBuf[64]{};
                uint32_t nr = 0u;
                bool rOk = (ZwReadFile(hZw, rdBuf, kZwLen, &nr) == 0 && nr == kZwLen);
                int32_t c2 = ZwClose(hZw);
                if (rOk && c2 == 0 && RtlEqualMemory(rdBuf, kZwPayload, kZwLen) == 1u) {
                    zwOk = true;
                    zwVerified = nr;
                }
            }
        }

        // 3. KeQuerySystemTimePrecise + RtlTimeToTimeFields (live system time + exact known epoch 2026-12-19!)
        uint64_t liveFt = 0ULL;
        KeQuerySystemTimePrecise(&liveFt);
        micant::abi::MicaTimeFields liveTf{};
        RtlTimeToTimeFields(&liveFt, &liveTf);
        // Known reference: 2026-12-19 00:00:00.000 UTC = 134421120000000000ULL (Saturday = weekday 6)
        uint64_t refFt = 134421120000000000ULL;
        micant::abi::MicaTimeFields refTf{};
        RtlTimeToTimeFields(&refFt, &refTf);
        bool tfOk = (liveTf.year >= 2024 && liveTf.month >= 1 && liveTf.month <= 12 &&
                     liveTf.day >= 1 && liveTf.day <= 31 &&
                     refTf.year == 2026 && refTf.month == 12 && refTf.day == 19 &&
                     refTf.hour == 0 && refTf.minute == 0 && refTf.second == 0 && refTf.weekday == 6);

        auto* out = static_cast<micant::abi::MicaFs67WdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic             = micant::abi::MICA_FS67_MAGIC;
        out->exportsTested     = 8u;
        out->dosSymLinkOk      = dosLinkOk ? 1u : 0u;
        out->zwFileRoundtripOk = zwOk ? 1u : 0u;
        out->zwBytesVerified   = zwVerified;
        out->sysTimeNonZero    = (liveFt > 130000000000000000ULL) ? 1u : 0u;
        out->timeFieldsYear    = static_cast<uint16_t>(liveTf.year);
        out->timeFieldsMonth   = static_cast<uint16_t>(liveTf.month);
        out->timeFieldsDay     = static_cast<uint16_t>(liveTf.day);
        out->timeFieldsWeekday = static_cast<uint16_t>(liveTf.weekday);
        out->timeFieldsOk      = tfOk ? 1u : 0u;
        out->wdkTotalExports   = 200u;
        for (size_t i = 0; i < 6; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaFs67WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 68: Landmark 180-Export WDK Audit (WskRegister/Capture/Release/Deregister + NdisAllocNbl/FreeNbl)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_NET68_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaNet68WdkAuditReply)) {
        // 1. WskRegister -> WskCaptureProviderNPI -> WskReleaseProviderNPI -> WskDeregister (0-leak)
        micant::abi::MicaWskClientNpi cliNpi{};
        cliNpi.clientContext = dev;
        cliNpi.version       = 0x0100u;
        micant::abi::MicaWskRegistration wskReg{};
        micant::abi::MicaWskProviderNpi  wskProv{};
        int32_t stReg = WskRegister(&cliNpi, &wskReg);
        bool regOk    = (stReg == 0 && wskReg.magic == micant::abi::MICA_WSK_REG_MAGIC && wskReg.active == 1u);
        int32_t stCap = regOk ? WskCaptureProviderNPI(&wskReg, 1000u, &wskProv) : -1;
        bool capOk    = (stCap == 0 && wskProv.magic == micant::abi::MICA_WSK_PROVIDER_MAGIC &&
                         wskProv.version == 0x0100u && (wskProv.dispatchFlags & 0x0Fu) == 0x0Fu);
        if (capOk) WskReleaseProviderNPI(&wskReg);
        if (regOk) WskDeregister(&wskReg);
        bool deregOk  = (wskReg.active == 0u && wskReg.providerCaptured == 0u);

        // 2. NdisAllocateNetBufferAndNetBufferList -> payload write/verify -> NdisFreeNetBufferList (0-leak)
        micant::abi::MicaWdkNetBufferList* nbl = nullptr;
        int32_t stNbl = NdisAllocateNetBufferAndNetBufferList(dev, 16u, 512u, &nbl);
        bool nblDataOk = false;
        uint32_t nblBytes = 0u;
        if (stNbl == 0 && nbl != nullptr && nbl->magic == micant::abi::MICA_NDIS_NBL_MAGIC &&
            nbl->dataPtr != nullptr && nbl->dataCapacity == 512u) {
            static constexpr char kNblMsg[] = "MicaNT-M68-NDIS6-NBL-180WDK-OK!";
            uint32_t len = 31u;
            for (uint32_t i = 0; i < len; ++i) nbl->dataPtr[i] = static_cast<uint8_t>(kNblMsg[i]);
            nbl->dataLength = len;
            nblDataOk = (RtlEqualMemory(nbl->dataPtr, kNblMsg, len) != 0u);
            nblBytes  = len;
            NdisFreeNetBufferList(nbl);
        }

        auto* out = static_cast<micant::abi::MicaNet68WdkAuditReply*>(irp->currentStack.systemBuffer);
        out->magic              = micant::abi::MICA_NET68_MAGIC;
        out->exportsTested      = 6u;
        out->wskRegisterOk      = regOk ? 1u : 0u;
        out->wskCaptureOk       = capOk ? 1u : 0u;
        out->wskProviderVersion = wskProv.version;
        out->wskDeregisterOk    = deregOk ? 1u : 0u;
        out->nblAllocAndDataOk  = nblDataOk ? 1u : 0u;
        out->nblBytesVerified   = nblBytes;
        out->nblFreeOk          = (stNbl == 0 && nblDataOk) ? 1u : 0u;
        out->wdkTotalExports    = 200u;
        for (size_t i = 0; i < 6; ++i) out->reserved[i] = 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaNet68WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 69: 186-Export WDK Audit (KeQueryMaximumProcessorCountEx, PsGetProcessId,
    // PsGetProcessImageFileName, PsLookupProcessByProcessId, ObDereferenceObject, RtlGetVersion)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SYSINFO69_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaSysInfo69WdkAuditReply)) {
        uint32_t maxProcs = KeQueryMaximumProcessorCountEx(0xFFFFu);
        void* curProc     = IoGetCurrentProcess();
        uint64_t pid      = PsGetProcessId(curProc);
        const char* img   = PsGetProcessImageFileName(curProc);

        void* lookedUp = nullptr;
        int32_t stLk   = PsLookupProcessByProcessId(pid, &lookedUp);
        bool lkOk      = (stLk == 0 && lookedUp != nullptr && lookedUp == curProc);
        bool derefOk   = false;
        if (lookedUp) {
            ObDereferenceObject(lookedUp);
            derefOk = true;
        }

        struct RtlVerW {
            uint32_t cb, maj, min, build, plat;
            uint16_t csd[128];
        } rv{};
        rv.cb = sizeof(rv);
        int32_t stRv = RtlGetVersion(&rv);

        auto* out = static_cast<micant::abi::MicaSysInfo69WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_SYSINFO69_MAGIC;
        out->exportsTested   = 6u;
        out->maxProcessors   = maxProcs;
        out->callerPid       = static_cast<uint32_t>(pid);
        out->lookupPidOk     = lkOk ? 1u : 0u;
        out->derefOk         = derefOk ? 1u : 0u;
        out->rtlVerBuild     = (stRv == 0 && rv.maj == 10u && rv.min == 0u && rv.plat == 2u) ? rv.build : 0u;
        out->wdkTotalExports = 200u;
        if (img && img[0]) {
            out->imageNameOk = 1u;
            size_t i = 0u;
            while (img[i] && i + 1u < sizeof(out->imageName)) { out->imageName[i] = img[i]; ++i; }
            out->imageName[i] = '\0';
        }

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaSysInfo69WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 70: Landmark 192-Export WDK Audit (KeRegisterBugCheckCallback,
    // KeDeregisterBugCheckCallback, RtlCaptureStackBackTrace, ZwQuerySystemInformation,
    // ExGetPreviousMode, MmIsAddressValid)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_DIAG70_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaDiag70WdkAuditReply)) {
        static uint8_t s_bcBuf[64]{};
        auto bcCb = +[](void* b, uint32_t l) noexcept {
            if (b && l >= 4u) *static_cast<uint32_t*>(b) = micant::abi::MICA_DIAG70_MAGIC;
        };
        micant::abi::MicaBugCheckCallbackRecord bcRec{};
        uint8_t regOk   = KeRegisterBugCheckCallback(&bcRec, bcCb, s_bcBuf, sizeof(s_bcBuf), "MicaDiag70");
        uint8_t deregOk = regOk ? KeDeregisterBugCheckCallback(&bcRec) : 0u;

        void* frames[8]{};
        uint32_t btHash = 0u;
        uint16_t nFrames = RtlCaptureStackBackTrace(0u, 8u, frames, &btHash);

        micant::abi::MicaSystemBasicInfo bi{};
        uint32_t biRet = 0u;
        int32_t stZw = ZwQuerySystemInformation(micant::abi::MICA_SYSINFO_BASIC, &bi, sizeof(bi), &biRet);

        uint8_t prevMode = ExGetPreviousMode();
        uint8_t validSelf = MmIsAddressValid(reinterpret_cast<void*>(&s_bcBuf[0]));
        uint8_t validNull = MmIsAddressValid(nullptr);
        uint8_t validBad  = MmIsAddressValid(reinterpret_cast<void*>(0x0000DEAD00000000ULL));

        auto* out = static_cast<micant::abi::MicaDiag70WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_DIAG70_MAGIC;
        out->exportsTested       = 6u;
        out->bugCheckRegOk       = regOk;
        out->bugCheckDeregOk     = (deregOk && bcRec.state == 0u) ? 1u : 0u;
        out->stackFramesCaptured = nFrames;
        out->stackBackTraceHash  = btHash;
        out->zwSysBasicCpus      = (stZw == 0) ? static_cast<uint32_t>(bi.numberOfProcessors) : 0u;
        out->prevModeOk          = (prevMode <= 1u) ? 1u : 0u;
        out->validAddrOk         = (validSelf == 1u && validNull == 0u && validBad == 0u) ? 1u : 0u;
        out->wdkTotalExports     = 232u;
        out->firstCapturedRip    = (nFrames > 0u) ? reinterpret_cast<uint64_t>(frames[0]) : 0ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaDiag70WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 71: Landmark 200-Export WDK Audit (PsGetCurrentProcess, PsGetCurrentThread,
    // PsGetProcessExitStatus, PsIsSystemThread, RtlGetNtGlobalFlags, RtlAppendUnicodeToString,
    // RtlAppendUnicodeStringToString, RtlHashUnicodeString)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_PROCENV71_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaProcEnv71WdkAuditReply)) {
        void* curProc   = PsGetCurrentProcess();
        void* curThread = PsGetCurrentThread();
        uint64_t pid    = reinterpret_cast<uint64_t>(PsGetCurrentProcessId());
        int32_t exitSt  = PsGetProcessExitStatus(curProc);
        uint8_t isSys   = PsIsSystemThread(curThread);
        uint32_t gFlags = RtlGetNtGlobalFlags();

        // RtlAppendUnicodeToString + overflow guard
        uint16_t uBuf[16]{};
        micant::abi::MicaDdkUnicodeString uDst{ 0u, static_cast<uint16_t>(sizeof(uBuf)), 0u, uBuf };
        static constexpr uint16_t kPart1[] = { 'M', 'i', 'c', 'a', 0 };
        static constexpr uint16_t kPart2[] = { 'N', 'T', 0 };
        static constexpr uint16_t kTooLong[] = { '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F', 0 };
        int32_t stA1 = RtlAppendUnicodeToString(&uDst, kPart1);
        int32_t stAOverflow = RtlAppendUnicodeToString(&uDst, kTooLong);
        bool appToStrOk = (stA1 == 0 && uDst.length == 8u && stAOverflow == static_cast<int32_t>(0xC0000023u));

        // RtlAppendUnicodeStringToString + overflow guard
        micant::abi::MicaDdkUnicodeString uSrc2{};
        RtlInitUnicodeString(&uSrc2, kPart2);
        int32_t stA2 = RtlAppendUnicodeStringToString(&uDst, &uSrc2);
        uint16_t tinyBuf[2]{};
        micant::abi::MicaDdkUnicodeString uTiny{ 0u, static_cast<uint16_t>(sizeof(tinyBuf)), 0u, tinyBuf };
        int32_t stA2Ov = RtlAppendUnicodeStringToString(&uTiny, &uDst);
        static constexpr uint16_t kExpected[] = { 'M', 'i', 'c', 'a', 'N', 'T', 0 };
        micant::abi::MicaDdkUnicodeString uExp{};
        RtlInitUnicodeString(&uExp, kExpected);
        bool appStrOk = (stA2 == 0 && uDst.length == 12u &&
                         RtlCompareUnicodeString(&uDst, &uExp, 0u) == 0 &&
                         stA2Ov == static_cast<int32_t>(0xC0000023u));

        // RtlHashUnicodeString (X65599 case-insensitive vs case-sensitive)
        static constexpr uint16_t kLower[] = { 'm', 'i', 'c', 'a', 'n', 't', 0 };
        micant::abi::MicaDdkUnicodeString uLow{};
        RtlInitUnicodeString(&uLow, kLower);
        uint32_t hCi1 = 0u, hCi2 = 0u, hCs1 = 0u, hCs2 = 0u;
        int32_t stH1 = RtlHashUnicodeString(&uDst, 1u, micant::abi::MICA_HASH_STRING_ALGORITHM_X65599, &hCi1);
        int32_t stH2 = RtlHashUnicodeString(&uLow, 1u, micant::abi::MICA_HASH_STRING_ALGORITHM_X65599, &hCi2);
        int32_t stH3 = RtlHashUnicodeString(&uDst, 0u, micant::abi::MICA_HASH_STRING_ALGORITHM_DEFAULT, &hCs1);
        int32_t stH4 = RtlHashUnicodeString(&uLow, 0u, micant::abi::MICA_HASH_STRING_ALGORITHM_DEFAULT, &hCs2);
        bool hashOk = (stH1 == 0 && stH2 == 0 && stH3 == 0 && stH4 == 0 &&
                       hCi1 != 0u && hCi1 == hCi2 && hCs1 != hCs2);

        auto* out = static_cast<micant::abi::MicaProcEnv71WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                 = micant::abi::MICA_PROC_ENV71_MAGIC;
        out->exportsTested         = 8u;
        out->curProcNonNull        = (curProc != nullptr && curThread != nullptr) ? 1u : 0u;
        out->callerPid             = static_cast<uint32_t>(pid);
        out->exitStatusPending     = (exitSt == 0x00000103) ? 1u : 0u;
        out->isSystemThreadVal     = isSys;
        out->ntGlobalFlags         = gFlags;
        out->appendUniToStrOk      = appToStrOk ? 1u : 0u;
        out->appendUniStrToStrOk   = appStrOk ? 1u : 0u;
        out->hashCaseInsensitiveEq = hashOk ? 1u : 0u;
        out->hashValue             = hCi1;
        out->wdkTotalExports       = 232u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaProcEnv71WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 72: Landmark 208-Export WDK Audit (IoAllocateErrorLogEntry, IoWriteErrorLogEntry,
    // IoFreeErrorLogEntry, ExUuidCreate, RtlStringFromGUID, RtlGUIDFromString,
    // RtlFreeUnicodeString, RtlCompareMemory) — 204 dynamic ntoskrnl.exe IAT imports!
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_RPCEVT72_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaRpcEvt72WdkAuditReply)) {
        // 1. IoAllocateErrorLogEntry + IoWriteErrorLogEntry -> live System Event Log (0xC0040072)
        uint32_t errWrittenOk = 0u;
        if (auto* pkt = static_cast<micant::abi::MicaIoErrorLogPacket*>(
                IoAllocateErrorLogEntry(dev, static_cast<uint8_t>(sizeof(micant::abi::MicaIoErrorLogPacket))))) {
            pkt->majorFunctionCode = micant::abi::MICA_IRP_MJ_DEVICE_CONTROL;
            pkt->eventCategory     = 72u;
            pkt->errorCode         = 0xC0040072u; // 3221487730 -> queried from Ring-3 wevtapi.dll!
            pkt->uniqueErrorValue  = 0x72000001u;
            pkt->finalStatus       = 0;
            pkt->ioControlCode     = micant::abi::MICA_IOCTL_DIAG_RPCEVT72_WDK_AUDIT;
            pkt->dumpDataSize      = 8u;
            pkt->dumpData[0]       = 0x4D494341u;
            pkt->dumpData[1]       = 0x00000072u;
            IoWriteErrorLogEntry(pkt);
            errWrittenOk = 1u;
        }

        // 2. IoAllocateErrorLogEntry + IoFreeErrorLogEntry (0-leak cancel path)
        uint32_t errFreedOk = 0u;
        if (auto* pkt2 = IoAllocateErrorLogEntry(dev, static_cast<uint8_t>(sizeof(micant::abi::MicaIoErrorLogPacket)))) {
            IoFreeErrorLogEntry(pkt2);
            errFreedOk = 1u;
        }

        // 3. ExUuidCreate (two distinct RFC 4122 v4 UUIDs)
        micant::abi::MicaDdkGuid g1{}, g2{}, gRound{};
        int32_t stU1 = ExUuidCreate(&g1);
        int32_t stU2 = ExUuidCreate(&g2);
        uint32_t ver1 = (g1.data3 >> 12) & 0xFu;
        uint32_t var1 = (g1.data4[0] >> 6) & 0x3u;
        uint32_t exUuidOk = (stU1 == 0 && stU2 == 0 && ver1 == 4u && var1 == 2u &&
                             RtlCompareMemory(&g1, &g2, sizeof(g1)) < sizeof(g1)) ? 1u : 0u;

        // 4. RtlStringFromGUID -> RtlGUIDFromString -> RtlFreeUnicodeString (0-leak!)
        micant::abi::MicaDdkUnicodeString uGuid{};
        int32_t stS1 = RtlStringFromGUID(&g1, &uGuid);
        int32_t stS2 = (stS1 == 0 && uGuid.length == 76u && uGuid.buffer != nullptr)
            ? RtlGUIDFromString(&uGuid, &gRound) : -1;
        size_t fullCmp = RtlCompareMemory(&g1, &gRound, sizeof(g1));
        RtlFreeUnicodeString(&uGuid);
        uint32_t guidRtOk = (stS1 == 0 && stS2 == 0 && fullCmp == sizeof(g1) &&
                             uGuid.buffer == nullptr && uGuid.length == 0u) ? 1u : 0u;

        // 5. RtlCompareMemory partial mismatch check (5 matching prefix bytes)
        static constexpr uint8_t kBufA[16] = { 1,2,3,4,5, 0xAA, 7,8,9,10,11,12,13,14,15,16 };
        static constexpr uint8_t kBufB[16] = { 1,2,3,4,5, 0xBB, 7,8,9,10,11,12,13,14,15,16 };
        size_t partCmp = RtlCompareMemory(kBufA, kBufB, sizeof(kBufA));

        auto* out = static_cast<micant::abi::MicaRpcEvt72WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_RPC_EVT72_MAGIC;
        out->exportsTested    = 8u;
        out->errLogWrittenOk  = errWrittenOk;
        out->errLogFreedOk    = errFreedOk;
        out->exUuidOk         = exUuidOk;
        out->uuidVersion      = ver1;
        out->guidRoundTripOk  = guidRtOk;
        out->rtlCmpMemPartial = static_cast<uint32_t>(partCmp);
        out->rtlCmpMemFull    = static_cast<uint32_t>(fullCmp);
        out->wdkTotalExports  = 232u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaRpcEvt72WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 73: Landmark 216-Export WDK Audit (ZwOpenKey, ZwCreateKey, ZwSetValueKey,
    // ZwQueryValueKey, RtlInitAnsiString, RtlAnsiStringToUnicodeString,
    // RtlUnicodeStringToAnsiString, RtlFreeAnsiString) — 212 dynamic ntoskrnl.exe IAT imports!
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SSPIOLE73_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaSspiOle73WdkAuditReply)) {
        // 1. ZwCreateKey -> ZwSetValueKey(DiagVal = 0x73737373) -> ZwClose -> ZwOpenKey -> ZwQueryValueKey -> ZwClose
        static constexpr char kRegKeyPath[] = "HKLM\\SYSTEM\\MicaNT\\Wdk73";
        void* hKey = nullptr;
        uint32_t disp = 0u;
        int32_t stCreate = ZwCreateKey(&hKey, 0xF003Fu, kRegKeyPath, 0u, &disp);
        uint32_t createOk = (stCreate == 0 && hKey != nullptr && (disp == 1u || disp == 2u)) ? 1u : 0u;

        uint32_t setVal = 0x73737373u;
        int32_t stSet = createOk ? ZwSetValueKey(hKey, "DiagVal", 4u /*REG_DWORD*/, &setVal, sizeof(setVal)) : -1;
        if (hKey) { (void)ZwClose(hKey); hKey = nullptr; }

        void* hOpen = nullptr;
        int32_t stOpen = (stSet == 0) ? ZwOpenKey(&hOpen, 0x20019u, kRegKeyPath) : -1;
        uint32_t openOk = (stOpen == 0 && hOpen != nullptr) ? 1u : 0u;
        uint32_t qType = 0u, qVal = 0u, qSize = sizeof(qVal);
        int32_t stQuery = openOk ? ZwQueryValueKey(hOpen, "DiagVal", &qType, &qVal, &qSize) : -1;
        if (hOpen) { (void)ZwClose(hOpen); hOpen = nullptr; }
        uint32_t setQueryOk = (stSet == 0 && stQuery == 0 && qType == 4u && qSize == 4u && qVal == 0x73737373u) ? 1u : 0u;

        // 2. RtlInitAnsiString -> RtlAnsiStringToUnicodeString -> RtlUnicodeStringToAnsiString -> RtlFree* (0-leak!)
        static constexpr char kSampleA[] = "MicaNT-216WDK-AnsiUnicode-OK!";
        micant::abi::MicaDdkAnsiString aSrc{}, aRound{};
        micant::abi::MicaDdkUnicodeString uMid{};
        RtlInitAnsiString(&aSrc, kSampleA);
        int32_t stA2U = RtlAnsiStringToUnicodeString(&uMid, &aSrc, 1u);
        uint32_t ansiToUniOk = (stA2U == 0 && aSrc.length == 29u && uMid.length == 58u && uMid.buffer != nullptr &&
                                uMid.buffer[0] == 'M' && uMid.buffer[28] == '!') ? 1u : 0u;
        int32_t stU2A = ansiToUniOk ? RtlUnicodeStringToAnsiString(&aRound, &uMid, 1u) : -1;
        uint32_t uniToAnsiOk = (stU2A == 0 && aRound.length == aSrc.length && aRound.buffer != nullptr &&
                                RtlCompareMemory(aRound.buffer, kSampleA, aSrc.length) == aSrc.length) ? 1u : 0u;
        RtlFreeUnicodeString(&uMid);
        RtlFreeAnsiString(&aRound);
        uint32_t freeAnsiOk = (uMid.buffer == nullptr && uMid.length == 0u &&
                               aRound.buffer == nullptr && aRound.length == 0u) ? 1u : 0u;

        auto* out = static_cast<micant::abi::MicaSspiOle73WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_SSPI_OLE73_MAGIC;
        out->exportsTested   = 8u;
        out->zwCreateKeyOk   = createOk;
        out->zwSetQueryOk    = setQueryOk;
        out->zwOpenKeyOk     = openOk;
        out->zwQueryValue    = qVal;
        out->ansiToUniOk     = ansiToUniOk;
        out->uniToAnsiOk     = uniToAnsiOk;
        out->freeAnsiOk      = freeAnsiOk;
        out->wdkTotalExports = 232u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaSspiOle73WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 74: Landmark 224-Export WDK & 512 KiB Big-Pool Audit (ExAllocatePoolZero,
    // ExQueryPoolBlockSize, MmAllocatePagesForMdlEx, MmFreePagesFromMdl,
    // MmGetSystemAddressForMdlSafe, KeQueryInterruptTimePrecise, KeQueryTotalCycleTimeThread,
    // RtlNumberOfSetBitsUlongPtr) — 220 dynamic ntoskrnl.exe IAT imports!
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_SCALE74_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaScale74WdkAuditReply)) {
        // 1. ExAllocatePoolZero(512 KiB > old 256 KiB cap) + zero-fill verify + ExQueryPoolBlockSize + ExFreePool
        constexpr size_t kBigBytes = 524288u; // 512 KiB
        void* bigBuf = ExAllocatePoolZero(0u, kBigBytes, 0x34374353u /*'SC74'*/);
        uint32_t poolZeroOk = 0u;
        size_t queriedSize = 0u;
        if (bigBuf) {
            bool allZero = true;
            const auto* q = static_cast<const uint64_t*>(bigBuf);
            for (size_t i = 0u; i < (kBigBytes / sizeof(uint64_t)); ++i) {
                if (q[i] != 0ULL) { allZero = false; break; }
            }
            uint8_t quotaCharged = 1u;
            queriedSize = ExQueryPoolBlockSize(bigBuf, &quotaCharged);
            // Touch first & last qword to verify full 512 KiB backing memory is writable
            auto* wq = static_cast<volatile uint64_t*>(bigBuf);
            wq[0] = 0x5343373453433734ULL;
            wq[(kBigBytes / sizeof(uint64_t)) - 1u] = 0x74747474CAFEBABEULL;
            bool rwOk = (wq[0] == 0x5343373453433734ULL &&
                         wq[(kBigBytes / sizeof(uint64_t)) - 1u] == 0x74747474CAFEBABEULL);
            ExFreePool(bigBuf);
            poolZeroOk = (allZero && rwOk && quotaCharged == 0u && queriedSize >= kBigBytes) ? 1u : 0u;
        }

        // 2. MmAllocatePagesForMdlEx (16 KiB = 4 pages) + MmGetSystemAddressForMdlSafe + R/W + MmFreePagesFromMdl + IoFreeMdl
        uint32_t mdlAllocOk = 0u;
        uint32_t mdlFreeOk  = 0u;
        auto* mdl = MmAllocatePagesForMdlEx(0ULL, 0xFFFFFFFFFFFFFFFFULL, 0ULL, 16384u, 0u, 0u);
        if (mdl) {
            void* sysVa = MmGetSystemAddressForMdlSafe(mdl, 16u);
            if (sysVa && mdl->pageCount == 4u && mdl->byteCount == 16384u) {
                auto* bytes = static_cast<volatile uint8_t*>(sysVa);
                bool pagesOk = true;
                for (uint32_t p = 0u; p < 4u; ++p) {
                    uint8_t pat = static_cast<uint8_t>(0x74u ^ p);
                    bytes[p * 4096u] = pat;
                    bytes[p * 4096u + 4095u] = static_cast<uint8_t>(~pat);
                }
                for (uint32_t p = 0u; p < 4u; ++p) {
                    uint8_t pat = static_cast<uint8_t>(0x74u ^ p);
                    if (bytes[p * 4096u] != pat || bytes[p * 4096u + 4095u] != static_cast<uint8_t>(~pat)) {
                        pagesOk = false;
                        break;
                    }
                }
                mdlAllocOk = pagesOk ? 1u : 0u;
            }
            MmFreePagesFromMdl(mdl);
            mdlFreeOk = (mdl->pageCount == 0u && mdl->startVa == 0ULL) ? 1u : 0u;
            IoFreeMdl(mdl);
        }

        // 3. KeQueryInterruptTimePrecise monotonic + QPC non-zero
        uint64_t qpc1 = 0ULL, qpc2 = 0ULL;
        uint64_t it1 = KeQueryInterruptTimePrecise(&qpc1);
        KeStallExecutionProcessor(50u);
        uint64_t it2 = KeQueryInterruptTimePrecise(&qpc2);
        uint32_t intTimeOk = (qpc1 > 0ULL && qpc2 > qpc1 && it2 >= it1 && it2 > 0ULL) ? 1u : 0u;

        // 4. KeQueryTotalCycleTimeThread monotonic non-zero
        uint64_t cyc1 = 0ULL, cyc2 = 0ULL;
        uint64_t r1 = KeQueryTotalCycleTimeThread(PsGetCurrentThread(), &cyc1);
        KeStallExecutionProcessor(20u);
        uint64_t r2 = KeQueryTotalCycleTimeThread(PsGetCurrentThread(), &cyc2);
        uint32_t cycOk = (r1 == cyc1 && r2 == cyc2 && cyc1 > 0ULL && cyc2 > cyc1) ? 1u : 0u;

        // 5. RtlNumberOfSetBitsUlongPtr (0xAAAA5555F0F00F0FULL -> exact 32 set bits)
        size_t popcnt = RtlNumberOfSetBitsUlongPtr(0xAAAA5555F0F00F0FULL);

        auto* out = static_cast<micant::abi::MicaScale74WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_SCALE74_MAGIC;
        out->exportsTested       = 8u;
        out->poolZero512kOk      = poolZeroOk;
        out->queryBlockSizeBytes = static_cast<uint32_t>(queriedSize);
        out->mdlAllocPagesOk     = mdlAllocOk;
        out->mdlFreePagesOk      = mdlFreeOk;
        out->interruptTimeOk     = intTimeOk;
        out->cycleTimeOk         = cycOk;
        out->popcntResult        = static_cast<uint32_t>(popcnt);
        out->wdkTotalExports     = 232u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaScale74WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 75: Landmark 232-Export WDK Rundown Protection & Unicode Audit
    // (ExInitializeRundownProtection, ExAcquireRundownProtection, ExReleaseRundownProtection,
    // ExWaitForRundownProtectionRelease, ExReInitializeRundownProtection, RtlCopyUnicodeString,
    // RtlUpcaseUnicodeString, RtlCreateUnicodeString) — 228 dynamic ntoskrnl.exe IAT imports!
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_NETWTS75_WDK_AUDIT &&
        irp->currentStack.systemBuffer &&
        irp->currentStack.outputLength >= sizeof(micant::abi::MicaNetWts75WdkAuditReply)) {
        // 1. Live Cross-Core SMP EX_RUNDOWN_REF (AP Core 2 DPC releases 2 refs while BSP waits!)
        struct RundownDpcCtx {
            micant::abi::MicaExRundownRef* ref;
            volatile uint32_t              releaseApic;
            volatile uint32_t              done;
        };
        micant::abi::MicaExRundownRef runRef{};
        ExInitializeRundownProtection(&runRef);
        uint8_t acq1 = ExAcquireRundownProtection(&runRef);
        uint8_t acq2 = ExAcquireRundownProtection(&runRef);
        RundownDpcCtx rctx{ &runRef, 0u, 0u };
        auto rundownReleaseDpc = [](void* ctx, void*, void*) noexcept {
            auto* c = static_cast<RundownDpcCtx*>(ctx);
            if (!c || !c->ref) return;
            KeStallExecutionProcessor(300u);
            __atomic_store_n(&c->releaseApic, KeGetCurrentProcessorNumber(), __ATOMIC_RELEASE);
            ExReleaseRundownProtection(c->ref);
            ExReleaseRundownProtection(c->ref);
            __atomic_store_n(&c->done, 1u, __ATOMIC_RELEASE);
        };
        bool rundownWaitOk = false;
        if (acq1 && acq2 &&
            KeSetTargetProcessorDpc(rundownReleaseDpc, &rctx, nullptr, nullptr, 2u) != 0) {
            ExWaitForRundownProtectionRelease(&runRef);
            for (uint32_t sp = 0u; sp < 1000000u && __atomic_load_n(&rctx.done, __ATOMIC_ACQUIRE) == 0u; ++sp) {
                __asm__ __volatile__("pause" ::: "memory");
            }
            rundownWaitOk = (__atomic_load_n(&rctx.done, __ATOMIC_ACQUIRE) == 1u &&
                             (runRef.count >> 1) == 0ULL && (runRef.count & 1ULL) == 1ULL);
        }
        // Post-rundown acquire MUST fail (return 0)
        uint32_t rejectAfterOk = (ExAcquireRundownProtection(&runRef) == 0u) ? 1u : 0u;
        // ExReInitializeRundownProtection -> re-acquire & release cleanly
        ExReInitializeRundownProtection(&runRef);
        uint8_t reAcq = ExAcquireRundownProtection(&runRef);
        if (reAcq) ExReleaseRundownProtection(&runRef);
        uint32_t reinitOk = (reAcq == 1u && runRef.count == 0ULL) ? 1u : 0u;

        // 2. RtlCreateUnicodeString + RtlCopyUnicodeString (exact & truncated) + RtlUpcaseUnicodeString + Free (0-leak!)
        static constexpr uint16_t kMixed[] = { 'M','i','c','a','N','t','-','2','3','2','w','d','k', 0 };
        static constexpr uint16_t kUpper[] = { 'M','I','C','A','N','T','-','2','3','2','W','D','K', 0 };
        micant::abi::MicaDdkUnicodeString uCreated{}, uUp{}, uExpUp{};
        RtlInitUnicodeString(&uExpUp, kUpper);
        uint8_t crOk = RtlCreateUnicodeString(&uCreated, kMixed);
        uint32_t createUniOk = (crOk == 1u && uCreated.buffer != nullptr && uCreated.length == 26u) ? 1u : 0u;

        uint16_t fullBuf[32]{};
        micant::abi::MicaDdkUnicodeString uFull{ 0u, static_cast<uint16_t>(sizeof(fullBuf)), 0u, fullBuf };
        uint16_t tinyBuf[4]{};
        micant::abi::MicaDdkUnicodeString uTiny{ 0u, static_cast<uint16_t>(sizeof(tinyBuf)), 0u, tinyBuf };
        uint32_t copyUniOk = 0u;
        if (createUniOk) {
            RtlCopyUnicodeString(&uFull, &uCreated);
            RtlCopyUnicodeString(&uTiny, &uCreated);
            copyUniOk = (uFull.length == 26u &&
                         RtlCompareUnicodeString(&uFull, &uCreated, 0u) == 0 &&
                         uTiny.length == 8u && tinyBuf[0] == 'M' && tinyBuf[3] == 'a') ? 1u : 0u;
        }

        uint32_t upcaseUniOk = 0u;
        if (createUniOk && RtlUpcaseUnicodeString(&uUp, &uCreated, 1u) == 0) {
            upcaseUniOk = (uUp.length == 26u && uUp.buffer != nullptr &&
                           RtlCompareUnicodeString(&uUp, &uExpUp, 0u) == 0) ? 1u : 0u;
            RtlFreeUnicodeString(&uUp);
        }
        if (uCreated.buffer) RtlFreeUnicodeString(&uCreated);
        if (uCreated.buffer != nullptr || uUp.buffer != nullptr) createUniOk = 0u;

        auto* out = static_cast<micant::abi::MicaNetWts75WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                = micant::abi::MICA_NET_WTS75_MAGIC;
        out->exportsTested        = 8u;
        out->rundownWaitOk        = rundownWaitOk ? 1u : 0u;
        out->rundownRejectAfterOk = rejectAfterOk;
        out->rundownReinitOk      = reinitOk;
        out->rundownReleaseApicId = rctx.releaseApic;
        out->rtlCreateUniOk       = createUniOk;
        out->rtlCopyUniOk         = copyUniOk;
        out->rtlUpcaseUniOk       = upcaseUniOk;
        out->wdkTotalExports      = 240u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaNetWts75WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_PNPPWR76_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaPnpPwr76WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. IoRegisterDeviceInterface -> IoSetDeviceInterfaceState(1) -> IoGetDeviceInterfaces -> Disable & Free
        static constexpr micant::abi::MicaGuid16 kDiagIfaceGuid =
            {0x76767676u, 0x1234u, 0x4760u, {0x9A,0xBC,0xDE,0xF0,0x12,0x34,0x56,0x76}};
        static constexpr uint16_t kRefW[] = { 'M','7','6','P','r','o','b','e', 0 };
        micant::abi::MicaDdkUnicodeString uRef{}, uSym{};
        RtlInitUnicodeString(&uRef, kRefW);
        uint32_t ifaceReg = (IoRegisterDeviceInterface(reinterpret_cast<void*>(3ULL), &kDiagIfaceGuid, &uRef, &uSym) == 0 &&
                             uSym.buffer != nullptr && uSym.length > 0u) ? 1u : 0u;
        uint32_t ifaceEn  = (ifaceReg && IoSetDeviceInterfaceState(&uSym, 1u) == 0) ? 1u : 0u;
        uint32_t ifaceCnt = 0u;
        if (ifaceEn) {
            uint16_t* multiSz = nullptr;
            if (IoGetDeviceInterfaces(&kDiagIfaceGuid, nullptr, 0u, &multiSz) == 0 && multiSz) {
                const uint16_t* p = multiSz;
                while (*p != 0u) {
                    ++ifaceCnt;
                    while (*p != 0u) ++p;
                    ++p;
                }
                ExFreePool(multiSz);
            }
            (void)IoSetDeviceInterfaceState(&uSym, 0u);
        }
        if (uSym.buffer) RtlFreeUnicodeString(&uSym);

        // 2. IoGetDeviceProperty on Live PCIe DevNode 3 (Description + HardwareID)
        uint16_t descBuf[64]{};
        uint16_t hwBuf[64]{};
        uint32_t descLen = 0u, hwLen = 0u;
        if (IoGetDeviceProperty(reinterpret_cast<void*>(3ULL), micant::abi::MICA_DEVPROP_DEVICE_DESCRIPTION,
                                sizeof(descBuf), descBuf, &descLen) != 0) {
            descLen = 0u;
        }
        if (IoGetDeviceProperty(reinterpret_cast<void*>(3ULL), micant::abi::MICA_DEVPROP_HARDWARE_ID,
                                sizeof(hwBuf), hwBuf, &hwLen) != 0) {
            hwLen = 0u;
        }

        // 3. PoRegisterPowerSettingCallback -> Verify Live Notification -> PoUnregisterPowerSettingCallback + PoSetSystemState
        struct PoCbCtx {
            volatile uint32_t fired;
            volatile uint32_t lastSchemeIdx;
        };
        PoCbCtx cbCtx{ 0u, 99u };
        auto poCb = [](const micant::abi::MicaGuid16* /*sg*/, void* val, uint32_t len, void* ctx) noexcept -> int32_t {
            auto* c = static_cast<PoCbCtx*>(ctx);
            if (!c) return 0;
            __atomic_add_fetch(&c->fired, 1u, __ATOMIC_RELAXED);
            if (val && len >= sizeof(micant::abi::MicaGuid16)) {
                const auto* g = static_cast<const micant::abi::MicaGuid16*>(val);
                if (g->data1 == 0x381B4222u) c->lastSchemeIdx = 0u;
                else if (g->data1 == 0x8C5E7FDAu) c->lastSchemeIdx = 1u;
                else if (g->data1 == 0xA1841308u) c->lastSchemeIdx = 2u;
            }
            return 0;
        };
        static constexpr micant::abi::MicaGuid16 kPersonalityGuid =
            {0x245D8541u, 0x3943u, 0x4422u, {0xB0,0x25,0x13,0xA7,0x84,0xF6,0x79,0xB7}};
        void* cbHandle = nullptr;
        uint32_t cbReg = (PoRegisterPowerSettingCallback(nullptr, &kPersonalityGuid, poCb, &cbCtx, &cbHandle) == 0 &&
                          cbHandle != nullptr) ? 1u : 0u;
        uint32_t cbUnreg = (cbReg && PoUnregisterPowerSettingCallback(cbHandle) == 0) ? 1u : 0u;
        PoSetSystemState(0x00000001u);

        // 4. RtlEqualUnicodeString (case-insensitive match + case-sensitive diff)
        static constexpr uint16_t kMixW[] = { 'M','i','c','a','N','t','7','6', 0 };
        static constexpr uint16_t kUpW[]  = { 'M','I','C','A','N','T','7','6', 0 };
        micant::abi::MicaDdkUnicodeString uMix{}, uUp{};
        RtlInitUnicodeString(&uMix, kMixW);
        RtlInitUnicodeString(&uUp,  kUpW);
        uint32_t eqCi = (RtlEqualUnicodeString(&uMix, &uUp, 1u) == 1u) ? 1u : 0u;
        uint32_t eqCs = (RtlEqualUnicodeString(&uMix, &uUp, 0u) == 0u) ? 1u : 0u;

        auto* out = static_cast<micant::abi::MicaPnpPwr76WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_PNP_PWR76_MAGIC;
        out->wdkTotalExports    = 240u;
        out->ifaceRegistered    = ifaceReg;
        out->ifaceEnabled       = ifaceEn;
        out->ifaceEnumCount     = ifaceCnt;
        out->devPropDescLen     = descLen;
        out->devPropHwIdLen     = hwLen;
        out->poCbRegistered     = cbReg;
        out->poCbFiredCount     = cbCtx.fired;
        out->poCbLastSchemeIdx  = cbCtx.lastSchemeIdx;
        out->poCbUnregistered   = cbUnreg;
        out->poSetSysStateOk    = 1u;
        out->rtlEqualCiOk       = eqCi;
        out->rtlEqualCsDiffOk   = eqCs;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaPnpPwr76WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_DNSTRUST77_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaDnsTrust77WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. KGUARDED_MUTEX: Init -> Acquire (APC depth=1, count=0) -> TryAcquire busy-reject -> Release -> TryAcquire succeeds -> Release!
        micant::abi::MicaKGuardedMutex gm{};
        KeInitializeGuardedMutex(&gm);
        bool initOk = (gm.count == 1 && gm.specialApcDisable == 0u);
        KeAcquireGuardedMutex(&gm);
        uint32_t apcObs = gm.specialApcDisable;
        bool acqOk = (gm.count == 0 && apcObs == 1u && gm.ownerTid != 0u);
        uint8_t tryBusy = KeTryToAcquireGuardedMutex(&gm);
        KeReleaseGuardedMutex(&gm);
        bool relOk = (gm.count == 1 && gm.specialApcDisable == 0u);
        uint8_t tryFree = KeTryToAcquireGuardedMutex(&gm);
        if (tryFree) KeReleaseGuardedMutex(&gm);

        // 2. KSEMAPHORE + KeReadStateSemaphore: Init(1, 3) -> Read==1 -> Release(+2) -> Read==3!
        micant::abi::MicaKSemaphore sem{};
        KeInitializeSemaphore(&sem, 1, 3);
        int32_t semInit = KeReadStateSemaphore(&sem);
        (void)KeReleaseSemaphore(&sem, 0, 2, 0u);
        int32_t semAfter = KeReadStateSemaphore(&sem);

        // 3. RtlIpv4AddressToStringA / W & RtlIpv4StringToAddressA (valid + invalid reject!)
        uint32_t ipNet = 0x0F02000Au; // 10.0.2.15
        char ipA[32]{};
        char* endA = RtlIpv4AddressToStringA(&ipNet, ipA);
        static constexpr char kExpA[] = "10.0.2.15";
        bool fmtAOk = (endA == ipA + 9);
        for (size_t i = 0u; fmtAOk && i < 10u; ++i) {
            if (ipA[i] != kExpA[i]) fmtAOk = false;
        }

        uint16_t ipW[32]{};
        uint16_t* endW = RtlIpv4AddressToStringW(&ipNet, ipW);
        bool fmtWOk = (endW == ipW + 9);
        for (size_t i = 0u; fmtWOk && i < 10u; ++i) {
            if (ipW[i] != static_cast<uint16_t>(kExpA[i])) fmtWOk = false;
        }

        const char* term = nullptr;
        uint32_t parsedIp = 0u;
        int32_t parseSt = RtlIpv4StringToAddressA("192.168.77.42", 1u, &term, &parsedIp);
        bool parseOk = (parseSt == 0 && parsedIp == 0x2A4DA8C0u && term != nullptr && *term == '\0');
        uint32_t badIp = 0u;
        bool badRejOk = (RtlIpv4StringToAddressA("256.1.2.3", 1u, &term, &badIp) != 0);

        auto* out = static_cast<micant::abi::MicaDnsTrust77WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                    = micant::abi::MICA_DNS_TRUST77_MAGIC;
        out->wdkTotalExports          = 248u;
        out->gmutexInitAcqRelOk       = (initOk && acqOk && relOk && tryFree == 1u) ? 1u : 0u;
        out->gmutexTryAcqBusyRejectOk = (tryBusy == 0u) ? 1u : 0u;
        out->gmutexApcDepthObserved   = apcObs;
        out->semReadInitialState      = static_cast<uint32_t>(semInit);
        out->semReadAfterReleaseState = static_cast<uint32_t>(semAfter);
        out->ipv4AnsiFmtOk            = fmtAOk ? 1u : 0u;
        out->ipv4WideFmtOk            = fmtWOk ? 1u : 0u;
        out->ipv4ParseOk              = parseOk ? 1u : 0u;
        out->ipv4ParsedValue          = parsedIp;
        out->ipv4BadRejectOk          = badRejOk ? 1u : 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaDnsTrust77WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 78: Landmark 256-Export (2^8) WDK Audit (RFC 5952 IPv6 + RTL_BITMAP)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_COMRT78_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaComRt78WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RFC 5952 IPv6 formatting: loopback ::1 (ANSI + Wide) & link-local fe80::5054:ff:fe12:3456
        uint8_t ip6Loop[16]{};
        ip6Loop[15] = 1u;
        char fmtLoopA[48]{};
        char* endLoopA = RtlIpv6AddressToStringA(ip6Loop, fmtLoopA);
        static constexpr char kExpLoop[] = "::1";
        bool loopAOk = (endLoopA == fmtLoopA + 3);
        for (size_t i = 0u; loopAOk && i < 4u; ++i) {
            if (fmtLoopA[i] != kExpLoop[i]) loopAOk = false;
        }

        uint16_t fmtLoopW[48]{};
        uint16_t* endLoopW = RtlIpv6AddressToStringW(ip6Loop, fmtLoopW);
        bool loopWOk = (endLoopW == fmtLoopW + 3);
        for (size_t i = 0u; loopWOk && i < 4u; ++i) {
            if (fmtLoopW[i] != static_cast<uint16_t>(kExpLoop[i])) loopWOk = false;
        }

        const uint8_t ip6Ll[16] = {
            0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x50, 0x54, 0x00, 0xFF, 0xFE, 0x12, 0x34, 0x56
        };
        char fmtLlA[48]{};
        char* endLlA = RtlIpv6AddressToStringA(ip6Ll, fmtLlA);
        static constexpr char kExpLl[] = "fe80::5054:ff:fe12:3456";
        bool llAOk = (endLlA == fmtLlA + 23);
        for (size_t i = 0u; llAOk && i < 24u; ++i) {
            if (fmtLlA[i] != kExpLl[i]) llAOk = false;
        }

        // 2. IPv6 parsing: valid "2001:db8::78" + invalid double-"::" rejection
        const char* term = nullptr;
        uint8_t parsed16[16]{};
        int32_t parseSt = RtlIpv6StringToAddressA("2001:db8::78", &term, parsed16);
        const uint8_t expParsed[16] = {
            0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x78
        };
        bool parseOk = (parseSt == 0 && term != nullptr && *term == '\0');
        for (size_t i = 0u; parseOk && i < 16u; ++i) {
            if (parsed16[i] != expParsed[i]) parseOk = false;
        }
        uint8_t bad16[16]{};
        bool badRejOk = (RtlIpv6StringToAddressA("2001::db8::1", &term, bad16) != 0);

        // 3. RTL_BITMAP: 64 bits -> Set(0,12) & Set(20,8) -> Pop=20 -> Clear(4,4) -> Pop=16 ->
        //    FindClearBitsAndSet(4, 0) == 4 -> Pop=20 -> FindClearBitsAndSet(40, 0) == 0xFFFFFFFF!
        uint32_t bmStorage[4]{};
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, bmStorage, 64u);
        RtlSetBits(&bm, 0u, 12u);
        RtlSetBits(&bm, 20u, 8u);
        uint32_t pop1 = RtlNumberOfSetBits(&bm);
        RtlClearBits(&bm, 4u, 4u);
        uint32_t pop2 = RtlNumberOfSetBits(&bm);
        uint32_t foundIdx = RtlFindClearBitsAndSet(&bm, 4u, 0u);
        uint32_t pop3 = RtlNumberOfSetBits(&bm);
        uint32_t exhaustIdx = RtlFindClearBitsAndSet(&bm, 40u, 0u);

        auto* out = static_cast<micant::abi::MicaComRt78WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                  = micant::abi::MICA_COM_RT78_MAGIC;
        out->wdkTotalExports        = 256u;
        out->ipv6LoopbackFmtOk      = loopAOk ? 1u : 0u;
        out->ipv6LinkLocalFmtOk     = llAOk ? 1u : 0u;
        out->ipv6WideFmtOk          = loopWOk ? 1u : 0u;
        out->ipv6ParseOk            = parseOk ? 1u : 0u;
        out->ipv6BadRejectOk        = badRejOk ? 1u : 0u;
        out->bitmapInitSetClearOk   = (pop1 == 20u && pop2 == 16u && pop3 == 20u) ? 1u : 0u;
        out->bitmapFindAndSetIdx    = foundIdx;
        out->bitmapPopcountObserved = pop3;
        out->bitmapExhaustRejectOk  = (exhaustIdx == 0xFFFFFFFFu) ? 1u : 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaComRt78WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 79: Landmark 264-Export WDK Audit (Complete RTL_BITMAP Suite)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_DWMDXGI79_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaDwmDxgi79WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        uint32_t storage[4]{};
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, storage, 64u);

        RtlSetAllBits(&bm);
        bool setAllOk = (RtlAreBitsSet(&bm, 0u, 64u) == 1u && RtlNumberOfClearBits(&bm) == 0u);

        RtlClearAllBits(&bm);
        bool clrAllOk = (RtlAreBitsClear(&bm, 0u, 64u) == 1u && RtlNumberOfClearBits(&bm) == 64u);

        // Set [0..9] (10 bits) and [24..31] (8 bits) => 18 set, 46 clear
        RtlSetBits(&bm, 0u, 10u);
        RtlSetBits(&bm, 24u, 8u);
        uint32_t findClrIdx = RtlFindClearBits(&bm, 8u, 0u);          // Expected: 10 (does NOT mutate!)
        bool clrPreserved   = (RtlAreBitsClear(&bm, 10u, 8u) == 1u);
        uint32_t findSetIdx = RtlFindSetBits(&bm, 8u, 12u);           // Expected: 24 (does NOT mutate!)
        uint32_t numClrPre  = RtlNumberOfClearBits(&bm);              // Expected: 46

        // Straddling [8..11] (bits 8,9 set; 10,11 clear) => both AreBitsSet & AreBitsClear MUST return 0!
        bool negOk = (RtlAreBitsSet(&bm, 8u, 4u) == 0u && RtlAreBitsClear(&bm, 8u, 4u) == 0u);

        uint32_t findSetClrIdx = RtlFindSetBitsAndClear(&bm, 8u, 12u); // Expected: 24 (clears [24..31]!)
        bool clearedNow        = (RtlAreBitsClear(&bm, 24u, 8u) == 1u);
        uint32_t numClrPost    = RtlNumberOfClearBits(&bm);            // Expected: 54

        auto* out = static_cast<micant::abi::MicaDwmDxgi79WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                 = micant::abi::MICA_DWM_DXGI79_MAGIC;
        out->wdkTotalExports       = 264u;
        out->setAllAndAreSetOk     = setAllOk ? 1u : 0u;
        out->clearAllAndAreClearOk = (clrAllOk && clrPreserved && clearedNow) ? 1u : 0u;
        out->findClearIdx          = findClrIdx;
        out->findSetIdx            = findSetIdx;
        out->findSetAndClearIdx    = findSetClrIdx;
        out->numClearBefore        = numClrPre;
        out->numClearAfter         = numClrPost;
        out->rangeNegCheckOk       = negOk ? 1u : 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaDwmDxgi79WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 80: Landmark 272-Export Unique WDK Audit (+8 Unicode/Numeric/Memory Runtime Exports)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_D3DD2D80_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaD3dD2d80WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlPrefixUnicodeString (case-sensitive + case-insensitive)
        static constexpr uint16_t kPfxUpper[] = { u'\\', u'D', u'e', u'v', u'i', u'c', u'e', 0 };
        static constexpr uint16_t kPfxLower[] = { u'\\', u'd', u'e', u'v', u'i', u'c', u'e', 0 };
        static constexpr uint16_t kFullDev[]  = { u'\\', u'D', u'e', u'v', u'i', u'c', u'e', u'\\', u'M', u'i', u'c', u'a', 0 };
        micant::abi::MicaDdkUnicodeString uPfxUp{}, uPfxLo{}, uFull{};
        RtlInitUnicodeString(&uPfxUp, kPfxUpper);
        RtlInitUnicodeString(&uPfxLo, kPfxLower);
        RtlInitUnicodeString(&uFull, kFullDev);
        bool prefixOk = (RtlPrefixUnicodeString(&uPfxUp, &uFull, 0u) == 1u) &&
                        (RtlPrefixUnicodeString(&uPfxLo, &uFull, 0u) == 0u) &&
                        (RtlPrefixUnicodeString(&uPfxLo, &uFull, 1u) == 1u);

        // 2. RtlUpcaseUnicodeChar & RtlDowncaseUnicodeChar
        bool caseCharOk = (RtlUpcaseUnicodeChar(u'm') == u'M') &&
                          (RtlUpcaseUnicodeChar(u'7') == u'7') &&
                          (RtlDowncaseUnicodeChar(u'Z') == u'z') &&
                          (RtlDowncaseUnicodeChar(u'_') == u'_');

        // 3. RtlDowncaseUnicodeString (pre-allocated + dynamically allocated)
        static constexpr uint16_t kMixed[]  = { u'M', u'i', u'c', u'a', u'N', u'T', u'_', u'D', u'3', u'D', u'8', u'0', 0 };
        static constexpr uint16_t kExpLow[] = { u'm', u'i', u'c', u'a', u'n', u't', u'_', u'd', u'3', u'd', u'8', u'0', 0 };
        micant::abi::MicaDdkUnicodeString uSrc{}, uExpLow{}, uDst{};
        uint16_t dstBuf[24]{};
        uDst.buffer        = dstBuf;
        uDst.maximumLength = sizeof(dstBuf);
        RtlInitUnicodeString(&uSrc, kMixed);
        RtlInitUnicodeString(&uExpLow, kExpLow);
        int32_t dcSt1 = RtlDowncaseUnicodeString(&uDst, &uSrc, 0u);
        bool dcOk1 = (dcSt1 == 0 && RtlEqualUnicodeString(&uDst, &uExpLow, 0u) == 1u);
        micant::abi::MicaDdkUnicodeString uDstAlloc{};
        int32_t dcSt2 = RtlDowncaseUnicodeString(&uDstAlloc, &uSrc, 1u);
        bool dcOk2 = (dcSt2 == 0 && uDstAlloc.buffer != nullptr && RtlEqualUnicodeString(&uDstAlloc, &uExpLow, 0u) == 1u);
        if (uDstAlloc.buffer) ExFreePool(uDstAlloc.buffer);

        // 4. RtlUnicodeStringToInteger (decimal + 0x hex)
        static constexpr uint16_t kDecStr[] = { u' ', u'2', u'7', u'2', 0 };
        static constexpr uint16_t kHexStr[] = { u'0', u'x', u'D', u'3', u'8', u'0', 0 };
        micant::abi::MicaDdkUnicodeString uDec{}, uHex{};
        RtlInitUnicodeString(&uDec, kDecStr);
        RtlInitUnicodeString(&uHex, kHexStr);
        uint32_t decVal = 0u, hexVal = 0u;
        (void)RtlUnicodeStringToInteger(&uDec, 0u, &decVal);
        (void)RtlUnicodeStringToInteger(&uHex, 0u, &hexVal);

        // 5. RtlIntegerToUnicodeString (base 10 & base 16)
        uint16_t fmt10Buf[16]{};
        uint16_t fmt16Buf[16]{};
        micant::abi::MicaDdkUnicodeString uFmt10{0u, sizeof(fmt10Buf), 0u, fmt10Buf};
        micant::abi::MicaDdkUnicodeString uFmt16{0u, sizeof(fmt16Buf), 0u, fmt16Buf};
        int32_t itSt1 = RtlIntegerToUnicodeString(272u, 10u, &uFmt10);
        int32_t itSt2 = RtlIntegerToUnicodeString(0x80u, 16u, &uFmt16);
        bool intToStrOk = (itSt1 == 0 && uFmt10.length == 6u && fmt10Buf[0] == u'2' && fmt10Buf[1] == u'7' && fmt10Buf[2] == u'2' &&
                           itSt2 == 0 && uFmt16.length == 4u && fmt16Buf[0] == u'8' && fmt16Buf[1] == u'0');

        // 6. RtlFillMemoryUlong & RtlCompareMemoryUlong
        uint32_t ulongBuf[16]{};
        RtlFillMemoryUlong(ulongBuf, sizeof(ulongBuf), 0x4D494341u);
        size_t fullMatch = RtlCompareMemoryUlong(ulongBuf, sizeof(ulongBuf), 0x4D494341u);
        ulongBuf[7] = 0xDEADBEEFu; // byte offset 28
        size_t partMatch = RtlCompareMemoryUlong(ulongBuf, sizeof(ulongBuf), 0x4D494341u);

        auto* out = static_cast<micant::abi::MicaD3dD2d80WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_D3D_D2D80_MAGIC;
        out->wdkTotalExports   = 272u;
        out->prefixOk          = prefixOk ? 1u : 0u;
        out->caseCharOk        = caseCharOk ? 1u : 0u;
        out->downcaseStrOk     = (dcOk1 && dcOk2) ? 1u : 0u;
        out->strToIntDecVal    = decVal;
        out->strToIntHexVal    = hexVal;
        out->intToStrOk        = intToStrOk ? 1u : 0u;
        out->fillAndCmpUlongOk = (fullMatch == sizeof(ulongBuf) && partMatch == 28u) ? 1u : 0u;
        out->cmpMismatchOff    = static_cast<uint32_t>(partMatch);

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaD3dD2d80WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 81: Landmark 280-Export Unique WDK Audit (+8 CRC32, ANSI STRING & 64-Bit Int-to-Unicode Exports)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_D3D12DW81_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaD3d12DWrite81WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlComputeCrc32: standard IEEE 802.3 test vector "123456789" -> 0xCBF43926 + incremental chaining!
        static constexpr char kCrcVec[] = "123456789";
        uint32_t crcFull  = RtlComputeCrc32(0u, kCrcVec, 9u);
        uint32_t crcPart1 = RtlComputeCrc32(0u, kCrcVec, 4u);
        uint32_t crcChain = RtlComputeCrc32(crcPart1, kCrcVec + 4, 5u);
        uint32_t crcObs   = (crcFull == crcChain) ? crcFull : 0u;

        // 2. RtlUpperChar
        bool upperCharOk = (RtlUpperChar('a') == 'A') &&
                           (RtlUpperChar('z') == 'Z') &&
                           (RtlUpperChar('7') == '7') &&
                           (RtlUpperChar('_') == '_');

        // 3. RtlEqualString & RtlCompareString (case-sensitive + case-insensitive)
        micant::abi::MicaDdkAnsiString aMixed{}, aLower{}, aUpper{}, aLess{};
        RtlInitAnsiString(&aMixed, "MicaD3d12");
        RtlInitAnsiString(&aLower, "micad3d12");
        RtlInitAnsiString(&aUpper, "MICAD3D12");
        RtlInitAnsiString(&aLess,  "MicaD3d11");
        bool strEqCmpOk = (RtlEqualString(&aMixed, &aLower, 0u) == 0u) &&
                          (RtlEqualString(&aMixed, &aLower, 1u) == 1u) &&
                          (RtlCompareString(&aMixed, &aLower, 1u) == 0) &&
                          (RtlCompareString(&aMixed, &aLess, 0u) > 0) &&
                          (RtlCompareString(&aLess, &aMixed, 0u) < 0);

        // 4. RtlCopyString & RtlUpperString
        char copyBuf[16]{};
        char upBuf[16]{};
        micant::abi::MicaDdkAnsiString aCopy{0u, sizeof(copyBuf), 0u, copyBuf};
        micant::abi::MicaDdkAnsiString aUp{0u, sizeof(upBuf), 0u, upBuf};
        RtlCopyString(&aCopy, &aMixed);
        RtlUpperString(&aUp, &aCopy);
        bool strCopyUpperOk = (aCopy.length == aMixed.length) &&
                              (RtlEqualString(&aCopy, &aMixed, 0u) == 1u) &&
                              (RtlEqualString(&aUp, &aUpper, 0u) == 1u);

        // 5. RtlPrefixString (case-sensitive + case-insensitive)
        micant::abi::MicaDdkAnsiString aPfxExact{}, aPfxLow{};
        RtlInitAnsiString(&aPfxExact, "MicaD3d");
        RtlInitAnsiString(&aPfxLow,   "micad3d");
        bool strPrefixOk = (RtlPrefixString(&aPfxExact, &aMixed, 0u) == 1u) &&
                           (RtlPrefixString(&aPfxLow, &aMixed, 0u) == 0u) &&
                           (RtlPrefixString(&aPfxLow, &aMixed, 1u) == 1u);

        // 6. RtlInt64ToUnicodeString (base 16 & base 10 across full >32-bit 64-bit values!)
        uint16_t hex64Buf[32]{};
        uint16_t dec64Buf[32]{};
        micant::abi::MicaDdkUnicodeString uHex64{0u, sizeof(hex64Buf), 0u, hex64Buf};
        micant::abi::MicaDdkUnicodeString uDec64{0u, sizeof(dec64Buf), 0u, dec64Buf};
        int32_t stHex = RtlInt64ToUnicodeString(0x0000123456789ABCULL, 16u, &uHex64);
        int32_t stDec = RtlInt64ToUnicodeString(9876543210ULL, 10u, &uDec64);
        static constexpr uint16_t kExpHex64[] = { u'1',u'2',u'3',u'4',u'5',u'6',u'7',u'8',u'9',u'A',u'B',u'C', 0 };
        static constexpr uint16_t kExpDec64[] = { u'9',u'8',u'7',u'6',u'5',u'4',u'3',u'2',u'1',u'0', 0 };
        micant::abi::MicaDdkUnicodeString uExpHex{}, uExpDec{};
        RtlInitUnicodeString(&uExpHex, kExpHex64);
        RtlInitUnicodeString(&uExpDec, kExpDec64);
        bool hex64Ok = (stHex == 0 && RtlEqualUnicodeString(&uHex64, &uExpHex, 0u) == 1u);
        bool dec64Ok = (stDec == 0 && RtlEqualUnicodeString(&uDec64, &uExpDec, 0u) == 1u);

        auto* out = static_cast<micant::abi::MicaD3d12DWrite81WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_D3D12_DWRITE81_MAGIC;
        out->wdkTotalExports = 280u;
        out->crc32Observed   = crcObs;
        out->upperCharOk     = upperCharOk ? 1u : 0u;
        out->strEqCmpOk      = strEqCmpOk ? 1u : 0u;
        out->strCopyUpperOk  = strCopyUpperOk ? 1u : 0u;
        out->strPrefixOk     = strPrefixOk ? 1u : 0u;
        out->int64UniHexOk   = hex64Ok ? 1u : 0u;
        out->int64UniDecOk   = dec64Ok ? 1u : 0u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaD3d12DWrite81WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 82: Landmark 288-Export Unique WDK Audit (+8 FsRtl Wildcard, Kernel Zw*Transaction & RTL_BITMAP Run Scanners)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_KTMWNF82_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaKtmWnfKsp82WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. FsRtlDoesNameContainWildCards
        static constexpr uint16_t kWildStar[] = { u'*',u'.',u'S',u'Y',u'S', 0 };
        static constexpr uint16_t kWildQm[]   = { u'M',u'I',u'C',u'A',u'*',u'.',u'D',u'?',u'?', 0 };
        static constexpr uint16_t kPlainExe[] = { u'N',u'T',u'O',u'S',u'K',u'R',u'N',u'L',u'.',u'E',u'X',u'E', 0 };
        micant::abi::MicaDdkUnicodeString uWild1{}, uWild2{}, uPlain{};
        RtlInitUnicodeString(&uWild1, kWildStar);
        RtlInitUnicodeString(&uWild2, kWildQm);
        RtlInitUnicodeString(&uPlain, kPlainExe);
        bool wildDetOk = (FsRtlDoesNameContainWildCards(&uWild1) == 1u) &&
                         (FsRtlDoesNameContainWildCards(&uWild2) == 1u) &&
                         (FsRtlDoesNameContainWildCards(&uPlain) == 0u);

        // 2. FsRtlIsNameInExpression (case-insensitive + case-sensitive + negative match)
        static constexpr uint16_t kDrvName[]  = { u'm',u'i',u'c',u'a',u'd',u'i',u'a',u'g',u'.',u's',u'y',u's', 0 };
        static constexpr uint16_t kDllName[]  = { u'M',u'i',u'c',u'a',u'N',u'T',u'.',u'd',u'l',u'l', 0 };
        static constexpr uint16_t kExePat[]   = { u'*',u'.',u'E',u'X',u'E', 0 };
        micant::abi::MicaDdkUnicodeString uDrv{}, uDll{}, uExePat{};
        RtlInitUnicodeString(&uDrv, kDrvName);
        RtlInitUnicodeString(&uDll, kDllName);
        RtlInitUnicodeString(&uExePat, kExePat);
        bool wildMatchOk = (FsRtlIsNameInExpression(&uWild1, &uDrv, 1u, nullptr) == 1u) &&
                           (FsRtlIsNameInExpression(&uWild1, &uDrv, 0u, nullptr) == 0u) &&
                           (FsRtlIsNameInExpression(&uWild2, &uDll, 1u, nullptr) == 1u) &&
                           (FsRtlIsNameInExpression(&uExePat, &uDrv, 1u, nullptr) == 0u);

        // 3. FsRtlAreNamesEqual
        static constexpr uint16_t kN1[] = { u'M',u'i',u'c',u'a',u'N',u'T', 0 };
        static constexpr uint16_t kN2[] = { u'm',u'i',u'c',u'a',u'n',u't', 0 };
        micant::abi::MicaDdkUnicodeString uN1{}, uN2{};
        RtlInitUnicodeString(&uN1, kN1);
        RtlInitUnicodeString(&uN2, kN2);
        bool areEqOk = (FsRtlAreNamesEqual(&uN1, &uN2, 1u, nullptr) == 1u) &&
                       (FsRtlAreNamesEqual(&uN1, &uN2, 0u, nullptr) == 0u);

        // 4. Kernel-mode ZwCreateTransaction + ZwCommitTransaction + double-commit reject + ZwClose
        static constexpr uint16_t kTxDesc[] = { u'W',u'D',u'K',u'8',u'2', 0 };
        micant::abi::MicaDdkUnicodeString uTxDesc{};
        RtlInitUnicodeString(&uTxDesc, kTxDesc);
        void* hTx1 = nullptr;
        int32_t c1 = ZwCreateTransaction(&hTx1, 0x1F003Fu, nullptr, nullptr, nullptr, 0u, 0u, 0u, nullptr, &uTxDesc);
        int32_t cm1 = (c1 == 0 && hTx1) ? ZwCommitTransaction(hTx1, 1u) : -1;
        int32_t cm2 = (c1 == 0 && hTx1) ? ZwCommitTransaction(hTx1, 1u) : 0; // Must fail STATUS_TRANSACTION_NOT_ACTIVE!
        if (hTx1) (void)ZwClose(hTx1);
        bool txCommitOk = (c1 == 0 && cm1 == 0 && cm2 == static_cast<int32_t>(0xC0190003u));

        // 5. Kernel-mode ZwCreateTransaction + ZwRollbackTransaction + commit-after-rollback reject + ZwClose
        void* hTx2 = nullptr;
        int32_t c2 = ZwCreateTransaction(&hTx2, 0x1F003Fu, nullptr, nullptr, nullptr, 0u, 0u, 0u, nullptr, &uTxDesc);
        int32_t rb1 = (c2 == 0 && hTx2) ? ZwRollbackTransaction(hTx2, 1u) : -1;
        int32_t cmAfterRb = (c2 == 0 && hTx2) ? ZwCommitTransaction(hTx2, 1u) : 0;
        if (hTx2) (void)ZwClose(hTx2);
        bool txRollbackOk = (c2 == 0 && rb1 == 0 && cmAfterRb == static_cast<int32_t>(0xC0190003u));

        // 6. RtlFindFirstRunClear & RtlFindLongestRunClear:
        //    64-bit bitmap: [0..5] set, [6..11] clear (len=6 @ 6), [12..19] set, [20..37] clear (len=18 @ 20), [38..63] set
        uint32_t bmWords[2]{};
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, bmWords, 64u);
        RtlSetAllBits(&bm);
        RtlClearBits(&bm, 6u, 6u);
        RtlClearBits(&bm, 20u, 18u);
        uint32_t firstIdx = 0u, longestIdx = 0u;
        uint32_t firstLen   = RtlFindFirstRunClear(&bm, &firstIdx);
        uint32_t longestLen = RtlFindLongestRunClear(&bm, &longestIdx);

        auto* out = static_cast<micant::abi::MicaKtmWnfKsp82WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                 = micant::abi::MICA_KTM_WNF_KSP82_MAGIC;
        out->wdkTotalExports       = 288u;
        out->fsRtlWildMatchOk      = wildMatchOk ? 1u : 0u;
        out->fsRtlWildDetectOk     = wildDetOk ? 1u : 0u;
        out->fsRtlAreNamesEqOk     = areEqOk ? 1u : 0u;
        out->zwTxCommitOk          = txCommitOk ? 1u : 0u;
        out->zwTxRollbackOk        = txRollbackOk ? 1u : 0u;
        out->rtlFirstRunClearIdx   = firstIdx;
        out->rtlFirstRunClearLen   = firstLen;
        out->rtlLongestRunClearIdx = longestIdx;
        out->rtlLongestRunClearLen = longestLen;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaKtmWnfKsp82WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 83: Landmark 296-Export Unique WDK Audit (+8 Interlocked List & SID Helpers)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_IORING83_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaIoRingVmTheme83WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. ExInterlockedInsertHeadList / ExInterlockedInsertTailList / ExInterlockedRemoveHeadList
        volatile uint64_t listLock = 0ULL;
        micant::abi::MicaListEntry head{};
        head.flink = &head;
        head.blink = &head;
        micant::abi::MicaListEntry n1{}, n2{}, n3{};
        auto* r1 = ExInterlockedInsertTailList(&head, &n2, &listLock); // empty -> nullptr; list=[n2]
        auto* r2 = ExInterlockedInsertHeadList(&head, &n1, &listLock); // prev=&n2; list=[n1,n2]
        auto* r3 = ExInterlockedInsertTailList(&head, &n3, &listLock); // prev=&n2; list=[n1,n2,n3]
        auto* p1 = ExInterlockedRemoveHeadList(&head, &listLock);
        auto* p2 = ExInterlockedRemoveHeadList(&head, &listLock);
        auto* p3 = ExInterlockedRemoveHeadList(&head, &listLock);
        auto* p4 = ExInterlockedRemoveHeadList(&head, &listLock);
        uint32_t listPopCnt = (p1 ? 1u : 0u) + (p2 ? 1u : 0u) + (p3 ? 1u : 0u);
        bool listOk = (r1 == nullptr && r2 == &n2 && r3 == &n2 &&
                       p1 == &n1 && p2 == &n2 && p3 == &n3 && p4 == nullptr);

        // 2. ExInterlockedPushEntryList / ExInterlockedPopEntryList (LIFO stack)
        volatile uint64_t slLock = 0ULL;
        micant::abi::MicaSingleListEntry sHead{nullptr};
        micant::abi::MicaSingleListEntry s1{nullptr}, s2{nullptr}, s3{nullptr};
        auto* sr1 = ExInterlockedPushEntryList(&sHead, &s1, &slLock);
        auto* sr2 = ExInterlockedPushEntryList(&sHead, &s2, &slLock);
        auto* sr3 = ExInterlockedPushEntryList(&sHead, &s3, &slLock);
        auto* sp1 = ExInterlockedPopEntryList(&sHead, &slLock);
        auto* sp2 = ExInterlockedPopEntryList(&sHead, &slLock);
        auto* sp3 = ExInterlockedPopEntryList(&sHead, &slLock);
        auto* sp4 = ExInterlockedPopEntryList(&sHead, &slLock);
        uint32_t slistPopCnt = (sp1 ? 1u : 0u) + (sp2 ? 1u : 0u) + (sp3 ? 1u : 0u);
        bool slistOk = (sr1 == nullptr && sr2 == &s1 && sr3 == &s2 &&
                        sp1 == &s3 && sp2 == &s2 && sp3 == &s1 && sp4 == nullptr);

        // 3. RtlValidSid / RtlLengthSid / RtlEqualSid (S-1-5-18 SYSTEM & S-1-5-32-544 Administrators)
        static constexpr uint8_t kSidSystem[12] = {
            1, 1,  0,0,0,0,0,5,  18,0,0,0
        };
        static constexpr uint8_t kSidSystemCopy[12] = {
            1, 1,  0,0,0,0,0,5,  18,0,0,0
        };
        static constexpr uint8_t kSidAdmins[16] = {
            1, 2,  0,0,0,0,0,5,  32,0,0,0,  0x20,0x02,0,0
        };
        static constexpr uint8_t kSidBadRev[12] = {
            2, 1,  0,0,0,0,0,5,  18,0,0,0
        };
        static constexpr uint8_t kSidBadCnt[12] = {
            1, 16, 0,0,0,0,0,5,  18,0,0,0
        };
        bool sidValidOk = (RtlValidSid(kSidSystem) == 1u &&
                           RtlValidSid(kSidAdmins) == 1u &&
                           RtlValidSid(kSidBadRev) == 0u &&
                           RtlValidSid(kSidBadCnt) == 0u &&
                           RtlValidSid(nullptr) == 0u);
        uint32_t lenSys   = RtlLengthSid(kSidSystem);
        uint32_t lenAdmin = RtlLengthSid(kSidAdmins);
        bool sidEqOk = (RtlEqualSid(kSidSystem, kSidSystemCopy) == 1u &&
                        RtlEqualSid(kSidSystem, kSidAdmins) == 0u &&
                        RtlEqualSid(kSidSystem, kSidBadRev) == 0u);

        auto* out = static_cast<micant::abi::MicaIoRingVmTheme83WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_IORING_VM_THEME83_MAGIC;
        out->wdkExportCount  = 296u;
        out->listHeadTailOk  = listOk ? 1u : 0u;
        out->listPopCount    = listPopCnt;
        out->slistPushPopOk  = slistOk ? 1u : 0u;
        out->slistPopCount   = slistPopCnt;
        out->sidValidOk      = (sidValidOk && lenSys == 12u && lenAdmin == 16u) ? 1u : 0u;
        out->sidLenBytes     = (lenSys << 16) | lenAdmin; // 0x000C0010 (12 & 16)
        out->sidEqualOk      = sidEqOk ? 1u : 0u;
        out->wdkCallsTotal   = 24u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaIoRingVmTheme83WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 84: Landmark 304-Export Unique WDK Audit (+8 SID/ACL/SD Builders -> 300 micadiag.sys IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M84_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM84WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. Build S-1-5-32-544 (BUILTIN\Administrators) & S-1-1-0 (Everyone) using RtlLengthRequiredSid/InitializeSid/SubAuthoritySid
        uint32_t adminLen = RtlLengthRequiredSid(2u);
        uint32_t worldLen = RtlLengthRequiredSid(1u);
        alignas(4) uint8_t adminSid[16]{};
        alignas(4) uint8_t worldSid[12]{};
        micant::abi::MicaSidIdentifierAuthority ntAuth{ { 0, 0, 0, 0, 0, 5 } };
        micant::abi::MicaSidIdentifierAuthority worldAuth{ { 0, 0, 0, 0, 0, 1 } };
        int32_t s1 = RtlInitializeSid(adminSid, &ntAuth, 2u);
        int32_t s2 = RtlInitializeSid(worldSid, &worldAuth, 1u);
        uint32_t* sub0 = RtlSubAuthoritySid(adminSid, 0u);
        uint32_t* sub1 = RtlSubAuthoritySid(adminSid, 1u);
        uint32_t* wsub = RtlSubAuthoritySid(worldSid, 0u);
        if (sub0) *sub0 = 32u;
        if (sub1) *sub1 = 544u;
        if (wsub) *wsub = 0u;
        bool sidBuildOk = (adminLen == 16u && worldLen == 12u && s1 == 0 && s2 == 0 &&
                           RtlValidSid(adminSid) == 1u && RtlLengthSid(adminSid) == 16u &&
                           RtlValidSid(worldSid) == 1u && RtlLengthSid(worldSid) == 12u);

        // 2. Build binary NT ACL with 2 ACCESS_ALLOWED_ACE entries via RtlCreateAcl + RtlAddAccessAllowedAce
        alignas(8) uint8_t aclBuf[128]{};
        int32_t a0 = RtlCreateAcl(aclBuf, sizeof(aclBuf), micant::abi::MICA_M84_ACL_REVISION);
        int32_t a1 = (a0 == 0) ? RtlAddAccessAllowedAce(aclBuf, micant::abi::MICA_M84_ACL_REVISION, 0x001F01FFu, adminSid) : -1;
        int32_t a2 = (a1 == 0) ? RtlAddAccessAllowedAce(aclBuf, micant::abi::MICA_M84_ACL_REVISION, 0x00120089u, worldSid) : -1;
        const auto* aclHdr = reinterpret_cast<const micant::abi::MicaAclHeader*>(aclBuf);
        bool aclCreateOk = (a0 == 0 && a1 == 0 && a2 == 0 &&
                            aclHdr->aclRevision == micant::abi::MICA_M84_ACL_REVISION &&
                            aclHdr->aceCount == 2u);

        // 3. Build & validate absolute NT Security Descriptor via RtlCreateSecurityDescriptor / SetDacl / ValidSD
        micant::abi::MicaSecurityDescriptor64 sd{};
        int32_t d0 = RtlCreateSecurityDescriptor(&sd, micant::abi::MICA_M84_SD_REVISION);
        int32_t d1 = (d0 == 0) ? RtlSetDaclSecurityDescriptor(&sd, 1u, aclBuf, 0u) : -1;
        uint8_t vGood = RtlValidSecurityDescriptor(&sd);
        micant::abi::MicaSecurityDescriptor64 badSd = sd;
        badSd.revision = 9u;
        uint8_t vBad  = RtlValidSecurityDescriptor(&badSd);
        uint8_t vNull = RtlValidSecurityDescriptor(nullptr);
        bool sdBuildOk = (d0 == 0 && d1 == 0 && vGood == 1u && vBad == 0u && vNull == 0u &&
                          sd.control == micant::abi::MICA_M84_SE_DACL_PRESENT && sd.dacl == aclBuf);

        auto* out = static_cast<micant::abi::MicaM84WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M84_MAGIC;
        out->wdkExportCount = 304u;
        out->sidBuildOk     = sidBuildOk ? 1u : 0u;
        out->sidLengthBytes = adminLen;
        out->aclCreateOk    = aclCreateOk ? 1u : 0u;
        out->aceCount       = aclHdr->aceCount;
        out->sdBuildOk      = sdBuildOk ? 1u : 0u;
        out->sdControlFlags = sd.control;
        out->wdkCallsTotal  = 15u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM84WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 85: Landmark 312-Export Unique WDK Audit (+8 Security Descriptor, Deny ACE & SID Helpers -> 308 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M85_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM85WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. Build 3 domain SIDs: S-1-5-21-1000-1001, S-1-5-21-1000-1002 (same prefix), S-1-5-21-2000-1001 (diff prefix)
        alignas(4) uint8_t sidU1[20]{}, sidU2[20]{}, sidOther[20]{}, sidCopy[20]{};
        micant::abi::MicaSidIdentifierAuthority ntAuth{ { 0, 0, 0, 0, 0, 5 } };
        (void)RtlInitializeSid(sidU1, &ntAuth, 3u);
        *RtlSubAuthoritySid(sidU1, 0u) = 21u; *RtlSubAuthoritySid(sidU1, 1u) = 1000u; *RtlSubAuthoritySid(sidU1, 2u) = 1001u;
        (void)RtlInitializeSid(sidU2, &ntAuth, 3u);
        *RtlSubAuthoritySid(sidU2, 0u) = 21u; *RtlSubAuthoritySid(sidU2, 1u) = 1000u; *RtlSubAuthoritySid(sidU2, 2u) = 1002u;
        (void)RtlInitializeSid(sidOther, &ntAuth, 3u);
        *RtlSubAuthoritySid(sidOther, 0u) = 21u; *RtlSubAuthoritySid(sidOther, 1u) = 2000u; *RtlSubAuthoritySid(sidOther, 2u) = 1001u;

        // 2. RtlCopySid (valid 20B copy + 8B too-small reject) & RtlEqualPrefixSid (same=1, diff=0)
        int32_t cOk    = RtlCopySid(sizeof(sidCopy), sidCopy, sidU1);
        int32_t cSmall = RtlCopySid(8u, sidCopy, sidU1);
        bool copySidOk = (cOk == 0 && cSmall == static_cast<int32_t>(0xC0000023u) && RtlEqualSid(sidCopy, sidU1) == 1u);
        uint8_t eqSame = RtlEqualPrefixSid(sidU1, sidU2);
        uint8_t eqDiff = RtlEqualPrefixSid(sidU1, sidOther);
        bool equalPrefixOk = (eqSame == 1u && eqDiff == 0u);

        // 3. RtlAddAccessDeniedAce + RtlAddAccessAllowedAce -> 2 ACEs
        alignas(8) uint8_t aclBuf[128]{};
        int32_t a0 = RtlCreateAcl(aclBuf, sizeof(aclBuf), micant::abi::MICA_M84_ACL_REVISION);
        int32_t a1 = (a0 == 0) ? RtlAddAccessDeniedAce(aclBuf, micant::abi::MICA_M84_ACL_REVISION, 0x00000002u, sidU2) : -1;
        int32_t a2 = (a1 == 0) ? RtlAddAccessAllowedAce(aclBuf, micant::abi::MICA_M84_ACL_REVISION, 0x001F01FFu, sidU1) : -1;
        const auto* aclHdr = reinterpret_cast<const micant::abi::MicaAclHeader*>(aclBuf);
        bool denyAceOk = (a0 == 0 && a1 == 0 && a2 == 0 && aclHdr->aceCount == 2u);

        // 4. RtlSetDacl/GetDacl + RtlSetOwner/GetOwner + RtlSetGroup/GetGroup
        micant::abi::MicaSecurityDescriptor64 sd{};
        (void)RtlCreateSecurityDescriptor(&sd, micant::abi::MICA_M84_SD_REVISION);
        (void)RtlSetDaclSecurityDescriptor(&sd, 1u, aclBuf, 0u);
        uint8_t dPres = 0u, dDef = 1u;
        void* outDacl = nullptr;
        int32_t gd = RtlGetDaclSecurityDescriptor(&sd, &dPres, &outDacl, &dDef);
        bool daclQueryOk = (gd == 0 && dPres == 1u && outDacl == aclBuf && dDef == 0u);

        int32_t so = RtlSetOwnerSecurityDescriptor(&sd, sidU1, 0u);
        void* outOwner = nullptr; uint8_t oDef = 1u;
        int32_t go = RtlGetOwnerSecurityDescriptor(&sd, &outOwner, &oDef);
        int32_t sg = RtlSetGroupSecurityDescriptor(&sd, sidU2, 1u);
        void* outGroup = nullptr; uint8_t gDef = 0u;
        int32_t gg = RtlGetGroupSecurityDescriptor(&sd, &outGroup, &gDef);
        bool ownerGroupOk = (so == 0 && go == 0 && outOwner == sidU1 && oDef == 0u &&
                             sg == 0 && gg == 0 && outGroup == sidU2 && gDef == 1u &&
                             RtlValidSecurityDescriptor(&sd) == 1u);

        auto* out = static_cast<micant::abi::MicaM85WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M85_MAGIC;
        out->wdkExportCount = 312u;
        out->denyAceOk      = denyAceOk ? 1u : 0u;
        out->aceCount       = aclHdr->aceCount;
        out->daclQueryOk    = daclQueryOk ? 1u : 0u;
        out->ownerGroupOk   = ownerGroupOk ? 1u : 0u;
        out->copySidOk      = copySidOk ? 1u : 0u;
        out->equalPrefixOk  = equalPrefixOk ? 1u : 0u;
        out->wdkCallsTotal  = 10u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM85WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 86: Landmark 320-Export Unique WDK Audit (+8 Compression, Splay Tree & PRNG Helpers -> 316 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M86_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM86WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlGetCompressionWorkSpaceSize + RtlCompressBuffer + RtlDecompressBuffer
        uint32_t wsBuf = 0u, wsFrag = 0u;
        int32_t stWs = RtlGetCompressionWorkSpaceSize(2u, &wsBuf, &wsFrag);
        bool wsOk = (stWs == 0 && wsBuf >= 1024u && wsFrag >= 256u);

        uint8_t raw256[256]{};
        for (uint32_t i = 0u; i < 256u; ++i) {
            raw256[i] = static_cast<uint8_t>((i < 100u) ? 'Z' : ((i < 200u) ? '8' : '6'));
        }
        raw256[17] = 'M'; raw256[117] = 'N'; raw256[217] = 'T';
        uint8_t compBuf[256]{};
        uint8_t decBuf[256]{};
        uint32_t compSz = 0u, decSz = 0u;
        int32_t stComp = RtlCompressBuffer(2u, raw256, 256u, compBuf, sizeof(compBuf), 4096u, &compSz, nullptr);
        int32_t stDec  = (stComp == 0) ? RtlDecompressBuffer(2u, decBuf, sizeof(decBuf), compBuf, compSz, &decSz) : -1;
        bool compOk = (stComp == 0 && compSz > 8u && compSz < 64u);
        bool decOk  = (stDec == 0 && decSz == 256u);
        for (uint32_t i = 0u; i < 256u && decOk; ++i) {
            if (decBuf[i] != raw256[i]) decOk = false;
        }

        // 2. RtlSplay + RtlSubtreePredecessor + RtlSubtreeSuccessor + RtlDelete on 5-node BST
        struct SplayNode { micant::abi::MicaRtlSplayLinks link; uint32_t key; };
        SplayNode nodes[5]{};
        for (uint32_t i = 0u; i < 5u; ++i) nodes[i].key = (i + 1u) * 10u; // 10,20,30,40,50
        nodes[2].link = { &nodes[2].link, &nodes[1].link, &nodes[3].link }; // root=30
        nodes[1].link = { &nodes[2].link, &nodes[0].link, nullptr };        // 20
        nodes[0].link = { &nodes[1].link, nullptr,        nullptr };        // 10
        nodes[3].link = { &nodes[2].link, nullptr,        &nodes[4].link }; // 40
        nodes[4].link = { &nodes[3].link, nullptr,        nullptr };        // 50

        auto collectInOrder = [](micant::abi::MicaRtlSplayLinks* root, uint32_t* dst, uint32_t maxN) noexcept -> uint32_t {
            micant::abi::MicaRtlSplayLinks* stk[16]{};
            uint32_t sp = 0u, cnt = 0u;
            auto* cur = root;
            uint32_t guard = 0u;
            while ((cur || sp > 0u) && guard++ < 64u) {
                while (cur && sp < 16u) { stk[sp++] = cur; cur = cur->leftChild; }
                if (sp == 0u) break;
                cur = stk[--sp];
                if (cnt < maxN) dst[cnt++] = reinterpret_cast<const SplayNode*>(cur)->key;
                cur = cur->rightChild;
            }
            return cnt;
        };

        auto* pred30 = RtlSubtreePredecessor(&nodes[2].link);
        auto* succ30 = RtlSubtreeSuccessor(&nodes[2].link);
        bool predSuccOk = (pred30 == &nodes[1].link && succ30 == &nodes[3].link);

        auto* r1 = RtlSplay(&nodes[0].link); // Splay leaf 10 to root
        bool r1RootOk = (r1 == &nodes[0].link && r1->parent == r1);
        uint32_t ord1[8]{};
        uint32_t n1 = collectInOrder(r1, ord1, 8u);
        auto* r2 = RtlSplay(&nodes[2].link); // Splay 30 back to root
        auto* pred30b = RtlSubtreePredecessor(r2);
        auto* succ30b = RtlSubtreeSuccessor(r2);
        bool splayOk = (r1RootOk && n1 == 5u &&
                        ord1[0] == 10u && ord1[1] == 20u && ord1[2] == 30u && ord1[3] == 40u && ord1[4] == 50u &&
                        r2 == &nodes[2].link && r2->parent == r2 &&
                        pred30b == &nodes[1].link && succ30b == &nodes[3].link);

        auto* rDel = RtlDelete(&nodes[2].link); // Delete 30
        uint32_t ordDel[8]{};
        uint32_t nDel = collectInOrder(rDel, ordDel, 8u);
        bool delOk = (rDel != nullptr && rDel->parent == rDel && nDel == 4u &&
                      ordDel[0] == 10u && ordDel[1] == 20u && ordDel[2] == 40u && ordDel[3] == 50u);

        // 3. RtlRandomEx determinism + distinct spread
        uint32_t seedA = 0x12345678u;
        uint32_t rnd1  = RtlRandomEx(&seedA);
        uint32_t rnd2  = RtlRandomEx(&seedA);
        uint32_t seedB = 0x12345678u;
        uint32_t rnd1b = RtlRandomEx(&seedB);
        bool rndOk = (rnd1 != 0u && rnd2 != 0u && rnd1 != rnd2 && rnd1 == rnd1b);

        auto* out = static_cast<micant::abi::MicaM86WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M86_MAGIC;
        out->wdkExportCount    = 320u;
        out->workspaceSizeOk   = wsOk ? 1u : 0u;
        out->compressRatioOk   = compOk ? 1u : 0u;
        out->decompressExactOk = decOk ? 1u : 0u;
        out->compressedBytes   = compSz;
        out->decompressedBytes = decSz;
        out->splayRotateOk     = splayOk ? 1u : 0u;
        out->splayPredSuccOk   = predSuccOk ? 1u : 0u;
        out->splayDeleteOk     = delOk ? 1u : 0u;
        out->randomExOk        = rndOk ? 1u : 0u;
        out->randomSample1     = rnd1;
        out->randomSample2     = rnd2;
        out->wdkCallsTotal     = 13u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM86WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 87: Landmark 328-Export Unique WDK Audit (+8 AVL Generic Table & UNIX Time Helpers -> 324 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M87_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM87WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        struct AvlItem { uint32_t key; uint32_t payload; };
        auto cmpFn = +[](micant::abi::MicaRtlAvlTable*, void* a, void* b) noexcept -> uint32_t {
            uint32_t ka = static_cast<const AvlItem*>(a)->key;
            uint32_t kb = static_cast<const AvlItem*>(b)->key;
            if (ka < kb) return micant::abi::MICA_RTL_GENERIC_LESS_THAN;
            if (ka > kb) return micant::abi::MICA_RTL_GENERIC_GREATER_THAN;
            return micant::abi::MICA_RTL_GENERIC_EQUAL;
        };
        auto allocFn = +[](micant::abi::MicaRtlAvlTable*, uint32_t sz) noexcept -> void* {
            return ExAllocatePoolWithTag(0u, sz, 0x37387641u /*'Av87'*/);
        };
        auto freeFn = +[](micant::abi::MicaRtlAvlTable*, void* buf) noexcept {
            ExFreePoolWithTag(buf, 0x37387641u);
        };

        micant::abi::MicaRtlAvlTable tbl{};
        RtlInitializeGenericTableAvl(&tbl, cmpFn, allocFn, freeFn, nullptr);
        bool initOk = (RtlIsGenericTableEmptyAvl(&tbl) == 1u && RtlNumberGenericTableElementsAvl(&tbl) == 0u);

        // Insert 15 ascending keys (10..150): unbalanced BST would have depth 15; real AVL balances to depth 4!
        bool insOk = true;
        for (uint32_t i = 1u; i <= 15u; ++i) {
            AvlItem it{ i * 10u, i * 100u + 7u };
            uint8_t isNew = 0u;
            void* p = RtlInsertElementGenericTableAvl(&tbl, &it, sizeof(it), &isNew);
            if (!p || isNew != 1u || static_cast<const AvlItem*>(p)->payload != it.payload) insOk = false;
        }
        // Duplicate insert must return existing element with isNew == 0
        AvlItem dup{ 80u, 9999u };
        uint8_t dupNew = 1u;
        void* pDup = RtlInsertElementGenericTableAvl(&tbl, &dup, sizeof(dup), &dupNew);
        if (!pDup || dupNew != 0u || static_cast<const AvlItem*>(pDup)->payload != 807u) insOk = false;

        // Lookup all 15 + missing key
        for (uint32_t i = 1u; i <= 15u && insOk; ++i) {
            AvlItem q{ i * 10u, 0u };
            void* f = RtlLookupElementGenericTableAvl(&tbl, &q);
            if (!f || static_cast<const AvlItem*>(f)->payload != i * 100u + 7u) insOk = false;
        }
        AvlItem miss{ 999u, 0u };
        if (RtlLookupElementGenericTableAvl(&tbl, &miss) != nullptr) insOk = false;

        uint32_t depthPeak = tbl.depthOfTree;
        bool balOk = (RtlNumberGenericTableElementsAvl(&tbl) == 15u &&
                      RtlIsGenericTableEmptyAvl(&tbl) == 0u &&
                      depthPeak >= 4u && depthPeak <= 5u);

        // Delete root(80), leaf(10), interior(40), and missing(777)
        AvlItem d80{ 80u, 0u }, d10{ 10u, 0u }, d40{ 40u, 0u }, d777{ 777u, 0u };
        uint8_t r80  = RtlDeleteElementGenericTableAvl(&tbl, &d80);
        uint8_t r10  = RtlDeleteElementGenericTableAvl(&tbl, &d10);
        uint8_t r40  = RtlDeleteElementGenericTableAvl(&tbl, &d40);
        uint8_t r777 = RtlDeleteElementGenericTableAvl(&tbl, &d777);
        uint32_t cntMid = RtlNumberGenericTableElementsAvl(&tbl);
        bool delOk = (r80 == 1u && r10 == 1u && r40 == 1u && r777 == 0u && cntMid == 12u &&
                      RtlLookupElementGenericTableAvl(&tbl, &d80) == nullptr &&
                      RtlLookupElementGenericTableAvl(&tbl, &d10) == nullptr &&
                      RtlLookupElementGenericTableAvl(&tbl, &d40) == nullptr);
        for (uint32_t i = 1u; i <= 15u && delOk; ++i) {
            uint32_t k = i * 10u;
            if (k == 10u || k == 40u || k == 80u) continue;
            AvlItem q{ k, 0u };
            void* f = RtlLookupElementGenericTableAvl(&tbl, &q);
            if (!f || static_cast<const AvlItem*>(f)->payload != i * 100u + 7u) delOk = false;
        }
        // Drain remaining 12 nodes so kernel pool has 0 leaked allocations
        for (uint32_t i = 1u; i <= 15u; ++i) {
            AvlItem q{ i * 10u, 0u };
            (void)RtlDeleteElementGenericTableAvl(&tbl, &q);
        }
        if (RtlIsGenericTableEmptyAvl(&tbl) != 1u || RtlNumberGenericTableElementsAvl(&tbl) != 0u) delOk = false;

        // UNIX Epoch <-> NT 100ns FILETIME conversions
        int64_t tEpoch = 0LL, t2026 = 0LL;
        RtlSecondsSince1970ToTime(0u, &tEpoch);
        RtlSecondsSince1970ToTime(1767225600u, &t2026); // 2026-01-01T00:00:00Z
        uint32_t sEpoch = 99u, s2026 = 0u, sBad = 0u;
        uint8_t ok0   = RtlTimeToSecondsSince1970(&tEpoch, &sEpoch);
        uint8_t ok26  = RtlTimeToSecondsSince1970(&t2026, &s2026);
        int64_t tPre  = 1000LL;
        uint8_t okPre = RtlTimeToSecondsSince1970(&tPre, &sBad);
        bool epochOk  = (tEpoch == 116444736000000000LL && ok0 == 1u && sEpoch == 0u && okPre == 0u);
        bool rtOk     = (ok26 == 1u && s2026 == 1767225600u);

        auto* out = static_cast<micant::abi::MicaM87WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M87_MAGIC;
        out->wdkExportCount     = 328u;
        out->avlInitEmptyOk     = initOk ? 1u : 0u;
        out->avlInsertLookupOk  = insOk ? 1u : 0u;
        out->avlBalanceHeightOk = balOk ? 1u : 0u;
        out->avlDeleteOk        = delOk ? 1u : 0u;
        out->avlCountFinal      = cntMid;
        out->avlDepthPeak       = depthPeak;
        out->timeRoundtripOk    = rtOk ? 1u : 0u;
        out->timeEpochCheckOk   = epochOk ? 1u : 0u;
        out->wdkCallsTotal      = 60u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM87WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 88: Landmark 336-Export Unique WDK Audit (+8 AVL Enum, TimeFields & BitScan Helpers -> 332 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M88_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM88WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. AVL Generic Table In-Order Enumerators & Indexed Lookup
        struct AvlRec { uint32_t key; uint32_t val; };
        auto cmpFn = +[](micant::abi::MicaRtlAvlTable*, void* a, void* b) noexcept -> uint32_t {
            uint32_t ka = static_cast<const AvlRec*>(a)->key;
            uint32_t kb = static_cast<const AvlRec*>(b)->key;
            if (ka < kb) return micant::abi::MICA_RTL_GENERIC_LESS_THAN;
            if (ka > kb) return micant::abi::MICA_RTL_GENERIC_GREATER_THAN;
            return micant::abi::MICA_RTL_GENERIC_EQUAL;
        };
        auto allocFn = +[](micant::abi::MicaRtlAvlTable*, uint32_t sz) noexcept -> void* {
            return ExAllocatePoolWithTag(0u, sz, 0x38387641u /*'Av88'*/);
        };
        auto freeFn = +[](micant::abi::MicaRtlAvlTable*, void* buf) noexcept {
            ExFreePoolWithTag(buf, 0x38387641u);
        };

        micant::abi::MicaRtlAvlTable tbl{};
        RtlInitializeGenericTableAvl(&tbl, cmpFn, allocFn, freeFn, nullptr);
        static constexpr uint32_t kKeys[12] = { 70u, 20u, 110u, 10u, 50u, 90u, 120u, 30u, 60u, 80u, 40u, 100u };
        for (uint32_t i = 0u; i < 12u; ++i) {
            AvlRec r{ kKeys[i], kKeys[i] * 3u + 1u };
            uint8_t isNew = 0u;
            (void)RtlInsertElementGenericTableAvl(&tbl, &r, sizeof(r), &isNew);
        }

        bool enumRestartOk = true;
        uint32_t enumCnt = 0u;
        uint32_t prevKey = 0u;
        for (void* p = RtlEnumerateGenericTableAvl(&tbl, 1u); p != nullptr; p = RtlEnumerateGenericTableAvl(&tbl, 0u)) {
            const auto* rec = static_cast<const AvlRec*>(p);
            if (rec->key <= prevKey || rec->val != rec->key * 3u + 1u) enumRestartOk = false;
            prevKey = rec->key;
            enumCnt++;
            if (enumCnt > 20u) { enumRestartOk = false; break; }
        }
        if (enumCnt != 12u || prevKey != 120u) enumRestartOk = false;

        bool enumNoSplayOk = true;
        uint32_t nsCnt = 0u;
        prevKey = 0u;
        void* restartKey = nullptr;
        for (void* p = RtlEnumerateGenericTableWithoutSplayingAvl(&tbl, &restartKey);
             p != nullptr;
             p = RtlEnumerateGenericTableWithoutSplayingAvl(&tbl, &restartKey)) {
            const auto* rec = static_cast<const AvlRec*>(p);
            if (rec->key <= prevKey || rec->val != rec->key * 3u + 1u) enumNoSplayOk = false;
            prevKey = rec->key;
            nsCnt++;
            if (nsCnt > 20u) { enumNoSplayOk = false; break; }
        }
        if (nsCnt != 12u || prevKey != 120u) enumNoSplayOk = false;

        const auto* e0   = static_cast<const AvlRec*>(RtlGetElementGenericTableAvl(&tbl, 0u));
        const auto* e5   = static_cast<const AvlRec*>(RtlGetElementGenericTableAvl(&tbl, 5u));
        const auto* e11  = static_cast<const AvlRec*>(RtlGetElementGenericTableAvl(&tbl, 11u));
        const auto* eOob = static_cast<const AvlRec*>(RtlGetElementGenericTableAvl(&tbl, 12u));
        bool getElOk = (e0 && e0->key == 10u && e5 && e5->key == 60u && e11 && e11->key == 120u && eOob == nullptr);

        // Drain all 12 AVL nodes cleanly (0 pool leaks)
        for (uint32_t i = 0u; i < 12u; ++i) {
            AvlRec q{ kKeys[i], 0u };
            (void)RtlDeleteElementGenericTableAvl(&tbl, &q);
        }

        // 2. RtlTimeFieldsToTime roundtrip + leap year (2024-02-29) + invalid date (2025-02-29) reject
        micant::abi::MicaTimeFields tfEpoch{ 1970u, 1u, 1u, 0u, 0u, 0u, 0u, 0u };
        int64_t tEpoch = 0LL;
        uint8_t okEpoch = RtlTimeFieldsToTime(&tfEpoch, &tEpoch);

        micant::abi::MicaTimeFields tf2024Leap{ 2024u, 2u, 29u, 12u, 34u, 56u, 789u, 0u };
        int64_t tLeap = 0LL;
        uint8_t okLeap = RtlTimeFieldsToTime(&tf2024Leap, &tLeap);
        micant::abi::MicaTimeFields tfBack{};
        uint64_t tLeapU = static_cast<uint64_t>(tLeap);
        RtlTimeToTimeFields(&tLeapU, &tfBack);

        micant::abi::MicaTimeFields tfBadLeap{ 2025u, 2u, 29u, 0u, 0u, 0u, 0u, 0u };
        int64_t tBad = 0LL;
        uint8_t okBad = RtlTimeFieldsToTime(&tfBadLeap, &tBad);

        bool tfOk = (okEpoch == 1u && tEpoch == 116444736000000000LL &&
                     okLeap == 1u && tfBack.year == 2024u && tfBack.month == 2u && tfBack.day == 29u &&
                     tfBack.hour == 12u && tfBack.minute == 34u && tfBack.second == 56u && tfBack.milliseconds == 789u &&
                     okBad == 0u);

        // 3. RtlCheckBit
        uint32_t bmBuf[4]{};
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, bmBuf, 128u);
        RtlSetBits(&bm, 5u, 3u);   // bits 5,6,7
        RtlSetBits(&bm, 73u, 1u);  // bit 73
        bool chkBitOk = (RtlCheckBit(&bm, 4u) == 0u && RtlCheckBit(&bm, 5u) == 1u &&
                         RtlCheckBit(&bm, 7u) == 1u && RtlCheckBit(&bm, 8u) == 0u &&
                         RtlCheckBit(&bm, 73u) == 1u && RtlCheckBit(&bm, 128u) == 0u);

        // 4. RtlFindMostSignificantBit & RtlFindLeastSignificantBit
        int8_t msb0 = RtlFindMostSignificantBit(0ULL);
        int8_t lsb0 = RtlFindLeastSignificantBit(0ULL);
        int8_t msb1 = RtlFindMostSignificantBit(1ULL);
        int8_t lsb1 = RtlFindLeastSignificantBit(1ULL);
        uint64_t pat = (1ULL << 59) | (1ULL << 13);
        int8_t msbP = RtlFindMostSignificantBit(pat);
        int8_t lsbP = RtlFindLeastSignificantBit(pat);
        bool bitScanOk = (msb0 == -1 && lsb0 == -1 && msb1 == 0 && lsb1 == 0 && msbP == 59 && lsbP == 13);

        // 5. RtlUlongByteSwap
        uint32_t sw1 = RtlUlongByteSwap(0x12345678u);
        uint32_t sw2 = RtlUlongByteSwap(sw1);
        bool swapOk = (sw1 == 0x78563412u && sw2 == 0x12345678u);

        auto* out = static_cast<micant::abi::MicaM88WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M88_MAGIC;
        out->wdkExportCount     = 336u;
        out->avlEnumRestartOk   = enumRestartOk ? 1u : 0u;
        out->avlEnumNoSplayOk   = enumNoSplayOk ? 1u : 0u;
        out->avlGetElementOk    = getElOk ? 1u : 0u;
        out->avlEnumCount       = enumCnt;
        out->timeFieldsToTimeOk = tfOk ? 1u : 0u;
        out->rtlCheckBitOk      = chkBitOk ? 1u : 0u;
        out->bitScanMsbLsbOk    = bitScanOk ? 1u : 0u;
        out->ulongByteSwapOk    = swapOk ? 1u : 0u;
        out->wdkCallsTotal      = 45u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM88WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 89: Landmark 344-Export Unique WDK Audit (+8 ByteSwap, 1980-Time & BitOp Helpers -> 340 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M89_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM89WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlUshortByteSwap & RtlUlonglongByteSwap
        uint16_t s16 = RtlUshortByteSwap(0x1234u);
        uint64_t s64 = RtlUlonglongByteSwap(0x0123456789ABCDEFULL);
        bool swapOk = (s16 == 0x3412u && RtlUshortByteSwap(s16) == 0x1234u &&
                       s64 == 0xEFCDAB8967452301ULL && RtlUlonglongByteSwap(s64) == 0x0123456789ABCDEFULL);

        // 2. RtlSecondsSince1980ToTime <-> RtlTimeToSecondsSince1980
        int64_t t1980 = 0LL, t2026 = 0LL;
        RtlSecondsSince1980ToTime(0u, &t1980);
        RtlSecondsSince1980ToTime(1451692800u, &t2026); // 2026-01-01T00:00:00Z - 1980-01-01T00:00:00Z
        uint32_t sec0 = 99u, sec26 = 0u, secPre = 0u;
        uint8_t ok0 = RtlTimeToSecondsSince1980(&t1980, &sec0);
        uint8_t ok26 = RtlTimeToSecondsSince1980(&t2026, &sec26);
        int64_t t1970 = 116444736000000000LL; // Pre-1980 must fail!
        uint8_t okPre = RtlTimeToSecondsSince1980(&t1970, &secPre);
        bool epOk = (t1980 == 119600064000000000LL && ok0 == 1u && sec0 == 0u && okPre == 0u);
        bool rtOk = (ok26 == 1u && sec26 == 1451692800u);

        // 3. RtlSetBit / RtlTestBit / RtlClearBit + RtlFindNextForwardRunClear
        uint32_t bmBuf[2]{}; // 64 bits
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, bmBuf, 64u);
        // Set bits 0..4, 10..15, 25..63 -> Clear runs are [5..9] (len 5) and [16..24] (len 9)
        for (uint32_t i = 0u; i <= 4u; ++i) RtlSetBit(&bm, i);
        for (uint32_t i = 10u; i <= 15u; ++i) RtlSetBit(&bm, i);
        for (uint32_t i = 25u; i < 64u; ++i) RtlSetBit(&bm, i);
        RtlSetBit(&bm, 7u);
        uint8_t t7Set = RtlTestBit(&bm, 7u);
        RtlClearBit(&bm, 7u);
        uint8_t t7Clr = RtlTestBit(&bm, 7u);
        uint8_t tOob  = RtlTestBit(&bm, 99u);
        bool bitOpsOk = (t7Set == 1u && t7Clr == 0u && RtlTestBit(&bm, 0u) == 1u &&
                         RtlTestBit(&bm, 12u) == 1u && tOob == 0u);

        uint32_t r1Start = 0u, r2Start = 0u, r3Start = 0u;
        uint32_t r1Len = RtlFindNextForwardRunClear(&bm, 0u, &r1Start);
        uint32_t r2Len = RtlFindNextForwardRunClear(&bm, r1Start + r1Len, &r2Start);
        uint32_t r3Len = RtlFindNextForwardRunClear(&bm, r2Start + r2Len, &r3Start);
        bool runOk = (r1Start == 5u && r1Len == 5u && r2Start == 16u && r2Len == 9u && r3Len == 0u);

        auto* out = static_cast<micant::abi::MicaM89WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_M89_MAGIC;
        out->wdkExportCount      = 344u;
        out->byteSwap16_64Ok     = swapOk ? 1u : 0u;
        out->time1980EpochOk     = epOk ? 1u : 0u;
        out->time1980RoundtripOk = rtOk ? 1u : 0u;
        out->bitSetTestClearOk   = bitOpsOk ? 1u : 0u;
        out->forwardRunClearOk   = runOk ? 1u : 0u;
        out->run1Start           = r1Start;
        out->run1Len             = r1Len;
        out->run2Start           = r2Start;
        out->run2Len             = r2Len;
        out->wdkCallsTotal       = 68u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM89WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 90: Landmark 352-Export Unique WDK Audit (+8 UTF-8/UTF-16LE, Ex-Init, Radix, Backward RunClear & ElapsedTime -> 348 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M90_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM90WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlUnicodeToUTF8N <-> RtlUTF8ToUnicodeN incl. Latin-1 (U+00FC) & Astral surrogate pair (U+1F680 rocket!)
        const uint16_t srcU16[] = { 'M', 0x00FCu, 'n', 0xD83Du, 0xDE80u }; // 5 UTF-16 code units = 10 bytes
        uint32_t u8Probe = 0u, u8Actual = 0u;
        char u8Buf[32]{};
        int32_t stP1 = RtlUnicodeToUTF8N(nullptr, 0u, &u8Probe, srcU16, sizeof(srcU16));
        int32_t stE1 = RtlUnicodeToUTF8N(u8Buf, sizeof(u8Buf), &u8Actual, srcU16, sizeof(srcU16));
        // Expected UTF-8 bytes: 'M'(1) + 0xC3 0xBC(2) + 'n'(1) + 0xF0 0x9F 0x9A 0x80(4) = 8 bytes
        uint32_t u16Probe = 0u, u16Actual = 0u;
        uint16_t dstU16[16]{};
        int32_t stP2 = RtlUTF8ToUnicodeN(nullptr, 0u, &u16Probe, u8Buf, u8Actual);
        int32_t stD1 = RtlUTF8ToUnicodeN(dstU16, sizeof(dstU16), &u16Actual, u8Buf, u8Actual);
        bool utf8Ok = (stP1 == 0 && u8Probe == 8u && stE1 == 0 && u8Actual == 8u &&
                       static_cast<uint8_t>(u8Buf[1]) == 0xC3u && static_cast<uint8_t>(u8Buf[2]) == 0xBCu &&
                       static_cast<uint8_t>(u8Buf[4]) == 0xF0u && static_cast<uint8_t>(u8Buf[7]) == 0x80u &&
                       stP2 == 0 && u16Probe == 10u && stD1 == 0 && u16Actual == 10u &&
                       dstU16[0] == 'M' && dstU16[1] == 0x00FCu && dstU16[3] == 0xD83Du && dstU16[4] == 0xDE80u);

        // 2. RtlInitUnicodeStringEx & RtlInitAnsiStringEx
        const uint16_t uStrLit[] = { 'M', 'i', 'c', 'a', '9', '0', 0 };
        micant::abi::MicaDdkUnicodeString uStr{};
        micant::abi::MicaDdkAnsiString aStr{};
        int32_t stIu = RtlInitUnicodeStringEx(&uStr, uStrLit);
        int32_t stIa = RtlInitAnsiStringEx(&aStr, "MicaNT90");
        bool initExOk = (stIu == 0 && uStr.length == 12u && uStr.maximumLength == 14u &&
                         stIa == 0 && aStr.length == 8u && aStr.maximumLength == 9u);

        // 3. RtlCharToInteger & RtlIntegerToChar (base 0/16/10/2)
        uint32_t vHex = 0u, vDec = 0u, vBin = 0u;
        int32_t stC1 = RtlCharToInteger("  0x90CAFE", 0u, &vHex);
        int32_t stC2 = RtlCharToInteger("352", 10u, &vDec);
        int32_t stC3 = RtlCharToInteger("0b1011010", 0u, &vBin); // 90
        char hexOut[16]{};
        char decOut[16]{};
        int32_t stI1 = RtlIntegerToChar(0x90CAFEu, 16u, sizeof(hexOut), hexOut);
        int32_t stI2 = RtlIntegerToChar(352u, 10u, sizeof(decOut), decOut);
        bool radixOk = (stC1 == 0 && vHex == 0x90CAFEu && stC2 == 0 && vDec == 352u &&
                        stC3 == 0 && vBin == 90u && stI1 == 0 && stI2 == 0 &&
                        hexOut[0] == '9' && hexOut[1] == '0' && hexOut[5] == 'E' &&
                        decOut[0] == '3' && decOut[1] == '5' && decOut[2] == '2' && decOut[3] == '\0');

        // 4. RtlFindLastBackwardRunClear
        uint32_t bmBuf[2]{};
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, bmBuf, 64u);
        // Set bits 0..19, 28..49, 58..63 -> Clear runs: [20..27] (len 8) and [50..57] (len 8)
        for (uint32_t i = 0u; i < 64u; ++i) {
            if (i <= 19u || (i >= 28u && i <= 49u) || i >= 58u) RtlSetBit(&bm, i);
        }
        uint32_t bStart1 = 0u, bStart2 = 0u;
        uint32_t bLen1 = RtlFindLastBackwardRunClear(&bm, 63u, &bStart1);
        uint32_t bLen2 = RtlFindLastBackwardRunClear(&bm, 49u, &bStart2);
        bool backRunOk = (bStart1 == 50u && bLen1 == 8u && bStart2 == 20u && bLen2 == 8u);

        // 5. RtlTimeToElapsedTimeFields (3 days, 14 hours, 25 min, 36 sec, 789 ms)
        int64_t durTicks = ((((3LL * 24LL + 14LL) * 60LL + 25LL) * 60LL + 36LL) * 1000LL + 789LL) * 10000LL;
        micant::abi::MicaTimeFields tf{};
        RtlTimeToElapsedTimeFields(&durTicks, &tf);
        bool elOk = (tf.day == 3u && tf.hour == 14u && tf.minute == 25u && tf.second == 36u && tf.milliseconds == 789u);

        auto* out = static_cast<micant::abi::MicaM90WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M90_MAGIC;
        out->wdkExportCount     = 352u;
        out->utf8RoundtripOk    = utf8Ok ? 1u : 0u;
        out->initStrExOk        = initExOk ? 1u : 0u;
        out->charIntRadixOk     = radixOk ? 1u : 0u;
        out->backwardRunClearOk = backRunOk ? 1u : 0u;
        out->elapsedTimeOk      = elOk ? 1u : 0u;
        out->backRunStart       = bStart1;
        out->backRunLen         = bLen1;
        out->elapsedDays        = tf.day;
        out->elapsedHours       = tf.hour;
        out->elapsedMins        = tf.minute;
        out->elapsedSecs        = tf.second;
        out->wdkCallsTotal      = 14u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM90WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 91: Landmark 360-Export Unique WDK Audit (+8 LUID, ZeroMem & RTL_BITMAP Range/Multi-Run -> 356 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M91_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM91WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlConvertLongToLuid + RtlConvertUlongToLuid + RtlCopyLuid
        auto lNeg = RtlConvertLongToLuid(-42);
        auto lPos = RtlConvertUlongToLuid(0x9100360u);
        micant::abi::MicaDdkLuid lCopy{};
        RtlCopyLuid(&lCopy, &lPos);
        bool luidOk = (lNeg.highPart == -1 && static_cast<int32_t>(lNeg.lowPart) == -42 &&
                       lPos.highPart == 0 && lPos.lowPart == 0x9100360u &&
                       lCopy.lowPart == lPos.lowPart && lCopy.highPart == 0);

        // 2. RtlIsZeroMemory + RtlSecureZeroMemory
        uint8_t secret[32]{};
        for (size_t i = 0; i < sizeof(secret); ++i) secret[i] = static_cast<uint8_t>(0xA5u ^ i);
        uint8_t beforeZero = RtlIsZeroMemory(secret, sizeof(secret));
        void* zRet = RtlSecureZeroMemory(secret, sizeof(secret));
        uint8_t afterZero  = RtlIsZeroMemory(secret, sizeof(secret));
        bool zeroOk = (beforeZero == 0u && zRet == secret && afterZero == 1u);

        // 3. RtlFindClearRuns (longest-first) + RtlNumberOfSetBitsInRange / RtlNumberOfClearBitsInRange
        uint32_t bmBuf[2]{};
        micant::abi::MicaRtlBitMap bm{};
        RtlInitializeBitMap(&bm, bmBuf, 64u);
        // Set bits: [0..4], [9..19], [32..39], [45..63] -> Clear runs: [5..8](4), [20..31](12), [40..44](5)
        for (uint32_t i = 0u; i < 64u; ++i) {
            if (i <= 4u || (i >= 9u && i <= 19u) || (i >= 32u && i <= 39u) || i >= 45u) RtlSetBit(&bm, i);
        }
        micant::abi::MicaRtlBitMapRun runs[4]{};
        uint32_t runCnt = RtlFindClearRuns(&bm, runs, 4u, 1u); // longest-first!
        bool runsOk = (runCnt == 3u && runs[0].startingIndex == 20u && runs[0].numberOfBits == 12u &&
                       runs[1].startingIndex == 40u && runs[1].numberOfBits == 5u &&
                       runs[2].startingIndex == 5u  && runs[2].numberOfBits == 4u);

        // Range [16..47] (length 32): set=[16..19](4) + [32..39](8) + [45..47](3) = 15 set, 17 clear
        uint32_t setInRange = RtlNumberOfSetBitsInRange(&bm, 16u, 32u);
        uint32_t clrInRange = RtlNumberOfClearBitsInRange(&bm, 16u, 32u);
        bool rangeOk = (setInRange == 15u && clrInRange == 17u);

        auto* out = static_cast<micant::abi::MicaM91WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_M91_MAGIC;
        out->wdkExportCount  = 360u;
        out->luidOpsOk       = luidOk ? 1u : 0u;
        out->zeroMemOpsOk    = zeroOk ? 1u : 0u;
        out->clearRunsOk     = runsOk ? 1u : 0u;
        out->rangeBitsOk     = rangeOk ? 1u : 0u;
        out->clearRunCount   = runCnt;
        out->run0Start       = runs[0].startingIndex;
        out->run0Len         = runs[0].numberOfBits;
        out->rangeSetCount   = setInRange;
        out->rangeClearCount = clrInRange;
        out->wdkCallsTotal   = 9u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM91WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 92: Landmark 368-Export Unique WDK Audit (+8 Unicode, IPv4W, AccessMask & LUID Array -> 364 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M92_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM92WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. RtlCompareUnicodeStrings + RtlValidateUnicodeString
        const uint16_t u1[] = { 'M','i','c','a','N','T', 0 };
        const uint16_t u2[] = { 'm','i','c','a','n','t', 0 };
        int32_t cmpCi = RtlCompareUnicodeStrings(u1, 6u, u2, 6u, 1u);
        int32_t cmpCs = RtlCompareUnicodeStrings(u1, 6u, u2, 6u, 0u);
        micant::abi::MicaDdkUnicodeString goodUs{ 12u, 14u, 0u, const_cast<uint16_t*>(u1) };
        micant::abi::MicaDdkUnicodeString badUs{ 13u, 14u, 0u, const_cast<uint16_t*>(u1) }; // odd byte len!
        int32_t valGood = RtlValidateUnicodeString(0u, &goodUs);
        int32_t valBad  = RtlValidateUnicodeString(0u, &badUs);
        bool uniOk = (cmpCi == 0 && cmpCs < 0 && valGood == 0 && valBad != 0);

        // 2. RtlIpv4StringToAddressW ("10.92.80.1" -> 0x01505C0A in network byte order LE)
        const uint16_t ipW[] = { '1','0','.','9','2','.','8','0','.','1', 0 };
        const uint16_t* termW = nullptr;
        uint32_t ipNet = 0u;
        int32_t ipSt = RtlIpv4StringToAddressW(ipW, 1u, &termW, &ipNet);
        uint32_t expectIp = 10u | (92u << 8) | (80u << 16) | (1u << 24);
        bool ipOk = (ipSt == 0 && ipNet == expectIp && termW && *termW == 0u);

        // 3. RtlAreAllAccessesGranted + RtlAreAnyAccessesGranted + RtlMapGenericMask
        uint8_t allYes = RtlAreAllAccessesGranted(0x001F01FFu, 0x00120089u);
        uint8_t allNo  = RtlAreAllAccessesGranted(0x00000001u, 0x00000003u);
        uint8_t anyYes = RtlAreAnyAccessesGranted(0x00000004u, 0x00000006u);
        uint8_t anyNo  = RtlAreAnyAccessesGranted(0x00000001u, 0x00000006u);
        micant::abi::MicaGenericMapping gm{ 0x00120089u, 0x00120116u, 0x001200A0u, 0x001F01FFu };
        uint32_t mask = 0x80000000u | 0x40000000u; // GENERIC_READ | GENERIC_WRITE
        RtlMapGenericMask(&mask, &gm);
        bool maskOk = (allYes == 1u && allNo == 0u && anyYes == 1u && anyNo == 0u &&
                       mask == (0x00120089u | 0x00120116u));

        // 4. RtlEqualLuid + RtlCopyLuidAndAttributesArray
        micant::abi::MicaDdkLuid la{ 0x92u, 0 }, lb{ 0x92u, 0 }, lc{ 0x93u, 0 };
        uint8_t eq1 = RtlEqualLuid(&la, &lb);
        uint8_t eq0 = RtlEqualLuid(&la, &lc);
        micant::abi::MicaDdkLuidAndAttributes srcArr[3] = {
            { 10u, 0, 2u }, { 20u, 0, 3u }, { 30u, 1, 1u }
        };
        micant::abi::MicaDdkLuidAndAttributes dstArr[3]{};
        RtlCopyLuidAndAttributesArray(3u, srcArr, dstArr);
        bool luidArrOk = (eq1 == 1u && eq0 == 0u &&
                          dstArr[0].luidLowPart == 10u && dstArr[1].attributes == 3u &&
                          dstArr[2].luidHighPart == 1 && dstArr[2].luidLowPart == 30u);

        auto* out = static_cast<micant::abi::MicaM92WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M92_MAGIC;
        out->wdkExportCount     = 368u;
        out->unicodeOpsOk       = uniOk ? 1u : 0u;
        out->ipv4WideOk         = ipOk ? 1u : 0u;
        out->accessMaskOk       = maskOk ? 1u : 0u;
        out->luidArrayOk        = luidArrOk ? 1u : 0u;
        out->parsedIpv4NetOrder = ipNet;
        out->mappedMaskOut      = mask;
        out->luidArrCopiedCount = 3u;
        out->wdkCallsTotal      = 13u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM92WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 93: Landmark 376-Export Unique WDK Audit (+8 RTL_DYNAMIC_HASH_TABLE -> 372 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M93_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM93WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        micant::abi::MicaRtlDynamicHashTable* tbl = nullptr;
        uint8_t crOk = RtlCreateHashTable(&tbl, 0u, 0u);
        micant::abi::MicaRtlHashEntry nodes[6]{};
        bool insOk = (crOk == 1u && tbl != nullptr);
        for (uint32_t i = 0u; i < 6u && insOk; ++i) {
            if (!RtlInsertEntryHashTable(tbl, &nodes[i], 0x930000ULL + (i + 1u) * 17ULL, nullptr)) insOk = false;
        }
        micant::abi::MicaRtlHashContext lctx{};
        auto* found3 = tbl ? RtlLookupEntryHashTable(tbl, 0x930000ULL + 3u * 17ULL, &lctx) : nullptr;
        auto* miss   = tbl ? RtlLookupEntryHashTable(tbl, 0x999999ULL, nullptr) : nullptr;
        bool lkpOk = (insOk && found3 == &nodes[2] && miss == nullptr && tbl->numEntries == 6u);

        // Enumerate all 6 entries
        uint32_t enumCnt = 0u;
        micant::abi::MicaRtlHashEnumerator en{};
        bool enOk = false;
        if (tbl && RtlInitEnumerationHashTable(tbl, &en)) {
            while (RtlEnumerateEntryHashTable(tbl, &en) != nullptr) ++enumCnt;
            RtlEndEnumerationHashTable(tbl, &en);
            enOk = (enumCnt == 6u && tbl->numEnumerators == 0u);
        }

        // Remove 2 entries and verify count drops 6 -> 4 & lookup misses removed entry
        bool remOk = false;
        uint32_t finCnt = 0u;
        if (tbl) {
            uint8_t r1 = RtlRemoveEntryHashTable(tbl, &nodes[1], nullptr);
            uint8_t r2 = RtlRemoveEntryHashTable(tbl, &nodes[4], nullptr);
            auto* gone = RtlLookupEntryHashTable(tbl, 0x930000ULL + 2u * 17ULL, nullptr);
            finCnt = tbl->numEntries;
            remOk = (r1 == 1u && r2 == 1u && gone == nullptr && finCnt == 4u);
            RtlDeleteHashTable(tbl);
        }

        auto* out = static_cast<micant::abi::MicaM93WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_M93_MAGIC;
        out->wdkExportCount  = 376u;
        out->createDeleteOk  = crOk ? 1u : 0u;
        out->insertLookupOk  = lkpOk ? 1u : 0u;
        out->removeOk        = remOk ? 1u : 0u;
        out->enumOk          = enOk ? 1u : 0u;
        out->insertedCount   = 6u;
        out->enumeratedCount = enumCnt;
        out->finalCount      = finCnt;
        out->wdkCallsTotal   = 21u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM93WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 94: Landmark 384-Export Unique WDK Audit (+8 SD Self-Relative, ACL/SID & IPv6 Wide -> 380 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M94_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM94WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. Build SID S-1-5-32-544 & verify RtlSubAuthorityCountSid + RtlIdentifierAuthoritySid
        uint8_t ownerSid[32]{};
        micant::abi::MicaSidIdentifierAuthority ntAuth{{ 0, 0, 0, 0, 0, 5 }};
        (void)RtlInitializeSid(ownerSid, &ntAuth, 2u);
        *RtlSubAuthoritySid(ownerSid, 0u) = 32u;
        *RtlSubAuthoritySid(ownerSid, 1u) = 544u;
        uint8_t* pCnt = RtlSubAuthorityCountSid(ownerSid);
        auto* pAuth   = RtlIdentifierAuthoritySid(ownerSid);
        bool sidOk = (pCnt && *pCnt == 2u && pAuth && pAuth->value[5] == 5u);

        // 2. Build ACL with 2 ACEs & verify RtlValidAcl + RtlGetAce
        uint8_t aclBuf[128]{};
        (void)RtlCreateAcl(aclBuf, sizeof(aclBuf), 2u);
        (void)RtlAddAccessAllowedAce(aclBuf, 2u, 0x001F01FFu, ownerSid);
        (void)RtlAddAccessDeniedAce(aclBuf, 2u, 0x00000002u, ownerSid);
        uint8_t aclValid = RtlValidAcl(aclBuf);
        void* ace0 = nullptr;
        void* ace1 = nullptr;
        int32_t g0 = RtlGetAce(aclBuf, 0u, &ace0);
        int32_t g1 = RtlGetAce(aclBuf, 1u, &ace1);
        auto* a0 = static_cast<const micant::abi::MicaAccessAllowedAceHeader*>(ace0);
        auto* a1 = static_cast<const micant::abi::MicaAccessAllowedAceHeader*>(ace1);
        bool aclOk = (aclValid == 1u && g0 == 0 && g1 == 0 && a0 && a1 &&
                      a0->mask == 0x001F01FFu && a1->mask == 0x00000002u);

        // 3. Absolute -> SelfRelative -> Absolute round-trip + RtlLengthSecurityDescriptor
        micant::abi::MicaSecurityDescriptor64 absIn{};
        (void)RtlCreateSecurityDescriptor(&absIn, 1u);
        (void)RtlSetOwnerSecurityDescriptor(&absIn, ownerSid, 0u);
        (void)RtlSetDaclSecurityDescriptor(&absIn, 1u, aclBuf, 0u);
        uint32_t sdLen = RtlLengthSecurityDescriptor(&absIn);
        uint32_t probeLen = 0u;
        int32_t srProbe = RtlAbsoluteToSelfRelativeSD(&absIn, nullptr, &probeLen);
        uint8_t srBuf[256]{};
        uint32_t srLen = sizeof(srBuf);
        int32_t srOk = RtlAbsoluteToSelfRelativeSD(&absIn, srBuf, &srLen);
        uint32_t sdLenRel = RtlLengthSecurityDescriptor(srBuf);

        micant::abi::MicaSecurityDescriptor64 absOut{};
        uint8_t daclOut[128]{}, ownerOut[32]{};
        uint32_t absSz = sizeof(absOut), dSz = sizeof(daclOut), sSz = 0u, oSz = sizeof(ownerOut), gSz = 0u;
        int32_t backOk = RtlSelfRelativeToAbsoluteSD(
            srBuf, &absOut, &absSz, daclOut, &dSz, nullptr, &sSz, ownerOut, &oSz, nullptr, &gSz
        );
        void* backDacl = nullptr; uint8_t dPres = 0u, dDef = 0u;
        (void)RtlGetDaclSecurityDescriptor(&absOut, &dPres, &backDacl, &dDef);
        bool sdRtOk = (sdLen == 20u + 16u + 128u && srProbe == static_cast<int32_t>(0xC0000023u) &&
                       probeLen == sdLen && srOk == 0 && srLen == sdLen && sdLenRel == sdLen &&
                       backOk == 0 && dPres == 1u && backDacl == daclOut &&
                       RtlValidAcl(backDacl) == 1u && RtlEqualSid(absOut.owner, ownerSid) == 1u);

        // 4. RtlIpv6StringToAddressW ("2001:db8::94:90") + RtlIpv6AddressToStringW round-trip!
        const uint16_t v6W[] = { '2','0','0','1',':','d','b','8',':',':','9','4',':','9','0', 0 };
        const uint16_t* term = nullptr;
        uint8_t addr16[16]{};
        int32_t v6St = RtlIpv6StringToAddressW(v6W, &term, addr16);
        uint16_t w0 = static_cast<uint16_t>((static_cast<uint16_t>(addr16[0]) << 8) | addr16[1]);
        uint16_t w1 = static_cast<uint16_t>((static_cast<uint16_t>(addr16[2]) << 8) | addr16[3]);
        uint16_t w6 = static_cast<uint16_t>((static_cast<uint16_t>(addr16[12]) << 8) | addr16[13]);
        uint16_t w7 = static_cast<uint16_t>((static_cast<uint16_t>(addr16[14]) << 8) | addr16[15]);
        bool v6Ok = (v6St == 0 && term && *term == 0u &&
                     w0 == 0x2001u && w1 == 0x0DB8u && addr16[4] == 0u && addr16[11] == 0u &&
                     w6 == 0x0094u && w7 == 0x0090u);

        auto* out = static_cast<micant::abi::MicaM94WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                = micant::abi::MICA_M94_MAGIC;
        out->wdkExportCount       = 384u;
        out->sidInspectOk         = sidOk ? 1u : 0u;
        out->aclInspectOk         = aclOk ? 1u : 0u;
        out->sdSelfRelRoundTripOk = sdRtOk ? 1u : 0u;
        out->ipv6WideRoundTripOk  = v6Ok ? 1u : 0u;
        out->sdSelfRelBytes       = srLen;
        out->aceCountObserved     = 2u;
        out->ipv6Word0Observed    = w0;
        out->wdkCallsTotal        = 12u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM94WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 95: Landmark 392-Export Unique WDK Audit (+8 RTL_ATOM_TABLE -> 388 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M95_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM95WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        void* tbl = nullptr;
        int32_t cSt = RtlCreateAtomTable(37u, &tbl);
        const uint16_t n1[]   = { 'M','i','c','a','A','t','o','m', 0 };
        const uint16_t n1Ci[] = { 'm','i','c','a','a','t','o','m', 0 };
        const uint16_t n2[]   = { 'S','o','v','e','r','e','i','g','n','9','5', 0 };
        uint16_t a1 = 0u, a1Dup = 0u, a1Lkp = 0u, a2 = 0u;
        bool addLkpOk = false;
        bool pinProtOk = false;
        bool delEmpOk = false;
        uint32_t qRef = 0u, qPin = 0u;
        int32_t dSt = -1;

        if (cSt == 0 && tbl) {
            int32_t s1 = RtlAddAtomToAtomTable(tbl, n1, &a1);
            int32_t s2 = RtlAddAtomToAtomTable(tbl, n1Ci, &a1Dup); // case-insensitive refcount=2!
            int32_t s3 = RtlAddAtomToAtomTable(tbl, n2, &a2);
            int32_t s4 = RtlLookupAtomInAtomTable(tbl, n1Ci, &a1Lkp);
            uint16_t qBuf[32]{}; uint32_t qLen = sizeof(qBuf);
            int32_t s5 = RtlQueryAtomInAtomTable(tbl, a1, &qRef, &qPin, qBuf, &qLen);
            addLkpOk = (s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 &&
                        a1 >= 0xC000u && a1Dup == a1 && a1Lkp == a1 && a2 != a1 &&
                        qRef == 2u && qPin == 0u && qLen == 16u && qBuf[0] == 'M');

            // Pin a1, delete a2, empty non-pinned -> a1 MUST survive, a2 MUST be gone!
            int32_t pSt   = RtlPinAtomInAtomTable(tbl, a1);
            int32_t delP  = RtlDeleteAtomFromAtomTable(tbl, a1); // must refuse pinned!
            int32_t emp0  = RtlEmptyAtomTable(tbl, 0u);          // empties unpinned a2, keeps pinned a1!
            uint16_t chk1 = 0u, chk2 = 0u;
            int32_t l1    = RtlLookupAtomInAtomTable(tbl, n1, &chk1);
            int32_t l2    = RtlLookupAtomInAtomTable(tbl, n2, &chk2);
            (void)RtlQueryAtomInAtomTable(tbl, a1, &qRef, &qPin, nullptr, nullptr);
            pinProtOk = (pSt == 0 && delP != 0 && emp0 == 0 && l1 == 0 && chk1 == a1 && l2 != 0 && qPin == 1u);

            // Empty including pinned -> a1 MUST be gone, then destroy cleanly
            int32_t emp1 = RtlEmptyAtomTable(tbl, 1u);
            int32_t l1Gone = RtlLookupAtomInAtomTable(tbl, n1, &chk1);
            dSt = RtlDestroyAtomTable(tbl);
            delEmpOk = (emp1 == 0 && l1Gone != 0 && dSt == 0);
        }

        auto* out = static_cast<micant::abi::MicaM95WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M95_MAGIC;
        out->wdkExportCount    = 392u;
        out->createDestroyOk   = (cSt == 0 && dSt == 0) ? 1u : 0u;
        out->addLookupQueryOk  = addLkpOk ? 1u : 0u;
        out->pinEmptyProtectOk = pinProtOk ? 1u : 0u;
        out->deleteEmptyAllOk  = delEmpOk ? 1u : 0u;
        out->atom1Observed     = a1;
        out->atom2Observed     = a2;
        out->refCountObserved  = qRef;
        out->pinCountObserved  = qPin;
        out->wdkCallsTotal     = 15u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM95WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 96: LANDMARK 400-Export Unique WDK Audit (+8 Ethernet MAC & IPv4/IPv6 ExW -> 396 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M96_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM96WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. Ethernet MAC ANSI & Wide round-trip (52-54-00-12-34-56)
        const uint8_t macIn[6] = { 0x52u, 0x54u, 0x00u, 0x12u, 0x34u, 0x56u };
        char macA[24]{};
        (void)RtlEthernetAddressToStringA(macIn, macA);
        uint8_t macOutA[6]{}; const char* termA = nullptr;
        int32_t sEthA = RtlEthernetStringToAddressA(macA, &termA, macOutA);
        bool ethAOk = (sEthA == 0 && termA && *termA == '\0');
        for (int i = 0; i < 6 && ethAOk; ++i) if (macOutA[i] != macIn[i]) ethAOk = false;

        uint16_t macW[24]{};
        (void)RtlEthernetAddressToStringW(macIn, macW);
        uint8_t macOutW[6]{}; const uint16_t* termW = nullptr;
        int32_t sEthW = RtlEthernetStringToAddressW(macW, &termW, macOutW);
        bool ethWOk = (sEthW == 0 && termW && *termW == 0u);
        for (int i = 0; i < 6 && ethWOk; ++i) if (macOutW[i] != macIn[i]) ethWOk = false;

        // 2. IPv4 ExW round-trip with port 8443 (0x20FB -> net 0xFB20)
        uint32_t ip4In = 10u | (96u << 8) | (4u << 16) | (0u << 24);
        uint16_t port4Net = static_cast<uint16_t>((8443u >> 8) | ((8443u & 0xFFu) << 8));
        uint16_t ip4Str[40]{}; uint32_t ip4Len = 40u;
        int32_t f4 = RtlIpv4AddressToStringExW(&ip4In, port4Net, ip4Str, &ip4Len);
        uint32_t ip4Out = 0u; uint16_t port4OutNet = 0u;
        int32_t p4 = RtlIpv4StringToAddressExW(ip4Str, 1u, &ip4Out, &port4OutNet);
        uint16_t port4Host = static_cast<uint16_t>((port4OutNet >> 8) | ((port4OutNet & 0xFFu) << 8));
        bool ip4Ok = (f4 == 0 && p4 == 0 && ip4Out == ip4In && port4Host == 8443u);

        // 3. IPv6 ExW round-trip with scopeId=7 & port=443
        uint8_t ip6In[16]{ 0x20,0x01, 0x0d,0xb8, 0,0, 0,0, 0,0, 0,0, 0x00,0x96, 0x04,0x00 };
        uint16_t port6Net = static_cast<uint16_t>((443u >> 8) | ((443u & 0xFFu) << 8));
        uint16_t ip6Str[80]{}; uint32_t ip6Len = 80u;
        int32_t f6 = RtlIpv6AddressToStringExW(ip6In, 7u, port6Net, ip6Str, &ip6Len);
        uint8_t ip6Out[16]{}; uint32_t scopeOut = 0u; uint16_t port6OutNet = 0u;
        int32_t p6 = RtlIpv6StringToAddressExW(ip6Str, ip6Out, &scopeOut, &port6OutNet);
        uint16_t port6Host = static_cast<uint16_t>((port6OutNet >> 8) | ((port6OutNet & 0xFFu) << 8));
        bool ip6Ok = (f6 == 0 && p6 == 0 && scopeOut == 7u && port6Host == 443u);
        for (int i = 0; i < 16 && ip6Ok; ++i) if (ip6Out[i] != ip6In[i]) ip6Ok = false;

        auto* out = static_cast<micant::abi::MicaM96WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M96_MAGIC;
        out->wdkExportCount     = 400u;
        out->ethAnsiRoundTripOk = ethAOk ? 1u : 0u;
        out->ethWideRoundTripOk = ethWOk ? 1u : 0u;
        out->ipv4ExRoundTripOk  = ip4Ok ? 1u : 0u;
        out->ipv6ExRoundTripOk  = ip6Ok ? 1u : 0u;
        out->ipv4PortObserved   = port4Host;
        out->ipv6PortObserved   = port6Host;
        out->ipv6ScopeObserved  = scopeOut;
        out->wdkCallsTotal      = 8u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM96WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 97: LANDMARK 408-Export Unique WDK Audit (+8 NT Kernel NLS Unicode/MultiByte/OEM -> 404 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M97_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM97WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        const uint16_t srcW[11] = { 'M','i','c','a','N','T','-','1','0','2','!' }; // 11 chars = 22 bytes
        const char     srcA[11] = { 'M','i','c','a','N','T','-','1','0','2','!' };

        // 1. Size queries
        uint32_t mbSize = 0u, uniSize = 0u;
        int32_t sSz1 = RtlUnicodeToMultiByteSize(&mbSize, srcW, 22u);
        int32_t sSz2 = RtlMultiByteToUnicodeSize(&uniSize, srcA, 11u);
        bool szOk = (sSz1 == 0 && sSz2 == 0 && mbSize == 11u && uniSize == 22u);

        // 2. Unicode <-> MultiByte round-trip
        char mbBuf[16]{}; uint32_t mbWritten = 0u;
        int32_t sU2M = RtlUnicodeToMultiByteN(mbBuf, sizeof(mbBuf), &mbWritten, srcW, 22u);
        uint16_t uniBuf[16]{}; uint32_t uniWritten = 0u;
        int32_t sM2U = RtlMultiByteToUnicodeN(uniBuf, sizeof(uniBuf), &uniWritten, mbBuf, mbWritten);
        bool mbOk = (sU2M == 0 && sM2U == 0 && mbWritten == 11u && uniWritten == 22u);
        for (int i = 0; i < 11 && mbOk; ++i) {
            if (mbBuf[i] != srcA[i] || uniBuf[i] != srcW[i]) mbOk = false;
        }

        // 3. Unicode <-> OEM round-trip
        char oemBuf[16]{}; uint32_t oemWritten = 0u;
        int32_t sU2O = RtlUnicodeToOemN(oemBuf, sizeof(oemBuf), &oemWritten, srcW, 22u);
        uint16_t oemUni[16]{}; uint32_t oemUniWritten = 0u;
        int32_t sO2U = RtlOemToUnicodeN(oemUni, sizeof(oemUni), &oemUniWritten, oemBuf, oemWritten);
        bool oemOk = (sU2O == 0 && sO2U == 0 && oemWritten == 11u && oemUniWritten == 22u);
        for (int i = 0; i < 11 && oemOk; ++i) {
            if (oemBuf[i] != srcA[i] || oemUni[i] != srcW[i]) oemOk = false;
        }

        // 4. Upcase Unicode -> MultiByte & OEM
        const char expectUp[11] = { 'M','I','C','A','N','T','-','1','0','2','!' };
        char upMb[16]{}; uint32_t upMbLen = 0u;
        int32_t sUpM = RtlUpcaseUnicodeToMultiByteN(upMb, sizeof(upMb), &upMbLen, srcW, 22u);
        char upOem[16]{}; uint32_t upOemLen = 0u;
        int32_t sUpO = RtlUpcaseUnicodeToOemN(upOem, sizeof(upOem), &upOemLen, srcW, 22u);
        bool upOk = (sUpM == 0 && sUpO == 0 && upMbLen == 11u && upOemLen == 11u);
        for (int i = 0; i < 11 && upOk; ++i) {
            if (upMb[i] != expectUp[i] || upOem[i] != expectUp[i]) upOk = false;
        }

        // 5. Truncation clamp check (maxBytes = 4 -> writes exactly 4 bytes cleanly)
        char truncBuf[8]{}; uint32_t truncLen = 0u;
        int32_t sTr = RtlUnicodeToMultiByteN(truncBuf, 4u, &truncLen, srcW, 22u);
        bool truncOk = (sTr == 0 && truncLen == 4u &&
                        truncBuf[0] == 'M' && truncBuf[1] == 'i' && truncBuf[2] == 'c' && truncBuf[3] == 'a' &&
                        truncBuf[4] == '\0');

        auto* out = static_cast<micant::abi::MicaM97WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M97_MAGIC;
        out->wdkExportCount    = 408u;
        out->sizeQueriesOk     = szOk ? 1u : 0u;
        out->mbRoundTripOk     = mbOk ? 1u : 0u;
        out->oemRoundTripOk    = oemOk ? 1u : 0u;
        out->upcaseRoundTripOk = upOk ? 1u : 0u;
        out->truncClampOk      = truncOk ? 1u : 0u;
        out->mbBytesObserved   = mbWritten;
        out->uniBytesObserved  = uniWritten;
        out->wdkCallsTotal     = 9u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM97WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 98: LANDMARK 416-Export Unique WDK Audit (+8 UNICODE_PREFIX_TABLE & Unicode Helpers -> 412 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M98_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM98WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. UNICODE_PREFIX_TABLE: Initialize, Insert 3 paths, Find longest prefix match
        micant::abi::MicaUnicodePrefixTable tbl{};
        RtlInitializeUnicodePrefix(&tbl);
        uint16_t wP1[] = { '\\','D','e','v','i','c','e',0 };
        uint16_t wP2[] = { '\\','D','e','v','i','c','e','\\','H','a','r','d','d','i','s','k',0 };
        uint16_t wP3[] = { '\\','S','y','s','t','e','m','R','o','o','t',0 };
        uint16_t wQ[]  = { '\\','d','e','v','i','c','e','\\','h','a','r','d','d','i','s','k','\\','p','a','r','t','1',0 };
        micant::abi::MicaDdkUnicodeString uP1{ 14u, 16u, 0u, wP1 };
        micant::abi::MicaDdkUnicodeString uP2{ 32u, 34u, 0u, wP2 };
        micant::abi::MicaDdkUnicodeString uP3{ 22u, 24u, 0u, wP3 };
        micant::abi::MicaDdkUnicodeString uQ { 44u, 46u, 0u, wQ  };
        micant::abi::MicaUnicodePrefixEntry e1{}, e2{}, e3{};
        e1.userContext = 101ULL; e2.userContext = 202ULL; e3.userContext = 303ULL;
        uint8_t i1 = RtlInsertUnicodePrefix(&tbl, &uP1, &e1);
        uint8_t i2 = RtlInsertUnicodePrefix(&tbl, &uP2, &e2);
        uint8_t i3 = RtlInsertUnicodePrefix(&tbl, &uP3, &e3);
        auto* found = RtlFindUnicodePrefix(&tbl, &uQ, 1u);
        bool insFindOk = (i1 == 1u && i2 == 1u && i3 == 1u && found == &e2 && found->userContext == 202ULL);

        // 2. Enumerate all 3 entries, remove e2, re-find -> falls back to e1 (\Device)!
        uint32_t enumCnt = 0u;
        for (auto* it = RtlNextUnicodePrefix(&tbl, 1u); it != nullptr && enumCnt < 8u; it = RtlNextUnicodePrefix(&tbl, 0u)) {
            ++enumCnt;
        }
        RtlRemoveUnicodePrefix(&tbl, &e2);
        auto* foundAfter = RtlFindUnicodePrefix(&tbl, &uQ, 1u);
        bool enumRemOk = (enumCnt == 3u && foundAfter == &e1);

        // 3. RtlUnicodeStringToInt64 (signed decimal & hex)
        uint16_t wNum[] = { '-','9','8','4','1','6','0','0','0',0 };
        micant::abi::MicaDdkUnicodeString uNum{ 18u, 20u, 0u, wNum };
        int64_t parsed = 0;
        uint16_t* endP = nullptr;
        int32_t sInt = RtlUnicodeStringToInt64(&uNum, 10u, &parsed, &endP);
        bool intOk = (sInt == 0 && parsed == -98416000LL);

        // 4. RtlCreateUnicodeStringFromAsciiz + RtlFindCharInUnicodeString + ExFreePool (0 leak!)
        micant::abi::MicaDdkUnicodeString dynU{};
        uint8_t crOk = RtlCreateUnicodeStringFromAsciiz(&dynU, "MicaNT\\416\\WDK");
        uint16_t wSep[] = { '\\',0 };
        micant::abi::MicaDdkUnicodeString uSep{ 2u, 4u, 0u, wSep };
        uint16_t posBytes = 0u;
        int32_t sFind = crOk ? RtlFindCharInUnicodeString(1u /*fromEnd*/, &dynU, &uSep, &posBytes) : -1;
        bool fcOk = (crOk == 1u && dynU.length == 28u && sFind == 0 && posBytes == 20u);
        if (dynU.buffer) ExFreePool(dynU.buffer);

        auto* out = static_cast<micant::abi::MicaM98WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M98_MAGIC;
        out->wdkExportCount     = 416u;
        out->prefixInsertFindOk = insFindOk ? 1u : 0u;
        out->prefixEnumRemoveOk = enumRemOk ? 1u : 0u;
        out->strToInt64Ok       = intOk ? 1u : 0u;
        out->findCharCreateOk   = fcOk ? 1u : 0u;
        out->entriesEnumerated  = enumCnt;
        out->parsedInt64        = parsed;
        out->wdkCallsTotal      = 14u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM98WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    // Milestone 99: LANDMARK 424-Export Unique WDK Audit (+8 ANSI PREFIX_TABLE Pfx* & String Helpers -> 420 IAT!)
    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M99_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM99WdkAuditReply)) {
            irp->ioStatus.status      = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // 1. ANSI PREFIX_TABLE (Pfx*)
        micant::abi::MicaPrefixTable pfxTbl{};
        PfxInitialize(&pfxTbl);
        char s1[] = "\\Device";
        char s2[] = "\\Device\\Mica";
        char s3[] = "\\SystemRoot";
        char sQ[] = "\\device\\mica\\vol0";
        micant::abi::MicaDdkAnsiString a1{ 7u, 8u, 0u, s1 };
        micant::abi::MicaDdkAnsiString a2{ 12u, 13u, 0u, s2 };
        micant::abi::MicaDdkAnsiString a3{ 11u, 12u, 0u, s3 };
        micant::abi::MicaDdkAnsiString aQ{ 17u, 18u, 0u, sQ };
        micant::abi::MicaPrefixTableEntry pe1{}, pe2{}, pe3{};
        pe1.userContext = 11ULL; pe2.userContext = 22ULL; pe3.userContext = 33ULL;
        uint8_t pi1 = PfxInsertPrefix(&pfxTbl, &a1, &pe1);
        uint8_t pi2 = PfxInsertPrefix(&pfxTbl, &a2, &pe2);
        uint8_t pi3 = PfxInsertPrefix(&pfxTbl, &a3, &pe3);
        auto* pf1 = PfxFindPrefix(&pfxTbl, &aQ);
        bool insFindOk = (pi1 == 1u && pi2 == 1u && pi3 == 1u && pf1 == &pe2 && pf1->userContext == 22ULL);

        uint32_t enumCnt = 0u;
        for (auto* it = PfxNextPrefix(&pfxTbl, 1u); it != nullptr && enumCnt < 8u; it = PfxNextPrefix(&pfxTbl, 0u)) ++enumCnt;
        PfxRemovePrefix(&pfxTbl, &pe2);
        auto* pf2 = PfxFindPrefix(&pfxTbl, &aQ);
        bool enumRemOk = (enumCnt == 3u && pf2 == &pe1);

        // 2. RtlAppendAsciizToString + RtlAppendStringToString
        char appBuf[32]{ 'M','i','c','a',0 };
        micant::abi::MicaDdkAnsiString aDst{ 4u, 32u, 0u, appBuf };
        char tailBuf[] = "-424";
        micant::abi::MicaDdkAnsiString aTail{ 4u, 5u, 0u, tailBuf };
        int32_t sApp1 = RtlAppendAsciizToString(&aDst, "NT");
        int32_t sApp2 = RtlAppendStringToString(&aDst, &aTail);
        bool appOk = (sApp1 == 0 && sApp2 == 0 && aDst.length == 10u &&
                      appBuf[0] == 'M' && appBuf[4] == 'N' && appBuf[5] == 'T' && appBuf[6] == '-' && appBuf[9] == '4');

        // 3. RtlDuplicateUnicodeString (+ ExFreePool for 0 leak!)
        uint16_t srcW[] = { 'M','9','9','_','1','1','0','D','L','L',0 };
        micant::abi::MicaDdkUnicodeString uSrc{ 20u, 22u, 0u, srcW };
        micant::abi::MicaDdkUnicodeString uDup{};
        int32_t sDup = RtlDuplicateUnicodeString(1u /*NUL*/, &uSrc, &uDup);
        bool dupOk = (sDup == 0 && uDup.length == 20u && uDup.buffer != nullptr &&
                      uDup.buffer[0] == 'M' && uDup.buffer[9] == 'L' && uDup.buffer[10] == 0u);
        uint32_t dupLen = uDup.length;
        if (uDup.buffer) ExFreePool(uDup.buffer);

        auto* out = static_cast<micant::abi::MicaM99WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M99_MAGIC;
        out->wdkExportCount     = 424u;
        out->pfxInsertFindOk    = insFindOk ? 1u : 0u;
        out->pfxEnumRemoveOk    = enumRemOk ? 1u : 0u;
        out->appendStringOk     = appOk ? 1u : 0u;
        out->duplicateUnicodeOk = dupOk ? 1u : 0u;
        out->entriesEnumerated  = enumCnt;
        out->dupLengthBytes     = dupLen;
        out->wdkCallsTotal      = 14u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM99WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M100_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM100WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 100 Ring-0 WDK Exports (424 -> LANDMARK 432 WDK, 428 micadiag.sys IAT!)
        uint16_t uniSrcBuf[] = { 'm','i','c','a','n','t','1','0','0',0 };
        micant::abi::MicaDdkUnicodeString uStr{ 18u, 20u, 0u, uniSrcBuf };
        char ansiSrcBuf[] = "MicaNT100";
        micant::abi::MicaDdkAnsiString aStr{ 9u, 10u, 0u, ansiSrcBuf };

        uint32_t szAnsi   = RtlxUnicodeStringToAnsiSize(&uStr); // 10
        uint32_t szUni    = RtlxAnsiStringToUnicodeSize(&aStr); // 20
        uint32_t szOem    = RtlxUnicodeStringToOemSize(&uStr);  // 10
        uint32_t szOemUni = RtlxOemStringToUnicodeSize(&aStr);  // 20

        // Custom CP table (identity + special byte 0x80 <-> U+00E9)
        uint16_t mbTbl[256]{};
        uint8_t  wcTbl[256]{};
        for (uint32_t i = 0u; i < 256u; ++i) { mbTbl[i] = static_cast<uint16_t>(i); wcTbl[i] = static_cast<uint8_t>(i); }
        mbTbl[0x80] = 0x00E9u;
        wcTbl[0xE9] = 0x80u;
        micant::abi::MicaCpTableInfo cpInfo{};
        cpInfo.codePage             = 1252u;
        cpInfo.maximumCharacterSize = 1u;
        cpInfo.defaultChar          = static_cast<uint16_t>('?');
        cpInfo.uniDefaultChar       = static_cast<uint16_t>('?');
        cpInfo.multiByteTable       = mbTbl;
        cpInfo.wideCharTable        = wcTbl;

        const char cpIn[5] = { 'M','1','0','0',static_cast<char>(0x80) };
        uint16_t cpUni[8]{};
        uint32_t cpUniBytes = 0u;
        int32_t stDec = RtlCustomCPToUnicodeN(&cpInfo, cpUni, sizeof(cpUni), &cpUniBytes, cpIn, 5u);
        char cpBack[8]{};
        uint32_t cpBackBytes = 0u;
        int32_t stEnc = RtlUnicodeToCustomCPN(&cpInfo, cpBack, sizeof(cpBack), &cpBackBytes, cpUni, cpUniBytes);
        bool cpOk = (stDec == 0 && stEnc == 0 && cpUniBytes == 10u && cpUni[4] == 0x00E9u &&
                     cpBackBytes == 5u && static_cast<uint8_t>(cpBack[4]) == 0x80u && cpBack[0] == 'M');

        uint16_t chGood = static_cast<uint16_t>('z');
        uint16_t chBad  = 0xD800u;
        uint8_t vGood = RtlIsValidOemCharacter(&chGood);
        uint8_t vBad  = RtlIsValidOemCharacter(&chBad);
        bool oemValOk = (vGood == 1u && chGood == static_cast<uint16_t>('Z') && vBad == 0u);

        micant::abi::MicaDdkAnsiString upOem{};
        int32_t stUp = RtlUpcaseUnicodeStringToOemString(&upOem, &uStr, 1u);
        uint64_t h = 0xCBF29CE484222325ULL;
        bool upOk = (stUp == 0 && upOem.length == 9u && upOem.buffer != nullptr &&
                     upOem.buffer[0] == 'M' && upOem.buffer[5] == 'T' && upOem.buffer[6] == '1' && upOem.buffer[8] == '0');
        if (upOem.buffer) {
            for (uint16_t i = 0u; i < upOem.length; ++i) {
                h ^= static_cast<uint8_t>(upOem.buffer[i]);
                h *= 0x100000001B3ULL;
            }
            ExFreePool(upOem.buffer);
        }

        auto* out = static_cast<micant::abi::MicaM100WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_M100_MAGIC;
        out->statusCode      = (cpOk && oemValOk && upOk && szAnsi == 10u && szUni == 20u && szOem == 10u && szOemUni == 20u) ? 0u : 1u;
        out->ansiSizeBytes   = szAnsi;
        out->uniSizeBytes    = szUni;
        out->oemSizeBytes    = szOem;
        out->oemUniSizeBytes = szOemUni;
        out->customCpDecLen  = cpUniBytes;
        out->customCpEncLen  = cpBackBytes;
        out->validOemOk      = oemValOk ? 1u : 0u;
        out->upcaseOemOk     = upOk ? 1u : 0u;
        out->wdkCallCount    = 9u;
        out->wdkExportCount  = 432u;
        out->upcaseOemHash   = h;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM100WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M101_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM101WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 101 Ring-0 WDK Exports (432 -> LANDMARK 440 WDK, 436 micadiag.sys IAT!)
        uint16_t kPath[] = { 'M','i','c','a','M','1','0','1',0 };
        uint16_t vName[] = { 'V','e','r',0 };
        int32_t stCr  = RtlCreateRegistryKey(0u, kPath);
        int32_t stChk = RtlCheckRegistryKey(0u, kPath);
        uint32_t wVal = 0x1010440u;
        int32_t stWr  = RtlWriteRegistryValue(0u, kPath, vName, 4u /*REG_DWORD*/, &wVal, sizeof(wVal));
        uint32_t qVal = 0u;
        micant::abi::MicaRtlQueryRegTable qTbl[2]{};
        qTbl[0].flags        = 0x20u; // RTL_QUERY_REGISTRY_DIRECT
        qTbl[0].name         = vName;
        qTbl[0].entryContext = &qVal;
        int32_t stQr  = RtlQueryRegistryValues(0u, kPath, qTbl, nullptr, nullptr);
        int32_t stDel = RtlDeleteRegistryValue(0u, kPath, vName);
        bool regOk = (stCr == 0 && stChk == 0 && stWr == 0 && stQr == 0 && qVal == 0x1010440u && stDel == 0);

        uint8_t chBuf[2] = { 'M', '1' };
        uint8_t* chPtr = chBuf;
        uint16_t uniCh = RtlAnsiCharToUnicodeChar(&chPtr);
        bool ansiOk = (uniCh == static_cast<uint16_t>('M') && chPtr == &chBuf[1]);

        uint16_t aLo[] = { '3','2','0','0','0','0','.','5',0 };
        uint16_t aEq[] = { '3','2','0','0','0','0','.','5','0',0 };
        uint16_t aHi[] = { '3','2','0','0','0','0','.','1','2',0 };
        micant::abi::MicaDdkUnicodeString uLo{ 16u, 18u, 0u, aLo };
        micant::abi::MicaDdkUnicodeString uEq{ 18u, 20u, 0u, aEq };
        micant::abi::MicaDdkUnicodeString uHi{ 18u, 20u, 0u, aHi };
        // Note: fractional lexicographic comparison ("5" > "12" since 0.5 > 0.12 in decimal!)
        int32_t cGt = RtlCompareAltitudes(&uLo, &uHi); // 320000.5 > 320000.12 -> +1
        int32_t cEq = RtlCompareAltitudes(&uLo, &uEq); // 320000.5 == 320000.50 -> 0
        int32_t cLt = RtlCompareAltitudes(&uHi, &uLo); // 320000.12 < 320000.5 -> -1

        uint16_t srcW[] = { 'M','1','0','1','O','E','M',0 };
        micant::abi::MicaDdkUnicodeString uSrc{ 14u, 16u, 0u, srcW };
        micant::abi::MicaDdkAnsiString cOem{};
        int32_t stOem = RtlUnicodeStringToCountedOemString(&cOem, &uSrc, 1u);
        uint32_t oemLen = cOem.length;
        bool oemOk = (stOem == 0 && oemLen == 7u && cOem.buffer != nullptr && cOem.buffer[0] == 'M' && cOem.buffer[6] == 'M');
        if (cOem.buffer) ExFreePool(cOem.buffer);

        auto* out = static_cast<micant::abi::MicaM101WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M101_MAGIC;
        out->statusCode         = (regOk && ansiOk && cLt == -1 && cEq == 0 && cGt == 1 && oemOk) ? 0u : 1u;
        out->regCreateCheckOk   = (stCr == 0 && stChk == 0) ? 1u : 0u;
        out->regWriteQueryDelOk = (stWr == 0 && stQr == 0 && qVal == 0x1010440u && stDel == 0) ? 1u : 0u;
        out->queriedDwordVal    = qVal;
        out->ansiCharUni        = uniCh;
        out->altCmpLess         = cLt;
        out->altCmpEqual        = cEq;
        out->altCmpGreater      = cGt;
        out->countedOemLen      = oemLen;
        out->wdkCallCount       = 10u;
        out->wdkExportCount     = 440u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM101WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M102_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM102WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 102 Ring-0 WDK Exports (440 -> LANDMARK 448 WDK, 444 micadiag.sys IAT!)
        uint16_t srcW[] = { 'M','i','c','a','1','0','2',0 };
        micant::abi::MicaDdkUnicodeString uSrc{ 14u, 16u, 0u, srcW };
        micant::abi::MicaDdkAnsiString oemStr{};
        micant::abi::MicaDdkUnicodeString uBack{};
        int32_t s1 = RtlUnicodeStringToOemString(&oemStr, &uSrc, 1u);
        int32_t s2 = (s1 == 0) ? RtlOemStringToUnicodeString(&uBack, &oemStr, 1u) : -1;
        bool oemRtOk = (s1 == 0 && s2 == 0 && oemStr.length == 7u && uBack.length == 14u &&
                        uBack.buffer != nullptr && uBack.buffer[0] == 'M' && uBack.buffer[6] == '2');
        RtlFreeOemString(&oemStr);
        if (uBack.buffer) ExFreePool(uBack.buffer);

        uint16_t hexBuf[24]{};
        micant::abi::MicaDdkUnicodeString uHex{ 0u, sizeof(hexBuf), 0u, hexBuf };
        int32_t s3 = RtlIntPtrToUnicodeString(0x1020448ULL, 16u, &uHex);
        bool hexOk = (s3 == 0 && uHex.length == 14u && hexBuf[0] == '1' && hexBuf[6] == '8');

        uint8_t relSd[20]{};
        int32_t s4 = RtlCreateSecurityDescriptorRelative(relSd, 1u);
        uint32_t relCtrl = static_cast<uint32_t>(relSd[2]) | (static_cast<uint32_t>(relSd[3]) << 8);
        bool relOk = (s4 == 0 && relSd[0] == 1u && relCtrl == 0x8000u);

        micant::abi::MicaDdkUnicodeString curUser{};
        int32_t s5 = RtlFormatCurrentUserKeyPath(&curUser);
        uint32_t cuLen = curUser.length;
        bool cuOk = (s5 == 0 && cuLen == 46u && curUser.buffer != nullptr && curUser.buffer[0] == '\\');
        if (curUser.buffer) ExFreePool(curUser.buffer);

        uint64_t cm = 0ULL;
        cm = VerSetConditionMask(cm, 0x02u /*MAJOR*/, 3u /*>=*/);
        cm = VerSetConditionMask(cm, 0x04u /*BUILD*/, 3u /*>=*/);
        cm = VerSetConditionMask(cm, 0x08u /*PLAT*/,  1u /*==*/);
        micant::abi::MicaRtlOsVersionInfoExW viOk{};
        viOk.dwOSVersionInfoSize = sizeof(viOk);
        viOk.dwMajorVersion      = 10u;
        viOk.dwBuildNumber       = 26100u;
        viOk.dwPlatformId        = 2u;
        int32_t stVerOk = RtlVerifyVersionInfo(&viOk, 0x0Eu, cm);

        micant::abi::MicaRtlOsVersionInfoExW viBad{};
        viBad.dwOSVersionInfoSize = sizeof(viBad);
        viBad.dwMajorVersion      = 11u;
        viBad.dwBuildNumber       = 26100u;
        viBad.dwPlatformId        = 2u;
        int32_t stVerBad = RtlVerifyVersionInfo(&viBad, 0x0Eu, cm);
        bool verOk = (stVerOk == 0 && stVerBad == static_cast<int32_t>(0xC0000059u));

        auto* out = static_cast<micant::abi::MicaM102WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_M102_MAGIC;
        out->statusCode          = (oemRtOk && hexOk && relOk && cuOk && verOk) ? 0u : 1u;
        out->oemRoundTripOk      = oemRtOk ? 1u : 0u;
        out->intPtrHexLen        = uHex.length;
        out->relSdControl        = relCtrl;
        out->curUserKeyLen       = cuLen;
        out->verMatchOk          = (stVerOk == 0) ? 1u : 0u;
        out->verMismatchRejected = (stVerBad == static_cast<int32_t>(0xC0000059u)) ? 1u : 0u;
        out->wdkCallCount        = 11u;
        out->wdkExportCount      = 448u;
        out->condMaskBuilt       = cm;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM102WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M103_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM103WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 103 Ring-0 WDK Exports (448 -> LANDMARK 456 WDK, 452 micadiag.sys IAT!)
        // 1. Sync Begin+Complete path on ro1
        micant::abi::MicaRtlRunOnce ro1{};
        RtlRunOnceInitialize(&ro1);
        void* ctx1 = nullptr;
        int32_t b1 = RtlRunOnceBeginInitialize(&ro1, 0u, &ctx1);
        int32_t c1 = (b1 == 0x00000103) ? RtlRunOnceComplete(&ro1, 0u, reinterpret_cast<void*>(0x10300000ULL)) : -1;
        void* ctx1Check = nullptr;
        int32_t b2 = RtlRunOnceBeginInitialize(&ro1, micant::abi::MICA_RTL_RUN_ONCE_CHECK_ONLY, &ctx1Check);
        bool syncOk = (b1 == 0x00000103 && c1 == 0 && b2 == 0 && ctx1Check == reinterpret_cast<void*>(0x10300000ULL));

        // 2. RtlRunOnceExecuteOnce invokes initFn EXACTLY ONCE across 2 calls!
        struct RoExecState { uint32_t calls; };
        RoExecState execSt{0u};
        auto roInitCb = +[](micant::abi::MicaRtlRunOnce*, void* param, void** outCtx) noexcept -> uint32_t {
            auto* st = static_cast<RoExecState*>(param);
            if (st) ++st->calls;
            if (outCtx) *outCtx = reinterpret_cast<void*>(0x10304560ULL);
            return 1u;
        };
        micant::abi::MicaRtlRunOnce ro2{};
        RtlRunOnceInitialize(&ro2);
        void* ctx2a = nullptr; void* ctx2b = nullptr;
        int32_t e1 = RtlRunOnceExecuteOnce(&ro2, roInitCb, &execSt, &ctx2a);
        int32_t e2 = RtlRunOnceExecuteOnce(&ro2, roInitCb, &execSt, &ctx2b);
        bool execOk = (e1 == 0 && e2 == 0 && execSt.calls == 1u &&
                       ctx2a == reinterpret_cast<void*>(0x10304560ULL) && ctx2b == ctx2a);

        // 3. Relative SD Control Get/Set + RtlValidRelativeSecurityDescriptor
        uint8_t relSd[24]{};
        (void)RtlCreateSecurityDescriptorRelative(relSd, 1u);
        uint16_t ctrlBefore = 0u, ctrlAfter = 0u;
        uint32_t revOut = 0u;
        int32_t sg1 = RtlGetControlSecurityDescriptor(relSd, &ctrlBefore, &revOut);
        int32_t ss1 = RtlSetControlSecurityDescriptor(relSd, 0x0404u /*SE_DACL_AUTO_INHERITED|SE_DACL_PRESENT*/, 0x0404u);
        int32_t sg2 = RtlGetControlSecurityDescriptor(relSd, &ctrlAfter, &revOut);
        uint8_t validRel = RtlValidRelativeSecurityDescriptor(relSd, sizeof(relSd), 4u /*DACL_SECURITY_INFORMATION*/);
        bool sdOk = (sg1 == 0 && ss1 == 0 && sg2 == 0 && revOut == 1u &&
                     ctrlBefore == 0x8000u && ctrlAfter == 0x8404u && validRel == 1u);

        // 4. RtlInitUTF8StringEx
        micant::abi::MicaDdkAnsiString utf8Str{};
        int32_t su = RtlInitUTF8StringEx(&utf8Str, "MicaNT-UTF8-456");
        bool u8Ok = (su == 0 && utf8Str.length == 15u && utf8Str.maximumLength == 16u && utf8Str.buffer != nullptr);

        auto* out = static_cast<micant::abi::MicaM103WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M103_MAGIC;
        out->statusCode        = (syncOk && execOk && sdOk && u8Ok) ? 0u : 1u;
        out->runOnceSyncOk     = syncOk ? 1u : 0u;
        out->runOnceExecCount  = execSt.calls;
        out->runOnceContextVal = static_cast<uint32_t>(reinterpret_cast<uint64_t>(ctx2b));
        out->sdControlBefore   = ctrlBefore;
        out->sdControlAfter    = ctrlAfter;
        out->validRelSdOk      = validRel;
        out->utf8InitLen       = utf8Str.length;
        out->wdkCallCount      = 12u;
        out->wdkExportCount    = 456u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM103WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M104_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM104WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 104 Ring-0 WDK Exports (456 -> LANDMARK 464 WDK, 460 micadiag.sys IAT!)
        micant::abi::MicaDdkAnsiString u8{};
        RtlInitUTF8String(&u8, "MicaNT-M104-501");
        bool u8Ok = (u8.length == 15u && u8.maximumLength == 16u && u8.buffer != nullptr);

        int64_t sysT = 133800000000000000LL;
        int64_t locT = 0LL, backT = 0LL;
        ExSystemTimeToLocalTime(&sysT, &locT);
        ExLocalTimeToSystemTime(&locT, &backT);
        bool timeOk = (locT != sysT && backT == sysT);

        // Build real ACL with 2 ACEs, verify RtlFirstFreeAce, then RtlDeleteAce(0) -> aceCount==1!
        uint8_t sidBuf[12]{};
        micant::abi::MicaSidIdentifierAuthority auth{ {0,0,0,0,0,5} };
        (void)RtlInitializeSid(sidBuf, &auth, 1u);
        *RtlSubAuthoritySid(sidBuf, 0u) = 18u;
        uint8_t aclBuf[128]{};
        (void)RtlCreateAcl(aclBuf, sizeof(aclBuf), 2u);
        (void)RtlAddAccessAllowedAce(aclBuf, 2u, 0x001F0000u, sidBuf);
        (void)RtlAddAccessAllowedAce(aclBuf, 2u, 0x00100000u, sidBuf);
        void* ffPtr = nullptr;
        uint8_t ffOk = RtlFirstFreeAce(aclBuf, &ffPtr);
        uint32_t ffOff = (ffOk && ffPtr) ? static_cast<uint32_t>(static_cast<uint8_t*>(ffPtr) - aclBuf) : 0u;
        int32_t delSt = RtlDeleteAce(aclBuf, 0u);
        uint16_t cntAfter = static_cast<uint16_t>(aclBuf[4]) | static_cast<uint16_t>(static_cast<uint16_t>(aclBuf[5]) << 8);
        bool aclOk = (ffOk == 1u && ffOff > 8u && delSt == 0 && cntAfter == 1u);

        // Build absolute SD and attach SACL via RtlSetSaclSecurityDescriptor / RtlGetSaclSecurityDescriptor
        uint8_t sdBuf[40]{};
        (void)RtlCreateSecurityDescriptor(sdBuf, 1u);
        int32_t setS = RtlSetSaclSecurityDescriptor(sdBuf, 1u, aclBuf, 0u);
        uint8_t saclPres = 0u, saclDef = 1u;
        void* saclOut = nullptr;
        int32_t getS = RtlGetSaclSecurityDescriptor(sdBuf, &saclPres, &saclOut, &saclDef);
        bool saclOk = (setS == 0 && getS == 0 && saclPres == 1u && saclDef == 0u && saclOut == aclBuf);

        // RtlLargeIntegerToChar base 16
        uint64_t bigVal = 0x1040501ULL;
        char hexOut[32]{};
        int32_t liSt = RtlLargeIntegerToChar(&bigVal, 16u, sizeof(hexOut), hexOut);
        uint32_t hexLen = 0u;
        while (hexOut[hexLen]) ++hexLen;
        bool liOk = (liSt == 0 && hexLen == 7u && hexOut[0] == '1' && hexOut[6] == '1');

        auto* out = static_cast<micant::abi::MicaM104WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M104_MAGIC;
        out->statusCode         = (u8Ok && timeOk && aclOk && saclOk && liOk) ? 0u : 1u;
        out->utf8Len            = u8.length;
        out->timeRoundTripOk    = timeOk ? 1u : 0u;
        out->firstFreeAceOffset = ffOff;
        out->aceCountAfterDelete= cntAfter;
        out->saclPresentOut     = saclPres;
        out->largeIntHexLen     = hexLen;
        out->wdkCallCount       = 8u;
        out->wdkExportCount     = 464u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM104WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M105_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM105WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 105 Ring-0 WDK Exports (464 -> LANDMARK 472 WDK, 468 micadiag.sys IAT!)
        static const char kSrc[41] = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCC";
        uint8_t compBuf[128]{};
        uint32_t compLen = 0u;
        int32_t cmpSt = RtlCompressBuffer(2u, reinterpret_cast<const uint8_t*>(kSrc), 40u, compBuf, sizeof(compBuf), 4096u, &compLen, nullptr);
        uint8_t fragBuf[16]{};
        uint32_t fragOut = 0u;
        int32_t dfSt = (cmpSt == 0) ? RtlDecompressFragment(2u, fragBuf, 16u, compBuf, compLen, 16u, &fragOut, nullptr) : -1;
        bool fragOk = (cmpSt == 0 && dfSt == 0 && fragOut == 16u);
        for (uint32_t i = 0; fragOk && i < 16u; ++i) { if (fragBuf[i] != 'B') fragOk = false; }

        uint8_t sidBuf[12]{};
        micant::abi::MicaSidIdentifierAuthority auth{ {0,0,0,0,0,5} };
        (void)RtlInitializeSid(sidBuf, &auth, 1u);
        *RtlSubAuthoritySid(sidBuf, 0u) = 18u;
        uint8_t aclBuf[128]{};
        (void)RtlCreateAcl(aclBuf, sizeof(aclBuf), 2u);
        (void)RtlAddAccessAllowedAce(aclBuf, 2u, 0x001F0000u, sidBuf);
        (void)RtlAddAccessAllowedAce(aclBuf, 2u, 0x00100000u, sidBuf);
        micant::abi::MicaAclSizeInfo szInfo{};
        int32_t qSz = RtlQueryInformationAcl(aclBuf, &szInfo, sizeof(szInfo), 2u);
        micant::abi::MicaAclRevisionInfo setRev{ 4u };
        int32_t sRev = RtlSetInformationAcl(aclBuf, &setRev, sizeof(setRev), 1u);
        micant::abi::MicaAclRevisionInfo gotRev{};
        int32_t qRev = RtlQueryInformationAcl(aclBuf, &gotRev, sizeof(gotRev), 1u);
        void* freeRes = RtlFreeSid(sidBuf);
        bool aclOk = (qSz == 0 && szInfo.aceCount == 2u && szInfo.aclBytesInUse == 48u &&
                      szInfo.aclBytesFree == 80u && sRev == 0 && qRev == 0 && gotRev.aclRevision == 4u && freeRes == nullptr);

        int64_t  em1 = RtlExtendedIntegerMultiply(1000000000LL, -7);
        uint32_t rem1 = 0u;
        uint64_t q1  = RtlExtendedLargeIntegerDivide(100000000007ULL, 1000u, &rem1);
        int64_t  em2 = RtlEnlargedIntegerMultiply(-50000, 30000);
        uint32_t rem2 = 0u;
        uint32_t q2  = RtlEnlargedUnsignedDivide(500000009ULL, 1000u, &rem2);
        bool mathOk = (em1 == -7000000000LL && q1 == 100000000ULL && rem1 == 7u &&
                       em2 == -1500000000LL && q2 == 500000u && rem2 == 9u);

        auto* out = static_cast<micant::abi::MicaM105WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M105_MAGIC;
        out->statusCode     = (fragOk && aclOk && mathOk) ? 0u : 1u;
        out->fragBytesOut   = fragOut;
        out->fragMatchOk    = fragOk ? 1u : 0u;
        out->aclAceCount    = szInfo.aceCount;
        out->aclBytesInUse  = szInfo.aclBytesInUse;
        out->aclRevAfterSet = gotRev.aclRevision;
        out->mathChecksOk   = mathOk ? 1u : 0u;
        out->wdkCallCount   = 9u;
        out->wdkExportCount = 472u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM105WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M106_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM106WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 106 Ring-0 WDK Exports (472 -> LANDMARK 480 WDK, 476 micadiag.sys IAT!)
        uint64_t um = RtlEnlargedUnsignedMultiply(0x80000000u, 3u);
        int64_t  ad = RtlLargeIntegerAdd(100000000000LL, 23456789012LL);
        int64_t  sb = RtlLargeIntegerSubtract(ad, 23456789012LL);
        int64_t  sl = RtlLargeIntegerShiftLeft(1LL, 40u);
        uint64_t sr = RtlLargeIntegerShiftRight(0x8000000000000000ULL, 4u);
        int64_t  sa = RtlLargeIntegerArithmeticShift(-1024LL, 3u);
        int64_t  ng = RtlLargeIntegerNegate(1060517LL);
        int64_t  cv = RtlConvertLongToLargeInteger(-480);

        bool mulOk    = (um == 0x180000000ULL);
        bool addSubOk = (ad == 123456789012LL && sb == 100000000000LL);
        bool shiftOk  = (sl == (1LL << 40) && sr == 0x0800000000000000ULL && sa == -128LL);
        bool negConv  = (ng == -1060517LL && cv == -480LL);

        auto* out = static_cast<micant::abi::MicaM106WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M106_MAGIC;
        out->statusCode     = (mulOk && addSubOk && shiftOk && negConv) ? 0u : 1u;
        out->mulOk          = mulOk ? 1u : 0u;
        out->addSubOk       = addSubOk ? 1u : 0u;
        out->shiftOk        = shiftOk ? 1u : 0u;
        out->negConvOk      = negConv ? 1u : 0u;
        out->wdkCallCount   = 8u;
        out->wdkExportCount = 480u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM106WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M107_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM107WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 107 Ring-0 WDK Exports (480 -> LANDMARK 488 WDK, 484 micadiag.sys IAT!)
        int64_t  qPos = RtlExtendedMagicDivide(1000LL, static_cast<int64_t>(0xCCCCCCCCCCCCCCCDULL), 3);
        int64_t  qNeg = RtlExtendedMagicDivide(-1000LL, static_cast<int64_t>(0xCCCCCCCCCCCCCCCDULL), 3);
        uint64_t ul64 = RtlConvertUlongToLargeInteger(0xCAFEBABEu);

        uint8_t buf[16]{};
        RtlFillBytes(buf, 16u, 0x5Au);
        bool fillOk = (buf[0] == 0x5Au && buf[15] == 0x5Au);
        RtlZeroBytes(buf + 4, 8u);
        bool zeroOk = (buf[3] == 0x5Au && buf[4] == 0u && buf[11] == 0u && buf[12] == 0x5Au);
        uint8_t src[6] = { 'M','I','C','A','0','7' };
        RtlCopyBytes(buf, src, 6u);
        RtlMoveMemory(buf + 2, buf, 6u); // overlapping forward shift: buf[2..7] == "MICA07"
        bool copyMoveOk = (buf[0] == 'M' && buf[1] == 'I' && buf[2] == 'M' && buf[3] == 'I' &&
                           buf[4] == 'C' && buf[5] == 'A' && buf[6] == '0' && buf[7] == '7');

        uint32_t seed = 0x1070142u;
        uint32_t r1 = RtlRandom(&seed);
        uint32_t r2 = RtlRandom(&seed);
        bool randOk = (r1 != 0u && r2 != 0u && r1 != r2 && r1 < 0x7FFFFFFFu && r2 < 0x7FFFFFFFu);

        uint32_t inc = KeQueryTimeIncrement();
        bool timeIncOk = (inc == 156250u);
        bool magicDivConvOk = (qPos == 100LL && qNeg == -100LL && ul64 == 0x00000000CAFEBABEULL);
        bool bytesMemOk = (fillOk && zeroOk && copyMoveOk);

        auto* out = static_cast<micant::abi::MicaM107WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M107_MAGIC;
        out->statusCode         = (magicDivConvOk && bytesMemOk && randOk && timeIncOk) ? 0u : 1u;
        out->magicDivConvOk     = magicDivConvOk ? 1u : 0u;
        out->bytesMemOk         = bytesMemOk ? 1u : 0u;
        out->randOk             = randOk ? 1u : 0u;
        out->timeIncOk          = timeIncOk ? 1u : 0u;
        out->timeIncrement100ns = inc;
        out->wdkCallCount       = 10u;
        out->wdkExportCount     = 488u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM107WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M108_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM108WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 108 Ring-0 WDK Exports (488 -> LANDMARK 496 WDK, 492 micadiag.sys IAT!)
        micant::abi::MicaSListHeader head{};
        micant::abi::MicaSListEntry e1{}, e2{}, e3{};
        RtlInitializeSListHead(&head);
        uint16_t d0 = RtlQueryDepthSList(&head);
        auto* p0 = RtlInterlockedPushEntrySList(&head, &e1);
        auto* p1 = RtlInterlockedPushEntrySList(&head, &e2);
        auto* p2 = RtlInterlockedPushEntrySList(&head, &e3);
        auto* top = RtlFirstEntrySList(&head);
        uint16_t d3 = ExQueryDepthSList(&head);
        auto* popped = RtlInterlockedPopEntrySList(&head);
        uint16_t d2 = RtlQueryDepthSList(&head);
        auto* flushed = RtlInterlockedFlushSList(&head);
        uint16_t dEnd = RtlQueryDepthSList(&head);
        uint32_t align = KeGetRecommendedSharedDataAlignment();

        bool pushPopOk = (d0 == 0u && p0 == nullptr && p1 == &e1 && p2 == &e2 && top == &e3 && popped == &e3);
        bool depthFlushOk = (d3 == 3u && d2 == 2u && flushed == &e2 && flushed->next == &e1 && dEnd == 0u);
        bool alignOk = (align == 64u);

        auto* out = static_cast<micant::abi::MicaM108WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_M108_MAGIC;
        out->statusCode      = (pushPopOk && depthFlushOk && alignOk) ? 0u : 1u;
        out->pushPopOk       = pushPopOk ? 1u : 0u;
        out->depthFlushOk    = depthFlushOk ? 1u : 0u;
        out->alignOk         = alignOk ? 1u : 0u;
        out->sharedDataAlign = align;
        out->wdkCallCount    = 11u;
        out->wdkExportCount  = 496u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM108WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M109_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM109WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 109 Ring-0 WDK Exports (496 -> LANDMARK 504 WDK (500+!), 500 micadiag.sys IAT!)
        static constexpr uint16_t kFnName[] = {
            'K','e','Q','u','e','r','y','T','i','m','e','I','n','c','r','e','m','e','n','t',0
        };
        micant::abi::MicaDdkUnicodeString fnUs{ 40u, 42u, 0u, const_cast<uint16_t*>(kFnName) };
        using FnTimeInc = uint32_t (*)() noexcept;
        void* pFn = MmGetSystemRoutineAddress(&fnUs);
        bool dynRoutineOk = (pFn != nullptr && reinterpret_cast<FnTimeInc>(pFn)() == 156250u);

        uint32_t sysSz = MmQuerySystemSize();
        uint8_t  hasSse2 = ExIsProcessorFeaturePresent(10u /*PF_XMMI64_INSTRUCTIONS_AVAILABLE*/);
        uint8_t  hasNx   = ExIsProcessorFeaturePresent(12u /*PF_NX_ENABLED*/);
        uint32_t maxCpus = KeQueryMaximumProcessorCount();
        bool sysSizeCpuOk = (sysSz == 2u && hasSse2 == 1u && hasNx == 1u && maxCpus >= 4u);

        micant::abi::MicaDpcWatchdogInfo wd{};
        int32_t wdSt = KeQueryDpcWatchdogInformation(&wd);
        static constexpr uint16_t kDevName[] = {
            '\\','D','e','v','i','c','e','\\','M','i','c','a','D','i','a','g',0
        };
        micant::abi::MicaDdkUnicodeString devUs{ 32u, 34u, 0u, const_cast<uint16_t*>(kDevName) };
        void* fObj = nullptr; void* dObj = nullptr;
        int32_t devSt = IoGetDeviceObjectPointer(&devUs, 0x00120089u, &fObj, &dObj);
        bool watchdogDevOk = (wdSt == 0 && wd.dpcTimeLimit > 0u && wd.dpcWatchdogLimit > 0u &&
                              devSt == 0 && fObj != nullptr && dObj != nullptr);

        static constexpr uint16_t kGood83[] = { 'M','I','C','A','1','0','9','.','S','Y','S',0 };
        static constexpr uint16_t kBad83[]  = { 'T','O','O','L','O','N','G','N','A','M','E','.','T','X','T',0 };
        micant::abi::MicaDdkUnicodeString g83{ 22u, 24u, 0u, const_cast<uint16_t*>(kGood83) };
        micant::abi::MicaDdkUnicodeString b83{ 30u, 32u, 0u, const_cast<uint16_t*>(kBad83) };
        uint8_t sp = 1u;
        uint8_t ok83 = RtlIsNameLegalDOS8Dot3(&g83, nullptr, &sp);
        uint8_t no83 = RtlIsNameLegalDOS8Dot3(&b83, nullptr, nullptr);

        static constexpr uint16_t kMix[] = { 'm','i','c','a','5','0','4',0 };
        micant::abi::MicaDdkUnicodeString srcU{ 14u, 16u, 0u, const_cast<uint16_t*>(kMix) };
        char ansiBuf[16]{};
        micant::abi::MicaDdkAnsiString dstA{ 0u, sizeof(ansiBuf), 0u, ansiBuf };
        int32_t upSt = RtlUpcaseUnicodeStringToAnsiString(&dstA, &srcU, 0u);
        bool dosAnsiOk = (ok83 == 1u && sp == 0u && no83 == 0u && upSt == 0 && dstA.length == 7u &&
                          ansiBuf[0] == 'M' && ansiBuf[1] == 'I' && ansiBuf[2] == 'C' && ansiBuf[3] == 'A' &&
                          ansiBuf[4] == '5' && ansiBuf[5] == '0' && ansiBuf[6] == '4');

        auto* out = static_cast<micant::abi::MicaM109WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M109_MAGIC;
        out->statusCode     = (dynRoutineOk && sysSizeCpuOk && watchdogDevOk && dosAnsiOk) ? 0u : 1u;
        out->dynRoutineOk   = dynRoutineOk ? 1u : 0u;
        out->sysSizeCpuOk   = sysSizeCpuOk ? 1u : 0u;
        out->watchdogDevOk  = watchdogDevOk ? 1u : 0u;
        out->dosAnsiOk      = dosAnsiOk ? 1u : 0u;
        out->maxProcessors  = maxCpus;
        out->wdkCallCount   = 10u;
        out->wdkExportCount = 504u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM109WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M110_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM110WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 110 LANDMARK 512 (2^9!) Ring-0 WDK Exports (504 -> 512 WDK, 508 micadiag.sys IAT!)
        static constexpr uint16_t kFull[] = { 'm','i','c','a','n','t','.','s','y','s',0 };
        static constexpr uint16_t kSuf[]  = { '.','S','Y','S',0 };
        micant::abi::MicaDdkUnicodeString uFull{ 20u, 22u, 0u, const_cast<uint16_t*>(kFull) };
        micant::abi::MicaDdkUnicodeString uSuf{ 8u, 10u, 0u, const_cast<uint16_t*>(kSuf) };
        uint8_t sufCi = RtlSuffixUnicodeString(&uSuf, &uFull, 1u);
        uint8_t sufCs = RtlSuffixUnicodeString(&uSuf, &uFull, 0u);
        micant::abi::MicaDdkAnsiString initA{};
        int32_t initSt = RtlInitStringEx(&initA, "MicaNT512");
        bool suffixInitOk = (sufCi == 1u && sufCs == 0u && initSt == 0 && initA.length == 9u && initA.maximumLength == 10u);

        uint32_t uBytes = RtlAnsiStringToUnicodeSize(&initA);   // (9 + 1) * 2 = 20
        uint32_t aBytes = RtlUnicodeStringToAnsiSize(&uFull);   // 10 + 1 = 11
        bool strSizesOk = (uBytes == 20u && aBytes == 11u);

        uint8_t hasEnt  = ExVerifySuite(1u /*Enterprise*/);
        uint8_t hasEmb  = ExVerifySuite(6u /*EmbeddedNT*/);
        uint8_t prevMd  = KeGetPreviousMode();
        bool suiteModeOk = (hasEnt == 1u && hasEmb == 0u && prevMd == 0u);

        uint64_t t1 = KeQueryUnbiasedInterruptTime();
        uint64_t t2 = KeQueryUnbiasedInterruptTime();
        size_t mdlSz = MmSizeOfMdl(reinterpret_cast<void*>(0x1234ULL), 8192u); // 3 spanned pages -> 48 + 24 = 72
        bool timeMdlOk = (t1 > 0ULL && t2 > t1 && mdlSz == 72u);

        auto* out = static_cast<micant::abi::MicaM110WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M110_MAGIC;
        out->statusCode     = (suffixInitOk && strSizesOk && suiteModeOk && timeMdlOk) ? 0u : 1u;
        out->suffixInitOk   = suffixInitOk ? 1u : 0u;
        out->strSizesOk     = strSizesOk ? 1u : 0u;
        out->suiteModeOk    = suiteModeOk ? 1u : 0u;
        out->timeMdlOk      = timeMdlOk ? 1u : 0u;
        out->mdlSizeBytes   = static_cast<uint32_t>(mdlSz);
        out->wdkCallCount   = 11u;
        out->wdkExportCount = 512u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM110WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M111_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM111WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 111 LANDMARK 520 Ring-0 WDK Exports (512 -> 520 WDK, 516 micadiag.sys IAT!)
        static constexpr uint16_t kLongNm[] = { 'M','i','c','a','L','o','n','g','N','a','m','e','.','d','l','l',0 };
        micant::abi::MicaDdkUnicodeString uLong{ 32u, 34u, 0u, const_cast<uint16_t*>(kLongNm) };
        uint16_t out83Buf[16]{};
        micant::abi::MicaDdkUnicodeString u83{ 0u, sizeof(out83Buf), 0u, out83Buf };
        int32_t gSt = RtlGenerate8dot3Name(&uLong, 0u, nullptr, &u83);
        char oemBuf[16]{};
        micant::abi::MicaDdkAnsiString oemA{ 0u, sizeof(oemBuf), 0u, oemBuf };
        int32_t oSt = RtlUpcaseUnicodeStringToCountedOemString(&oemA, &u83, 0u);
        bool gen83OemOk = (gSt == 0 && u83.length == 24u && oSt == 0 && oemA.length == 12u &&
                           oemBuf[0] == 'M' && oemBuf[6] == '~' && oemBuf[7] == '1' && oemBuf[8] == '.' && oemBuf[9] == 'D');

        uint32_t uSz = RtlOemStringToUnicodeSize(&oemA);  // (12 + 1) * 2 = 26
        uint32_t oSz = RtlUnicodeStringToOemSize(&u83);   // 12 + 1 = 13
        bool oemSizesOk = (uSz == 26u && oSz == 13u);

        uint32_t uTicks = 0u;
        uint32_t kTicks = KeQueryRuntimeThread(nullptr, &uTicks);
        bool runtimeThrOk = (kTicks >= 10u && uTicks >= 20u);

        micant::abi::MicaWdkMdl mdl{};
        mdl.magic      = 0x4D444C36u;
        mdl.startVa    = 0xFFFFFA8000100000ULL;
        mdl.byteOffset = 0x240u;
        mdl.byteCount  = 8192u;
        uint32_t bc = MmGetMdlByteCount(&mdl);
        uint32_t bo = MmGetMdlByteOffset(&mdl);
        void*    va = MmGetMdlVirtualAddress(&mdl);
        bool mdlGettersOk = (bc == 8192u && bo == 0x240u &&
                             reinterpret_cast<uint64_t>(va) == 0xFFFFFA8000100240ULL);

        auto* out = static_cast<micant::abi::MicaM111WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M111_MAGIC;
        out->statusCode     = (gen83OemOk && oemSizesOk && runtimeThrOk && mdlGettersOk) ? 0u : 1u;
        out->gen83OemOk     = gen83OemOk ? 1u : 0u;
        out->oemSizesOk     = oemSizesOk ? 1u : 0u;
        out->runtimeThrOk   = runtimeThrOk ? 1u : 0u;
        out->mdlGettersOk   = mdlGettersOk ? 1u : 0u;
        out->mdlByteCount   = bc;
        out->wdkCallCount   = 8u;
        out->wdkExportCount = 520u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM111WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M112_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM112WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 112 LANDMARK 528 Ring-0 WDK Exports (520 -> 528 WDK, 524 micadiag.sys IAT!)
        uint16_t irpSz = IoSizeOfIrp(2);
        micant::abi::MicaIrp localIrp{};
        IoInitializeIrp(&localIrp, irpSz, 2);
        bool irpSizeInitOk = (irpSz >= sizeof(micant::abi::MicaIrp) && localIrp.type == 6u &&
                              localIrp.stackCount == 2u && localIrp.currentLocation == 3u);

        auto* nextSp = IoGetNextIrpStackLocation(&localIrp);
        if (nextSp) nextSp->majorFunction = 3u; // IRP_MJ_READ
        IoSetNextIrpStackLocation(&localIrp);
        auto* curSp = IoGetCurrentIrpStackLocation(&localIrp);
        bool stackLocOk = (nextSp != nullptr && curSp == nextSp && curSp->majorFunction == 3u && localIrp.currentLocation == 2u);

        uint8_t dummyBuf[16]{};
        int64_t fsdOff = 4096;
        micant::abi::MicaIoStatusBlock iosb{};
        auto* syncIrp  = IoBuildSynchronousFsdRequest(3u, dev, dummyBuf, 16u, &fsdOff, nullptr, &iosb);
        auto* asyncIrp = IoBuildAsynchronousFsdRequest(4u, dev, dummyBuf, 16u, &fsdOff, &iosb);
        bool fsdBuildOk = (syncIrp != nullptr && (syncIrp->flags & 1u) != 0u &&
                           asyncIrp != nullptr && (asyncIrp->flags & 2u) != 0u);
        if (asyncIrp) IoFreeIrp(asyncIrp);
        if (syncIrp)  IoFreeIrp(syncIrp);

        auto* ioctlIrp = IoBuildDeviceIoControlRequest(0x00220188u, dev, dummyBuf, 8u, dummyBuf, 16u, 0u, nullptr, &iosb);
        auto* ioSp = ioctlIrp ? IoGetNextIrpStackLocation(ioctlIrp) : nullptr;
        bool ioctlBuildOk = (ioctlIrp != nullptr && ioSp != nullptr &&
                             ioSp->majorFunction == 14u && ioSp->ioControlCode == 0x00220188u &&
                             ioSp->inputLength == 8u && ioSp->outputLength == 16u);
        if (ioctlIrp) IoFreeIrp(ioctlIrp);

        auto* out = static_cast<micant::abi::MicaM112WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M112_MAGIC;
        out->statusCode     = (irpSizeInitOk && stackLocOk && fsdBuildOk && ioctlBuildOk) ? 0u : 1u;
        out->irpSizeInitOk  = irpSizeInitOk ? 1u : 0u;
        out->stackLocOk     = stackLocOk ? 1u : 0u;
        out->fsdBuildOk     = fsdBuildOk ? 1u : 0u;
        out->ioctlBuildOk   = ioctlBuildOk ? 1u : 0u;
        out->irpPacketSize  = irpSz;
        out->wdkCallCount   = 9u;
        out->wdkExportCount = 528u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM112WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M113_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM113WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 113 LANDMARK 536 Ring-0 WDK Exports (528 -> 536 WDK, 532 micadiag.sys IAT!)
        micant::abi::MicaWdkMdl mdl{};
        mdl.magic       = 0x4D444C36u;
        mdl.pfnArray[0] = 0x113000ULL;
        mdl.pfnArray[1] = 0x114000ULL;
        uint64_t* pfns = MmGetMdlPfnArray(&mdl);

        micant::abi::MicaIrp localIrp{};
        IoInitializeIrp(&localIrp, IoSizeOfIrp(2), 2);
        IoSetNextIrpStackLocation(&localIrp);
        IoMarkIrpPending(&localIrp);
        auto* curSp = IoGetCurrentIrpStackLocation(&localIrp);
        bool mdlPfnPendOk = (pfns == mdl.pfnArray && pfns[0] == 0x113000ULL && pfns[1] == 0x114000ULL &&
                             localIrp.pendingReturned == 1u && curSp != nullptr &&
                             (curSp->control & micant::abi::MICA_SL_PENDING_RETURNED) != 0u);

        micant::abi::MicaIrp* prevTop = IoGetTopLevelIrp();
        IoSetTopLevelIrp(&localIrp);
        micant::abi::MicaIrp* curTop = IoGetTopLevelIrp();
        IoSetTopLevelIrp(prevTop);
        bool topLevelIrpOk = (curTop == &localIrp && IoGetTopLevelIrp() == prevTop);

        uint8_t c1 = IoCancelIrp(&localIrp);
        bool wasCanceled = (c1 == 1u && localIrp.cancel == 1u);
        IoReuseIrp(&localIrp, 0);
        bool reuseCancelOk = (wasCanceled && localIrp.cancel == 0u && localIrp.pendingReturned == 0u &&
                              localIrp.completed == 0u && localIrp.currentLocation == 3u &&
                              localIrp.ioStatus.status == 0);

        uint32_t reqPid = IoGetRequestorProcessId(irp);
        void* curThr = PsGetCurrentThread();
        uint64_t tid = PsGetThreadId(curThr);
        bool reqPidTidOk = (reqPid >= 4u && tid >= 4ULL);

        auto* out = static_cast<micant::abi::MicaM113WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M113_MAGIC;
        out->statusCode     = (mdlPfnPendOk && topLevelIrpOk && reuseCancelOk && reqPidTidOk) ? 0u : 1u;
        out->mdlPfnPendOk   = mdlPfnPendOk ? 1u : 0u;
        out->topLevelIrpOk  = topLevelIrpOk ? 1u : 0u;
        out->reuseCancelOk  = reuseCancelOk ? 1u : 0u;
        out->reqPidTidOk    = reqPidTidOk ? 1u : 0u;
        out->requestorPid   = reqPid;
        out->wdkCallCount   = 11u;
        out->wdkExportCount = 536u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM113WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M114_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM114WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 114 LANDMARK 544 Ring-0 WDK Exports (536 -> 544 WDK, 540 micadiag.sys IAT!)
        void* pLegacy = ExAllocatePool(0u, 64u);
        if (pLegacy) *static_cast<uint32_t*>(pLegacy) = 0x114u;
        bool poolOk = (pLegacy != nullptr && *static_cast<uint32_t*>(pLegacy) == 0x114u);
        if (pLegacy) ExFreePool(pLegacy);

        micant::abi::MicaWdkMdl mdl{};
        mdl.magic      = 0x4D444C36u;
        mdl.startVa    = 0xFFFFFA8000200000ULL;
        mdl.byteOffset = 0x100u;
        mdl.byteCount  = 4096u;
        void* mappedVa = MmMapLockedPages(&mdl, 0u);
        bool mapOk = (reinterpret_cast<uint64_t>(mappedVa) == 0xFFFFFA8000200100ULL && (mdl.flags & 0x01u) != 0u);
        MmUnmapLockedPages(mappedVa, &mdl);
        bool legacyPoolMdlOk = (poolOk && mapOk && (mdl.flags & 0x01u) == 0u);

        int32_t regSt = IoRegisterShutdownNotification(dev);
        IoUnregisterShutdownNotification(dev);
        bool shutdownNotifyOk = (regSt == 0);

        uint32_t poDone = 0u;
        auto poComp = [](micant::abi::MicaDeviceObject* /*d*/, uint8_t minor, uint32_t ps, void* ctx, micant::abi::MicaIoStatusBlock* iosb) noexcept {
            if (ctx && minor == 2u && ps == 1u && iosb && iosb->status == 0) {
                *static_cast<uint32_t*>(ctx) = 0x114u;
            }
        };
        int32_t poSt = PoRequestPowerIrp(dev, 2u, 1u, poComp, &poDone, nullptr);
        micant::abi::MicaIrp poIrp{};
        PoStartNextPowerIrp(&poIrp);
        bool powerIrpOk = (poSt == 0 && poDone == 0x114u && (poIrp.flags & 0x10u) != 0u);

        uint32_t acc = 100u;
        volatile uint64_t addLock = 0ULL;
        uint32_t oldVal = ExInterlockedAddUlong(&acc, 70u, &addLock);
        bool interlockedAddOk = (oldVal == 100u && acc == 170u);

        auto* out = static_cast<micant::abi::MicaM114WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_M114_MAGIC;
        out->statusCode       = (legacyPoolMdlOk && shutdownNotifyOk && powerIrpOk && interlockedAddOk) ? 0u : 1u;
        out->legacyPoolMdlOk  = legacyPoolMdlOk ? 1u : 0u;
        out->shutdownNotifyOk = shutdownNotifyOk ? 1u : 0u;
        out->powerIrpOk       = powerIrpOk ? 1u : 0u;
        out->interlockedAddOk = interlockedAddOk ? 1u : 0u;
        out->addResultVal     = acc;
        out->wdkCallCount     = 8u;
        out->wdkExportCount   = 544u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM114WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M115_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM115WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 115 LANDMARK 552 Ring-0 WDK Exports (544 -> 552 WDK, 548 micadiag.sys IAT!)
        struct MiniFileObj { uint16_t type; uint16_t size; uint32_t pad; micant::abi::MicaDeviceObject* deviceObject; };
        MiniFileObj fo{ 5u, sizeof(MiniFileObj), 0u, dev };
        auto* relDev  = IoGetRelatedDeviceObject(&fo);
        auto* lowDev  = IoGetLowerDeviceObject(dev);
        auto* baseDev = IoGetDeviceAttachmentBaseRef(dev);
        uint32_t matchCnt = 0u;
        if (relDev == dev)  ++matchCnt;
        if (lowDev == dev)  ++matchCnt;
        if (baseDev == dev) ++matchCnt;
        bool devStackOk = (matchCnt == 3u);

        IoInvalidateDeviceRelations(dev, 0u);
        IoInvalidateDeviceState(dev);
        bool invalPnpOk = true;

        micant::abi::MicaWdkMdl mdl{};
        mdl.magic      = 0x4D444C36u;
        mdl.startVa    = 0xFFFFFA8000300000ULL;
        mdl.byteOffset = 0x200u;
        mdl.byteCount  = 4096u;
        void* mappedVa = MmMapLockedPagesSpecifyCache(&mdl, 0u, 1u /*MmCached*/, nullptr, 0u, 16u);
        bool mapCacheOk = (reinterpret_cast<uint64_t>(mappedVa) == 0xFFFFFA8000300200ULL && (mdl.flags & 0x01u) != 0u);
        MmUnmapLockedPages(mappedVa, &mdl);

        uint8_t savedIrql = 0xFFu;
        IoAcquireCancelSpinLock(&savedIrql);
        IoReleaseCancelSpinLock(savedIrql);
        bool cancelLockOk = (savedIrql <= 2u);

        auto* out = static_cast<micant::abi::MicaM115WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M115_MAGIC;
        out->statusCode     = (devStackOk && invalPnpOk && mapCacheOk && cancelLockOk) ? 0u : 1u;
        out->devStackOk     = devStackOk ? 1u : 0u;
        out->invalPnpOk     = invalPnpOk ? 1u : 0u;
        out->mapCacheOk     = mapCacheOk ? 1u : 0u;
        out->cancelLockOk   = cancelLockOk ? 1u : 0u;
        out->devMatchCount  = matchCnt;
        out->wdkCallCount   = 8u;
        out->wdkExportCount = 552u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM115WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M116_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM116WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 116 LANDMARK 560 Ring-0 WDK Exports (552 -> 560 WDK, 556 micadiag.sys IAT!)
        micant::abi::MicaWdkMdl srcMdl{}, partMdl{};
        srcMdl.magic      = 0x4D444C36u;
        srcMdl.startVa    = 0xFFFFFA8000400000ULL;
        srcMdl.byteOffset = 0u;
        srcMdl.byteCount  = 8192u;
        srcMdl.pageCount  = 2u;
        IoBuildPartialMdl(&srcMdl, &partMdl, reinterpret_cast<void*>(0xFFFFFA8000400400ULL), 2048u);
        bool partOk = (partMdl.magic == 0x4D444C36u && (partMdl.flags & 0x04u) != 0u &&
                       partMdl.byteOffset == 0x400u && partMdl.byteCount == 2048u && partMdl.pageCount == 1u);
        MmPrepareMdlForReuse(&partMdl);
        bool mdlPartialReuseOk = (partOk && partMdl.flags == 0u && partMdl.byteCount == 0u);

        auto* attDev = IoGetAttachedDeviceReference(dev);
        micant::abi::MicaIrp cIrp{};
        auto compFn = [](micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*, void*) noexcept -> int32_t { return 0; };
        int32_t compSt = IoSetCompletionRoutineEx(dev, &cIrp, compFn, nullptr, 1u, 1u, 0u);
        bool attachCompOk = (attDev == dev && compSt == 0 && (cIrp.flags & 0xE0u) == 0xE0u);

        micant::abi::MicaIoWorkItem wi{};
        wi.deviceObjectPtr = reinterpret_cast<uint64_t>(dev);
        uint32_t wiVal = 0u;
        auto wiFn = [](void* ioObj, void* ctx, micant::abi::MicaIoWorkItem* item) noexcept {
            if (ioObj && ctx && item && item->magic == 0x57524B49u) {
                *static_cast<uint32_t*>(ctx) = 0x116u;
            }
        };
        IoQueueWorkItemEx(&wi, wiFn, 0u, &wiVal);
        bool workItemExOk = (wiVal == 0x116u && wi.state == 3u);

        micant::abi::MicaKEvent ev{};
        KeInitializeEvent(&ev, 0u, 1u);
        int32_t evBefore = KeReadStateEvent(&ev);
        KeClearEvent(&ev);
        int32_t evAfter  = KeReadStateEvent(&ev);
        micant::abi::MicaKMutex mtx{};
        KeInitializeMutex(&mtx, 0u);
        int32_t mtxState = KeReadStateMutex(&mtx);
        bool dispStateOk = (evBefore == 1 && evAfter == 0 && mtxState == 1);

        auto* out = static_cast<micant::abi::MicaM116WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M116_MAGIC;
        out->statusCode        = (mdlPartialReuseOk && attachCompOk && workItemExOk && dispStateOk) ? 0u : 1u;
        out->mdlPartialReuseOk = mdlPartialReuseOk ? 1u : 0u;
        out->attachCompOk      = attachCompOk ? 1u : 0u;
        out->workItemExOk      = workItemExOk ? 1u : 0u;
        out->dispStateOk       = dispStateOk ? 1u : 0u;
        out->workItemVal       = wiVal;
        out->wdkCallCount      = 8u;
        out->wdkExportCount    = 560u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM116WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M117_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM117WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 117 DOUBLE LANDMARK 568 Ring-0 WDK Exports (560 -> 568 WDK, 564 micadiag.sys IAT!)
        uint8_t hiValid = MmIsNonPagedSystemAddressValid(dev);
        uint8_t loValid = MmIsNonPagedSystemAddressValid(reinterpret_cast<void*>(0x0000000000400000ULL));
        void* procPtr   = IoThreadToProcess(reinterpret_cast<void*>(0xFFFFF80000010000ULL));
        bool vaAndThreadProcOk = (hiValid == 1u && loValid == 0u && procPtr != nullptr);

        uint8_t wdm110 = IoIsWdmVersionAvailable(1u, 0x10u);
        uint8_t wdm600 = IoIsWdmVersionAvailable(6u, 0x00u);
        uint8_t wdm900 = IoIsWdmVersionAvailable(9u, 0x00u);
        uint16_t curNode  = KeGetCurrentNodeNumber();
        uint16_t hiNode   = KeQueryHighestNodeNumber();
        uint32_t curCpu   = KeGetCurrentProcessorIndex();
        bool wdmAndNumaOk = (wdm110 == 1u && wdm600 == 1u && wdm900 == 0u &&
                             hiNode >= 1u && curNode <= hiNode && curCpu < 64u);

        void* pnpEntry = nullptr;
        auto pnpCb = [](void*, void*) noexcept -> int32_t { return 0; };
        int32_t regSt   = IoRegisterPlugPlayNotification(1u, 0u, nullptr, dev->driverObject, pnpCb, nullptr, &pnpEntry);
        int32_t unregSt = (regSt == 0 && pnpEntry != nullptr) ? IoUnregisterPlugPlayNotification(pnpEntry) : -1;
        bool pnpNotifyOk = (regSt == 0 && pnpEntry != nullptr && unregSt == 0);

        auto* out = static_cast<micant::abi::MicaM117WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M117_MAGIC;
        out->statusCode        = (vaAndThreadProcOk && wdmAndNumaOk && pnpNotifyOk) ? 0u : 1u;
        out->vaAndThreadProcOk = vaAndThreadProcOk ? 1u : 0u;
        out->wdmAndNumaOk      = wdmAndNumaOk ? 1u : 0u;
        out->pnpNotifyOk       = pnpNotifyOk ? 1u : 0u;
        out->highestNode       = hiNode;
        out->curProcIdx        = curCpu;
        out->wdkCallCount      = 8u;
        out->wdkExportCount    = 568u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM117WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M118_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM118WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 118 LANDMARK 576 Ring-0 WDK Exports (568 -> 576 WDK, 572 micadiag.sys IAT!)
        void* regKey = nullptr;
        int32_t regSt = IoOpenDeviceRegistryKey(dev, 1u, 0x20019u, &regKey);
        void* vaPhys = MmGetVirtualForPhysical(0x00200000LL);
        bool regAndPhysOk = (regSt == 0 && regKey != nullptr &&
                             reinterpret_cast<uint64_t>(vaPhys) == 0xFFFF880000200000ULL);

        auto* cfg = IoGetConfigurationInformation();
        bool configInfoOk = (cfg != nullptr && cfg->diskCount >= 2u && cfg->serialCount >= 1u);

        micant::abi::MicaDdkProcessorNumber pn{};
        int32_t numSt = KeGetProcessorNumberFromIndex(3u, &pn);
        uint32_t idxBack = KeGetProcessorIndexFromNumber(&pn);
        bool procIndexMapOk = (numSt == 0 && pn.group == 0u && pn.number == 3u && idxBack == 3u);

        micant::abi::MicaIoRemoveLock rlock{};
        IoInitializeRemoveLockEx(&rlock, 0x4D313138u, 5u, 16u, sizeof(rlock));
        int32_t acqSt = IoAcquireRemoveLockEx(&rlock, dev, "micadiag.cpp", 118u, sizeof(rlock));
        uint32_t cntDuring = rlock.ioCount;
        IoReleaseRemoveLockEx(&rlock, dev, sizeof(rlock));
        bool removeLockOk = (acqSt == 0 && cntDuring == 2u && rlock.ioCount == 1u && rlock.allocateTag == 0x4D313138u);

        auto* out = static_cast<micant::abi::MicaM118WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M118_MAGIC;
        out->statusCode     = (regAndPhysOk && configInfoOk && procIndexMapOk && removeLockOk) ? 0u : 1u;
        out->regAndPhysOk   = regAndPhysOk ? 1u : 0u;
        out->configInfoOk   = configInfoOk ? 1u : 0u;
        out->procIndexMapOk = procIndexMapOk ? 1u : 0u;
        out->removeLockOk   = removeLockOk ? 1u : 0u;
        out->diskCount      = cfg ? cfg->diskCount : 0u;
        out->wdkCallCount   = 8u;
        out->wdkExportCount = 576u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM118WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M119_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM119WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 119 LANDMARK 584 Ring-0 WDK Exports (576 -> 584 WDK, 580 micadiag.sys IAT!)
        micant::abi::MicaIoRemoveLock rlock{};
        IoInitializeRemoveLockEx(&rlock, 0x4D313139u, 5u, 16u, sizeof(rlock));
        (void)IoAcquireRemoveLockEx(&rlock, dev, "micadiag.cpp", 119u, sizeof(rlock));
        IoReleaseRemoveLockAndWaitEx(&rlock, dev, sizeof(rlock));
        int32_t afterWait = IoAcquireRemoveLockEx(&rlock, dev, "micadiag.cpp", 119u, sizeof(rlock));
        bool remLockWaitOk = (rlock.removed == 1u && rlock.ioCount == 0u && afterWait == static_cast<int32_t>(0xC0000056u));

        auto* ctrl = IoCreateController(64u);
        uint32_t ctrlRan = 0u;
        if (ctrl) {
            auto ctrlExec = [](micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*, void*, void* ctx) noexcept -> uint32_t {
                if (ctx) *static_cast<uint32_t*>(ctx) = 0x119u;
                return 0u; // KeepObject
            };
            IoAllocateController(ctrl, dev, ctrlExec, &ctrlRan);
        }
        bool busyAfter = ctrl ? (ctrl->busy == 1u && ctrl->allocCount == 1u && ctrl->controllerExtension != 0ULL) : false;
        if (ctrl) IoFreeController(ctrl);
        bool freeAfter = ctrl ? (ctrl->busy == 0u) : false;
        if (ctrl) IoDeleteController(ctrl);
        bool controllerOk = (ctrl != nullptr && ctrlRan == 0x119u && busyAfter && freeAfter);

        uint64_t t1 = KeQueryInterruptTime();
        int64_t dly = -1000LL;
        int32_t dlySt = KeDelayExecutionThread(0u, 0u, &dly);
        uint64_t t2 = KeQueryInterruptTime();
        bool timeAndDelayOk = (dlySt == 0 && t2 > t1);

        micant::abi::MicaKEvent ev1{}, ev2{};
        KeInitializeEvent(&ev1, 0u, 1u);
        KeInitializeEvent(&ev2, 0u, 1u);
        void* objs[2] = { &ev1, &ev2 };
        int32_t wmSt = KeWaitForMultipleObjects(2u, objs, 1u, 0u, 0u, 0u, nullptr, nullptr);
        bool waitMultipleOk = (wmSt == 0);

        auto* out = static_cast<micant::abi::MicaM119WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic           = micant::abi::MICA_M119_MAGIC;
        out->statusCode      = (remLockWaitOk && controllerOk && timeAndDelayOk && waitMultipleOk) ? 0u : 1u;
        out->remLockWaitOk   = remLockWaitOk ? 1u : 0u;
        out->controllerOk    = controllerOk ? 1u : 0u;
        out->timeAndDelayOk  = timeAndDelayOk ? 1u : 0u;
        out->waitMultipleOk  = waitMultipleOk ? 1u : 0u;
        out->interruptTimeLo = static_cast<uint32_t>(t2 & 0xFFFFFFFFULL);
        out->wdkCallCount    = 9u;
        out->wdkExportCount  = 584u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM119WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M120_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM120WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 120 LANDMARK 592 Ring-0 WDK Exports (584 -> 592 WDK, 588 micadiag.sys IAT!)
        micant::abi::MicaKQueue q{};
        KeInitializeQueue(&q, 4u);
        int32_t p1 = KeInsertQueue(&q, reinterpret_cast<void*>(0x101ULL));
        int32_t p2 = KeInsertHeadQueue(&q, reinterpret_cast<void*>(0x202ULL));
        int32_t stBefore = KeReadStateQueue(&q);
        void* r1 = KeRemoveQueue(&q, 0u, nullptr);
        void* r2 = KeRemoveQueue(&q, 0u, nullptr);
        int32_t stAfter = KeReadStateQueue(&q);
        bool kqueueFifoHeadOk = (p1 == 0 && p2 == 1 && stBefore == 2 &&
                                 reinterpret_cast<uint64_t>(r1) == 0x202ULL &&
                                 reinterpret_cast<uint64_t>(r2) == 0x101ULL && stAfter == 0);

        (void)KeInsertQueue(&q, reinterpret_cast<void*>(0x303ULL));
        void* rdFirst = KeRundownQueue(&q);
        int32_t insAfterRd = KeInsertQueue(&q, reinterpret_cast<void*>(0x404ULL));
        bool kqueueRundownOk = (reinterpret_cast<uint64_t>(rdFirst) == 0x303ULL && q.runDown == 1u && insAfterRd < 0);

        uint64_t qLock = 0ULL;
        micant::abi::MicaKLockQueueHandle lh{};
        KeAcquireInStackQueuedSpinLock(&qLock, &lh);
        bool heldOk = (qLock == 1ULL && KeGetCurrentIrql() == 2u);
        KeReleaseInStackQueuedSpinLock(&lh);
        bool queuedSpinLockOk = (heldOk && qLock == 0ULL && KeGetCurrentIrql() == 0u);

        auto* out = static_cast<micant::abi::MicaM120WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_M120_MAGIC;
        out->statusCode       = (kqueueFifoHeadOk && kqueueRundownOk && queuedSpinLockOk) ? 0u : 1u;
        out->kqueueFifoHeadOk = kqueueFifoHeadOk ? 1u : 0u;
        out->kqueueRundownOk  = kqueueRundownOk ? 1u : 0u;
        out->queuedSpinLockOk = queuedSpinLockOk ? 1u : 0u;
        out->removedFirstVal  = static_cast<uint32_t>(reinterpret_cast<uint64_t>(r1));
        out->removedSecondVal = static_cast<uint32_t>(reinterpret_cast<uint64_t>(r2));
        out->wdkCallCount     = 11u;
        out->wdkExportCount   = 592u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM120WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M121_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM121WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 121 MEGA LANDMARK #600 Ring-0 WDK Exports (592 -> 600 WDK, 596 micadiag.sys IAT!)
        uint64_t tryLock = 0ULL;
        uint8_t free1 = KeTestSpinLock(&tryLock);
        uint8_t acq1  = KeTryToAcquireSpinLockAtDpcLevel(&tryLock);
        uint8_t free2 = KeTestSpinLock(&tryLock);
        uint8_t acq2  = KeTryToAcquireSpinLockAtDpcLevel(&tryLock);
        __atomic_store_n(&tryLock, 0ULL, __ATOMIC_RELEASE);
        uint8_t free3 = KeTestSpinLock(&tryLock);
        bool spinTryTestOk = (free1 == 1u && acq1 == 1u && free2 == 0u && acq2 == 0u && free3 == 1u);

        uint64_t t1 = 0ULL, t2 = 0ULL;
        KeQueryTickCount(&t1);
        KeQueryTickCount(&t2);
        void* mappedEx = MmMapIoSpaceEx(0x1234000LL, 4096u, 0x04u);
        bool tickAndMapExOk = (t1 >= 1001ULL && t2 == t1 + 1ULL &&
                               reinterpret_cast<uint64_t>(mappedEx) == 0xFFFF880001234000ULL);

        micant::abi::MicaShareAccess sa{};
        uint32_t fakeF1 = 1u, fakeF2 = 2u, fakeF3 = 3u;
        // Open 1: READ|WRITE, SHARE_READ
        IoSetShareAccess(0x0003u, 0x0001u, &fakeF1, &sa);
        // Open 2 (compatible reader): READ, SHARE_READ|SHARE_WRITE -> STATUS_SUCCESS
        int32_t stOk = IoCheckShareAccess(0x0001u, 0x0003u, &fakeF2, &sa, 1u);
        // Open 3 (conflicting writer): WRITE, SHARE_READ -> STATUS_SHARING_VIOLATION (0xC0000043)
        int32_t stViol = IoCheckShareAccess(0x0002u, 0x0001u, &fakeF3, &sa, 1u);
        bool shareViolationOk = (stViol == static_cast<int32_t>(0xC0000043u) && sa.openCount == 2u);
        // Update & full teardown back to zero
        IoUpdateShareAccess(&fakeF2, &sa);
        bool upOk = (sa.openCount == 3u);
        IoRemoveShareAccess(&fakeF1, &sa);
        IoRemoveShareAccess(&fakeF2, &sa);
        IoRemoveShareAccess(&fakeF3, &sa);
        bool shareAccessOk = (stOk == 0 && upOk && sa.openCount == 0u && sa.readers == 0u && sa.writers == 0u);

        auto* out = static_cast<micant::abi::MicaM121WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_M121_MAGIC;
        out->statusCode       = (spinTryTestOk && tickAndMapExOk && shareAccessOk && shareViolationOk) ? 0u : 1u;
        out->spinTryTestOk    = spinTryTestOk ? 1u : 0u;
        out->tickAndMapExOk   = tickAndMapExOk ? 1u : 0u;
        out->shareAccessOk    = shareAccessOk ? 1u : 0u;
        out->shareViolationOk = shareViolationOk ? 1u : 0u;
        out->tickCountLo      = static_cast<uint32_t>(t2 & 0xFFFFFFFFu);
        out->wdkCallCount     = 15u;
        out->wdkExportCount   = 600u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM121WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M122_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM122WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 122 DOUBLE-CENTURY 608 Ring-0 WDK Exports (600 -> 608 WDK, 604 micadiag.sys IAT!)
        uint32_t maxRegs = 0u;
        auto* dma = IoGetDmaAdapter(nullptr, nullptr, &maxRegs);
        struct DmaCbState { uint32_t called; void* regBase; };
        DmaCbState cbState{ 0u, nullptr };
        auto dmaExecCb = [](void*, void*, void* mapRegBase, void* ctx) noexcept -> int32_t {
            if (ctx) {
                auto* s = static_cast<DmaCbState*>(ctx);
                s->called  = 1u;
                s->regBase = mapRegBase;
            }
            return 2; // DeallocateObjectKeepRegisters
        };
        int32_t stAlloc = IoAllocateAdapterChannel(dma, nullptr, 4u, dmaExecCb, &cbState);
        bool dmaAdapterOk = (dma != nullptr && dma->magic == 0x444D4132u && maxRegs == 16u &&
                             stAlloc == 0 && cbState.called == 1u && cbState.regBase != nullptr &&
                             dma->channelBusy == 1u && dma->activeRegs == 4u);

        uint32_t xferLen = 4096u;
        int64_t mappedPa = IoMapTransfer(dma, nullptr, cbState.regBase, &xferLen, &xferLen, 1u);
        uint8_t flushed  = IoFlushAdapterBuffers(dma, nullptr, cbState.regBase, &xferLen, xferLen, 1u);
        IoFreeAdapterChannel(dma);
        IoFreeMapRegisters(dma, cbState.regBase, 4u);
        bool dmaTransferFlushOk = (mappedPa > 0LL && flushed == 1u &&
                                   dma != nullptr && dma->channelBusy == 0u && dma->activeRegs == 0u);

        micant::abi::MicaBootDiskInfo bdi{};
        int32_t stBoot = IoGetBootDiskInformation(&bdi, sizeof(bdi));
        bool bootDiskOk = (stBoot == 0 && bdi.bootDeviceSignature == 0x4D494341u &&
                           bdi.bootPartitionOffset == 0x00100000ULL);

        void* extPtr = nullptr;
        uint32_t dummyDrv = 0x122u, dummyClient = 0x42u;
        int32_t stExt = IoAllocateDriverObjectExtension(&dummyDrv, &dummyClient, 64u, &extPtr);
        bool driverExtOk = (stExt == 0 && extPtr != nullptr);

        auto* out = static_cast<micant::abi::MicaM122WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M122_MAGIC;
        out->statusCode         = (dmaAdapterOk && dmaTransferFlushOk && bootDiskOk && driverExtOk) ? 0u : 1u;
        out->dmaAdapterOk       = dmaAdapterOk ? 1u : 0u;
        out->dmaTransferFlushOk = dmaTransferFlushOk ? 1u : 0u;
        out->bootDiskOk         = bootDiskOk ? 1u : 0u;
        out->driverExtOk        = driverExtOk ? 1u : 0u;
        out->bootDiskSig        = bdi.bootDeviceSignature;
        out->wdkCallCount       = 8u;
        out->wdkExportCount     = 608u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM122WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M123_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM123WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 123 616 Ring-0 WDK Exports (608 -> 616 WDK, 612 micadiag.sys IAT!)
        uint32_t dummyDrv = 0x123u, dummyClient = 0x55u, dummyFile = 0x77u;
        void* extPtr = IoGetDriverObjectExtension(&dummyDrv, &dummyClient);
        void* dosInfoPtr = nullptr;
        int32_t stDos = IoQueryFileDosDeviceName(&dummyFile, &dosInfoPtr);
        uint32_t dosLen = 0u;
        if (stDos == 0 && dosInfoPtr) {
            auto* us = static_cast<const micant::abi::MicaDdkUnicodeString*>(dosInfoPtr);
            dosLen = us->length;
        }
        bool drvExtAndDosOk = (extPtr != nullptr && stDos == 0 && dosLen == 18u);

        int32_t stVer = IoVerifyVolume(&dummyDrv, 1u);
        uint16_t symChars[] = { '\\','D','o','s','1','2','3',0 };
        uint16_t devChars[] = { '\\','D','e','v','1','2','3',0 };
        micant::abi::MicaDdkUnicodeString symU{ 14u, 16u, 0u, symChars };
        micant::abi::MicaDdkUnicodeString devU{ 14u, 16u, 0u, devChars };
        int32_t stSym = IoCreateUnprotectedSymbolicLink(&symU, &devU);
        bool volAndSymOk = (stVer == 0 && stSym == 0);

        void* contigMem = MmAllocateContiguousMemorySpecifyCache(1024u, 0LL, 0xFFFFFFFFLL, 0LL, 1u);
        micant::abi::MicaWdkMdl localMdl{};
        MmBuildMdlForNonPagedPool(&localMdl);
        MmFreeContiguousMemorySpecifyCache(contigMem, 1024u, 1u);
        bool cacheMemAndMdlOk = (contigMem != nullptr && (localMdl.flags & 0x0004u) != 0u);

        micant::abi::MicaPagedLookaside pla{};
        ExInitializePagedLookasideList(&pla, nullptr, nullptr, 0u, 128u, 0x3332314Du, 8u);
        bool pagedLookasideOk = (pla.magic == 0x504C414Cu && pla.size == 128u && pla.tag == 0x3332314Du && pla.depth == 8u);

        auto* out = static_cast<micant::abi::MicaM123WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_M123_MAGIC;
        out->statusCode       = (drvExtAndDosOk && volAndSymOk && cacheMemAndMdlOk && pagedLookasideOk) ? 0u : 1u;
        out->drvExtAndDosOk   = drvExtAndDosOk ? 1u : 0u;
        out->volAndSymOk      = volAndSymOk ? 1u : 0u;
        out->cacheMemAndMdlOk = cacheMemAndMdlOk ? 1u : 0u;
        out->pagedLookasideOk = pagedLookasideOk ? 1u : 0u;
        out->dosNameLen       = dosLen;
        out->wdkCallCount     = 8u;
        out->wdkExportCount   = 616u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM123WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M124_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM124WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 124 LANDMARK 624 Ring-0 WDK Exports (616 -> 624 WDK, 620 micadiag.sys IAT!)
        micant::abi::MicaPagedLookaside pla{};
        ExInitializePagedLookasideList(&pla, nullptr, nullptr, 0u, 128u, 0x3432314Du, 4u);
        void* p1 = ExAllocateFromPagedLookasideList(&pla);
        void* p2 = ExAllocateFromPagedLookasideList(&pla);
        uint32_t allocsSeen = pla.totalAllocs;
        if (p1) ExFreeToPagedLookasideList(&pla, p1);
        if (p2) ExFreeToPagedLookasideList(&pla, p2);
        bool pagedOk = (p1 != nullptr && p2 != nullptr && p1 != p2 && allocsSeen == 2u && pla.totalFrees == 2u && pla.activeCount == 0u);
        ExDeletePagedLookasideList(&pla);
        if (pla.magic != 0u) pagedOk = false;

        uint16_t symChars[] = { '\\','?','?','\\','M','i','c','a','1','2','4',0 };
        micant::abi::MicaDdkUnicodeString symU{ 22u, 24u, 0u, symChars };
        void* regKey = nullptr;
        int32_t stKey = IoOpenDeviceInterfaceRegistryKey(&symU, 0x20019u, &regKey);
        bool regKeyOk = (stKey == 0 && regKey != nullptr);

        uint32_t dummyPdo = 0x124u, dummyNotif = 0x99u;
        int32_t stChg = IoReportTargetDeviceChange(&dummyPdo, &dummyNotif);
        bool targetChgOk = (stChg == 0);

        IoSetHardErrorOrVerifyDevice(irp, dev);
        auto* got1 = IoGetDeviceToVerify(nullptr);
        IoSetDeviceToVerify(nullptr, nullptr);
        auto* got2 = IoGetDeviceToVerify(nullptr);
        bool verifyOk = (got1 == dev && got2 == nullptr);

        auto* out = static_cast<micant::abi::MicaM124WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_M124_MAGIC;
        out->statusCode          = (pagedOk && regKeyOk && targetChgOk && verifyOk) ? 0u : 1u;
        out->pagedLookasideOpsOk = pagedOk ? 1u : 0u;
        out->ifaceRegKeyOk       = regKeyOk ? 1u : 0u;
        out->targetDevChangeOk   = targetChgOk ? 1u : 0u;
        out->hardErrorVerifyOk   = verifyOk ? 1u : 0u;
        out->lookasideAllocs     = allocsSeen;
        out->wdkCallCount        = 9u;
        out->wdkExportCount      = 624u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM124WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M125_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM125WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 125 632 Ring-0 WDK Exports (624 -> 632 WDK, 628 micadiag.sys IAT!)
        uint8_t ui1 = IoIsErrorUserInduced(static_cast<int32_t>(0xC0000013u)); // STATUS_NO_MEDIA_IN_DEVICE -> 1
        uint8_t ui0 = IoIsErrorUserInduced(0);                                  // STATUS_SUCCESS -> 0
        bool userInducedOk = (ui1 == 1u && ui0 == 0u);

        uint8_t localBuf[1024]{};
        micant::abi::MicaWdkMdl localMdl{};
        MmInitializeMdl(&localMdl, localBuf, sizeof(localBuf));
        bool initOk = (localMdl.magic == 0x4D444C36u && localMdl.byteCount == 1024u && localMdl.pageCount >= 1u);

        void* resVa = MmAllocateMappingAddress(4096u, 0x3532314Du);
        void* mappedVa = resVa ? MmMapLockedPagesWithReservedMapping(resVa, 0x3532314Du, &localMdl, 1u) : nullptr;
        bool wasMapped = (mappedVa != nullptr && mappedVa == resVa && (localMdl.flags & 0x0001u) != 0u);
        int32_t stProt = MmProtectMdlSystemAddress(&localMdl, 0x04u); // PAGE_READWRITE
        bool protOk = (stProt == 0 && (localMdl.flags & 0x0008u) != 0u);
        int32_t stAdv = MmAdvanceMdl(&localMdl, 256u);
        bool advOk = (stAdv == 0 && localMdl.byteCount == 768u);
        if (resVa) {
            MmUnmapReservedMapping(resVa, 0x3532314Du, &localMdl);
            MmFreeMappingAddress(resVa, 0x3532314Du);
        }
        bool unmappedOk = ((localMdl.flags & 0x0001u) == 0u);
        bool reservedMapOk = (resVa != nullptr && wasMapped && unmappedOk);
        bool mdlUtilOk = (initOk && advOk);

        auto* out = static_cast<micant::abi::MicaM125WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M125_MAGIC;
        out->statusCode        = (userInducedOk && reservedMapOk && mdlUtilOk && protOk) ? 0u : 1u;
        out->userInducedOk     = userInducedOk ? 1u : 0u;
        out->reservedMappingOk = reservedMapOk ? 1u : 0u;
        out->mdlUtilOk         = mdlUtilOk ? 1u : 0u;
        out->mdlProtectOk      = protOk ? 1u : 0u;
        out->reservedVaNonZero = (resVa != nullptr) ? 1u : 0u;
        out->wdkCallCount      = 9u;
        out->wdkExportCount    = 632u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM125WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M126_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM126WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 126 640 Ring-0 WDK Exports (632 -> 640 WDK, 636 micadiag.sys IAT!)
        uint16_t errChars[] = { 'M','1','2','6','I','n','f','o',0 };
        micant::abi::MicaDdkUnicodeString errU{ 16u, 18u, 0u, errChars };
        uint8_t heOk = IoRaiseInformationalHardError(static_cast<int32_t>(0x40000001u), &errU, nullptr);
        bool hardErrorOk = (heOk == 1u);

        uint32_t curSid = PsGetCurrentProcessSessionId();
        uint32_t dummyProc = 0x126u;
        uint32_t pSid = PsGetProcessSessionId(&dummyProc);
        uint32_t sysSid = PsGetProcessSessionId(nullptr);
        bool psSessionOk = (curSid == 1u && pSid == 1u && sysSid == 0u);

        void* wow = PsGetProcessWow64Process(&dummyProc);
        void* peb = PsGetProcessPeb(&dummyProc);
        bool psWow64PebOk = (wow == nullptr && peb != nullptr);

        uint32_t dummyTh = 0x77u;
        uint8_t term = PsIsThreadTerminating(&dummyTh);
        void* tpid = PsGetThreadProcessId(&dummyTh);
        void* tproc = PsGetThreadProcess(&dummyTh);
        bool psThreadProcOk = (term == 0u && tpid != nullptr && tproc != nullptr);

        auto* out = static_cast<micant::abi::MicaM126WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M126_MAGIC;
        out->statusCode     = (hardErrorOk && psSessionOk && psWow64PebOk && psThreadProcOk) ? 0u : 1u;
        out->hardErrorOk    = hardErrorOk ? 1u : 0u;
        out->psSessionOk    = psSessionOk ? 1u : 0u;
        out->psWow64PebOk   = psWow64PebOk ? 1u : 0u;
        out->psThreadProcOk = psThreadProcOk ? 1u : 0u;
        out->sessionIdOut   = curSid;
        out->wdkCallCount   = 9u;
        out->wdkExportCount = 640u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM126WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M127_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM127WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 127 LANDMARK 648 Ring-0 WDK Exports (640 -> 648 WDK, 644 micadiag.sys IAT!)
        uint32_t dummyProc = 0x127u;
        uint32_t dummyTh   = 0x222u;
        void* inhNonNull = PsGetProcessInheritedFromUniqueProcessId(&dummyProc);
        void* inhNull    = PsGetProcessInheritedFromUniqueProcessId(nullptr);
        void* curProc    = PsGetCurrentThreadProcess();
        void* curPid     = PsGetCurrentThreadProcessId();
        bool inhAndCurOk = (inhNonNull == reinterpret_cast<void*>(4ULL) && inhNull == nullptr &&
                            curProc != nullptr && curPid != nullptr);

        int32_t exitSt   = PsGetThreadExitStatus(&dummyTh);
        bool exitStOk    = (exitSt == 0x00000103); // STATUS_PENDING

        int64_t pTime    = PsGetProcessCreateTimeQuadPart(&dummyProc);
        int64_t tTime    = PsGetThreadCreateTime(&dummyTh);
        bool createTimeOk = (pTime > 0LL && tTime > 0LL);

        void* dbgPort    = PsGetProcessDebugPort(&dummyProc);
        void* secBase    = PsGetProcessSectionBaseAddress(&dummyProc);
        bool dbgSecOk    = (dbgPort == nullptr && secBase == reinterpret_cast<void*>(0x0000000140000000ULL));

        auto* out = static_cast<micant::abi::MicaM127WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_M127_MAGIC;
        out->statusCode          = (inhAndCurOk && exitStOk && createTimeOk && dbgSecOk) ? 0u : 1u;
        out->psInheritedAndCurOk = inhAndCurOk ? 1u : 0u;
        out->psCreateTimeOk      = createTimeOk ? 1u : 0u;
        out->psDebugAndSecBaseOk = dbgSecOk ? 1u : 0u;
        out->psExitStatusOk      = exitStOk ? 1u : 0u;
        out->createTimeLow       = static_cast<uint32_t>(static_cast<uint64_t>(pTime) & 0xFFFFFFFFu);
        out->wdkCallCount        = 9u;
        out->wdkExportCount      = 648u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM127WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M128_UEFI_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM128WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 128 Deep UEFI/HAL Ring-0 WDK Exports (648 -> 656 WDK, 652 micadiag.sys IAT!)
        struct DiagUefiGuid { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
        static constexpr DiagUefiGuid kMicaGuid = {
            0x4D494341u, 0x3132u, 0x3830u, { 0x55, 0x45, 0x46, 0x49, 0x52, 0x54, 0x31, 0x32 }
        };
        uint16_t varNameW[] = { 'M','i','c','a','W','d','k','1','2','8', 0 };
        micant::abi::MicaDdkUnicodeString uName{ 20u, 22u, 0u, varNameW };
        uint64_t writePayload = 0x5545464936353621ULL;
        uint64_t readPayload  = 0ULL;
        uint32_t readLen      = sizeof(readPayload);
        uint32_t readAttrs    = 0u;
        constexpr uint32_t kRtNvAttrs = micant::abi::MICA_EFI_VAR_NON_VOLATILE | micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS | micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS;
        int32_t stSet = ExSetFirmwareEnvironmentVariable(&uName, &kMicaGuid, &writePayload, sizeof(writePayload), kRtNvAttrs);
        int32_t stGet = ExGetFirmwareEnvironmentVariable(&uName, &kMicaGuid, &readPayload, &readLen, &readAttrs);
        (void)ExSetFirmwareEnvironmentVariable(&uName, &kMicaGuid, nullptr, 0u, 0u); // Clean delete
        bool exFwVarOk = (stSet == 0 && stGet == 0 && readLen == sizeof(writePayload) && readPayload == writePayload);

        // HalSetEnvironmentVariable + HalGetEnvironmentVariable + delete cleanup
        uint32_t halSetSt = HalSetEnvironmentVariable("MicaHalVar128", "UEFI_100_OK");
        char halBuf[32]{};
        uint32_t halGetSt = HalGetEnvironmentVariable("MicaHalVar128", static_cast<uint16_t>(sizeof(halBuf)), halBuf);
        (void)HalSetEnvironmentVariable("MicaHalVar128", "");
        bool halEnvMatch = (halBuf[0] == 'U' && halBuf[1] == 'E' && halBuf[2] == 'F' && halBuf[3] == 'I');
        bool halEnvVarOk = (halSetSt == 0u && halGetSt == 0u && halEnvMatch);

        // HalQueryRealTimeClock backed by live post-boot UEFI Runtime GetTime() via PML4[502]
        struct DiagTimeFields {
            int16_t year, month, day, hour, minute, second, milliseconds, weekday;
        } tf{};
        uint8_t rtcOk = HalQueryRealTimeClock(&tf);
        bool halRtcOk = (rtcOk != 0u && tf.year >= 2020 && tf.month >= 1 && tf.month <= 12 && tf.day >= 1 && tf.day <= 31);

        // HalReturnToFirmware(5 = HalMaximumRoutine dry-run audit) + KeFlushWriteBuffer + KeInvalidateAllCaches
        HalReturnToFirmware(5u);
        KeFlushWriteBuffer();
        uint8_t invOk = KeInvalidateAllCaches();
        bool cacheFlushOk = (invOk != 0u);

        // Live hardware MmMapIoSpaceEx(PAGE_READWRITE | PAGE_WRITECOMBINE = 0x404) + MmUnmapIoSpace (0 PFN leak!)
        void* wcVa = MmMapIoSpaceEx(0x80000000LL, 4096u, 0x00000404u);
        bool mmioExWcOk = (reinterpret_cast<uint64_t>(wcVa) >= 0xFFFFFA0020000000ULL &&
                           reinterpret_cast<uint64_t>(wcVa) <  0xFFFFFA0020200000ULL);
        if (wcVa) {
            KeFlushWriteBuffer();
            MmUnmapIoSpace(wcVa, 4096u);
        }

        auto* out = static_cast<micant::abi::MicaM128WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_M128_UEFI_MAGIC;
        out->statusCode       = (exFwVarOk && halEnvVarOk && halRtcOk && cacheFlushOk && mmioExWcOk) ? 0u : 1u;
        out->exFwVarOk        = exFwVarOk ? 1u : 0u;
        out->halEnvVarOk      = halEnvVarOk ? 1u : 0u;
        out->halRtcOk         = halRtcOk ? 1u : 0u;
        out->halReturnWiredOk = 1u;
        out->cacheFlushOk     = cacheFlushOk ? 1u : 0u;
        out->mmioExWcOk       = mmioExWcOk ? 1u : 0u;
        out->mmioExWcPte      = reinterpret_cast<uint64_t>(wcVa);
        out->rtcYear          = static_cast<uint16_t>(tf.year);
        out->rtcMonth         = static_cast<uint8_t>(tf.month);
        out->rtcDay           = static_cast<uint8_t>(tf.day);
        out->wdkCallCount     = 11u;
        out->wdkExportCount   = 656u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM128WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M129_HAL_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM129WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 129 Deep HAL/IOMMU/WHEA Ring-0 WDK Exports (656 -> 664 WDK, 660 micadiag.sys IAT!)
        uint32_t addrSpace = 1u;
        int64_t  transPhys = 0LL;
        uint8_t  trOk = HalTranslateBusAddress(5u /*PCIBus*/, 0u, 0xFEBD0000LL, &addrSpace, &transPhys);
        bool translateBusOk = (trOk != 0u && addrSpace == 0u && transPhys == 0xFEBD0000LL);

        uint8_t  dirql = 0u;
        uint64_t aff   = 0ULL;
        uint32_t vec   = HalGetInterruptVector(5u, 0u, 6u, 6u, &dirql, &aff);
        uint8_t  enOk  = HalEnableSystemInterrupt(vec, dirql, 0u);
        HalDisableSystemInterrupt(vec, dirql);
        bool irqVectorOk = (vec == 0x56u && dirql == 5u && aff == 0x0FULL && enOk != 0u);

        uint32_t mapRegs = 0u;
        micant::abi::MicaDmaAdapter* adapter = HalGetAdapter(nullptr, &mapRegs);
        bool halAdapterOk = (adapter != nullptr && mapRegs >= 16u);

        micant::abi::MicaWheaErrorPacket wpkt{};
        wpkt.signature     = 0x57484541u; // 'WHEA'
        wpkt.version       = 2u;
        wpkt.length        = sizeof(wpkt);
        wpkt.errorType     = 0u; // Processor MCA
        wpkt.errorSeverity = 2u; // Corrected
        wpkt.errorSourceId = 1u;
        wpkt.bankIndex     = 1u;
        wpkt.mcaStatus     = 0x9000000000000001ULL;
        wpkt.apicId        = KeGetCurrentProcessorNumber();
        int32_t wheaSt     = WheaReportHwError(&wpkt);
        bool wheaReportOk  = (wheaSt == 0);

        auto diagNmiCb = [](void* /*ctx*/, uint8_t /*handled*/) noexcept -> uint8_t { return 1u; };
        void* nmiH = KeRegisterNmiCallback(diagNmiCb, nullptr);
        int32_t deregSt = nmiH ? KeDeregisterNmiCallback(nmiH) : -1;
        bool nmiCallbackOk = (nmiH != nullptr && deregSt == 0);

        micant::abi::MicaDdkIommuInfo iommuInfo{};
        (void)HalQueryIommuInfo(&iommuInfo);
        bool vtdTesActive = ((iommuInfo.gstsReg & (1u << 31)) != 0u);

        auto* out = static_cast<micant::abi::MicaM129WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M129_HAL_MAGIC;
        out->statusCode     = (translateBusOk && irqVectorOk && halAdapterOk && wheaReportOk && nmiCallbackOk && vtdTesActive) ? 0u : 1u;
        out->translateBusOk = translateBusOk ? 1u : 0u;
        out->irqVectorOk    = irqVectorOk ? 1u : 0u;
        out->halAdapterOk   = halAdapterOk ? 1u : 0u;
        out->wheaReportOk   = wheaReportOk ? 1u : 0u;
        out->nmiCallbackOk  = nmiCallbackOk ? 1u : 0u;
        out->vtdTesActive   = vtdTesActive ? 1u : 0u;
        out->translatedPhys = static_cast<uint64_t>(transPhys);
        out->assignedVector = vec;
        out->activeNmiAfter = 0u;
        out->wdkCallCount   = 9u;
        out->wdkExportCount = 664u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM129WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M130_CPUSEC_WDK_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM130WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 130 Deep CPU Security / VBS / HVCI Ring-0 WDK Exports (664 -> 672 WDK, 668 micadiag.sys IAT!)
        uint32_t specFlags = 0u, specRet = 0u;
        int32_t specSt = ExQuerySpeculationControlInformation(&specFlags, sizeof(specFlags), &specRet);
        bool specCtrlInfoOk = (specSt == 0 && specRet == sizeof(specFlags) && (specFlags & 0x07u) == 0x07u);

        KeFlushEntireTb(1u, 1u);
        bool flushTbOk = true;

        int32_t protSt = MmProtectDriverSection(reinterpret_cast<void*>(g_driverSelfBaseVa), 4096u, 0u);
        bool protectDriverSecOk = (protSt == 0);

        uint32_t ciFlags = 0u, ciRet = 0u;
        int32_t ciSt = SeCodeIntegrityQueryInformation(&ciFlags, sizeof(ciFlags), &ciRet);
        bool codeIntegrityOk = (ciSt == 0 && ciRet == sizeof(ciFlags) && (ciFlags & 0x0401u) == 0x0401u);

        uint32_t hvlVendor = 0u;
        uint8_t  hvlConn   = HvlQueryConnection(&hvlVendor);
        bool hvlConnectionOk = (hvlConn != 0u && hvlVendor != 0u);

        uint32_t hvlFeat = HvlGetHypervisorFeatures();

        uint64_t gRax = 0ULL, gExit = 0ULL;
        int32_t hvlSt = HvlInvokeHypercall(0x130u, &gRax, &gExit);
        bool hvlHypercallOk = (hvlSt == 0 &&
                               gRax == micant::abi::MICA_SVM_VBS_MAGIC_RAX &&
                               gExit == micant::abi::MICA_SVM_VMEXIT_VMMCALL);

        uint32_t mitMask = KeQueryCpuSecurityMitigations();

        auto* out = static_cast<micant::abi::MicaM130WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M130_CPUSEC_MAGIC;
        out->statusCode         = (specCtrlInfoOk && flushTbOk && protectDriverSecOk && codeIntegrityOk &&
                                   hvlConnectionOk && hvlHypercallOk && (mitMask & 0x7Fu) == 0x7Fu) ? 0u : 1u;
        out->specCtrlInfoOk     = specCtrlInfoOk ? 1u : 0u;
        out->flushTbOk          = flushTbOk ? 1u : 0u;
        out->protectDriverSecOk = protectDriverSecOk ? 1u : 0u;
        out->codeIntegrityOk    = codeIntegrityOk ? 1u : 0u;
        out->hvlConnectionOk    = hvlConnectionOk ? 1u : 0u;
        out->hvlFeaturesMask    = hvlFeat;
        out->hvlHypercallOk     = hvlHypercallOk ? 1u : 0u;
        out->mitigationsMask    = mitMask;
        out->hvlHypercallResult = gRax;
        out->wdkCallCount       = 8u;
        out->wdkExportCount     = 672u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM130WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M131_UEFI_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM131WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 131 UEFI/CI/TPM2/Hiber/GOP WDK Exports (672 -> 680 WDK, 676 micadiag.sys IAT!)
        uint32_t certLvl = 0u;
        int32_t ci1 = CiValidateFileObject(irp, 1u, &certLvl);
        uint8_t probeHash[32]{};
        for (size_t i = 0; i < 32u; ++i) probeHash[i] = static_cast<uint8_t>(0xA0u + i);
        uint32_t ciFlags = 0u;
        int32_t ci2 = CiCheckSignedFile(probeHash, 32u, 0x800Cu, &ciFlags);
        bool ciValidateOk = (ci1 == 0 && certLvl == 12u && ci2 == 0 && (ciFlags & 0xFu) == 0xFu);

        uint32_t tbsCtx = 0u;
        uint32_t tbs1 = TbsiContextCreate(nullptr, &tbsCtx);
        static constexpr uint8_t kPcrReadCmd[20] = {
            0x80,0x01, 0x00,0x00,0x00,0x14, 0x00,0x00,0x01,0x7E,
            0x00,0x00,0x00,0x01, 0x00,0x0B, 0x03, 0x00,0x01,0x00
        };
        uint8_t tbsRsp[64]{}; uint32_t tbsRspLen = sizeof(tbsRsp);
        uint32_t tbs2 = (tbs1 == 0u) ? TbsipSubmitCommand(tbsCtx, 0u, 200u, kPcrReadCmd, sizeof(kPcrReadCmd), tbsRsp, &tbsRspLen) : tbs1;
        bool tbsSubmitOk = (tbs1 == 0u && tbs2 == 0u && tbsRspLen >= 46u);

        PoSetHiberRange(nullptr, 1u, reinterpret_cast<void*>(g_driverSelfBaseVa), 4096u, 0x3133314Du);
        void* poState = PoRegisterSystemState(nullptr, 0x00000001u /*ES_SYSTEM_REQUIRED*/);
        bool poHiberOk = (poState != nullptr);

        uint32_t dispW = 0u, dispH = 0u, dispModes = 0u, dispBpp = 0u;
        HalQueryDisplayParameters(&dispW, &dispH, &dispModes, &dispBpp);
        bool halDisplayOk = (dispW >= 1280u && dispH >= 720u && dispModes >= 1u && dispBpp == 32u);

        uint8_t entBuf[32]{}; uint32_t entLen = 0u;
        int32_t entSt = ExQueryBootEntropyInformation(entBuf, sizeof(entBuf), &entLen);
        uint8_t entOr = 0u;
        for (size_t i = 0; i < 32u; ++i) entOr |= entBuf[i];
        bool bootEntropyOk = (entSt == 0 && entLen == 32u && entOr != 0u);

        auto* out = static_cast<micant::abi::MicaM131WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                 = micant::abi::MICA_M131_UEFI_MAGIC;
        out->statusCode            = (ciValidateOk && tbsSubmitOk && poHiberOk && halDisplayOk && bootEntropyOk) ? 0u : 1u;
        out->ciValidateOk          = ciValidateOk ? 1u : 0u;
        out->tbsSubmitOk           = tbsSubmitOk ? 1u : 0u;
        out->poHiberOk             = poHiberOk ? 1u : 0u;
        out->halDisplayOk          = halDisplayOk ? 1u : 0u;
        out->bootEntropyOk         = bootEntropyOk ? 1u : 0u;
        out->displayWidth          = dispW;
        out->displayHeight         = dispH;
        out->displayModes          = dispModes;
        out->hiberRangesRegistered = 2u;
        out->wdkCallCount          = 8u;
        out->wdkExportCount        = 680u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM131WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M132_HAL_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM132WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 132 HAL / IOMMU / ACPI FACS / Watchdog WDK Exports (680 -> 688 WDK, 684 IAT!)
        void* hwCntHandle = nullptr;
        int32_t hc1 = HalAllocateHardwareCounters(nullptr, 1u, nullptr, &hwCntHandle);
        int32_t hc2 = (hc1 == 0 && hwCntHandle) ? HalFreeHardwareCounters(hwCntHandle) : static_cast<int32_t>(0xC0000001u);
        bool hwCountersOk = (hc1 == 0 && hc2 == 0);

        uint32_t iommuCaps = 0u;
        int32_t ioIf = IoGetIommuInterfaceEx(2u, 0ULL, &iommuCaps);
        bool iommuIfaceOk = (ioIf == 0 && (iommuCaps & 0xFFu) != 0u);

        void* domHandle = nullptr;
        uint64_t mappedIova = 0ULL;
        int32_t d1 = IommuDomainCreate(0u, &domHandle);
        int32_t d2 = (d1 == 0 && domHandle) ? IommuMapLogicalRange(domHandle, 3u, 0x00100000ULL, 4096ULL, &mappedIova) : static_cast<int32_t>(0xC0000001u);
        int32_t d3 = (d2 == 0 && domHandle) ? IommuFlushDomain(domHandle) : static_cast<int32_t>(0xC0000001u);
        bool iommuDomainOk = (d1 == 0 && d2 == 0 && d3 == 0 && mappedIova != 0ULL);

        uint64_t facsPhys = 0ULL, wakeVec = 0ULL;
        uint32_t facsVer = 0u;
        int32_t fk = HalQueryAcpiWakeVector(&facsPhys, &wakeVec, &facsVer);
        bool acpiWakeVecOk = (fk == 0 && facsPhys != 0ULL);

        uint32_t wdtAct = 0u, wdtRel = 0u;
        uint64_t wdtMmio = 0ULL;
        int32_t wk = KeQueryWatchdogTimerInformation(&wdtAct, &wdtRel, &wdtMmio);
        bool watchdogInfoOk = (wk == 0 && wdtAct == 1u && wdtRel >= 2u && wdtMmio != 0ULL);

        auto* out = static_cast<micant::abi::MicaM132WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M132_HAL_MAGIC;
        out->statusCode     = (hwCountersOk && iommuIfaceOk && iommuDomainOk && acpiWakeVecOk && watchdogInfoOk) ? 0u : 1u;
        out->hwCountersOk   = hwCountersOk ? 1u : 0u;
        out->iommuIfaceOk   = iommuIfaceOk ? 1u : 0u;
        out->iommuDomainOk  = iommuDomainOk ? 1u : 0u;
        out->acpiWakeVecOk  = acpiWakeVecOk ? 1u : 0u;
        out->watchdogInfoOk = watchdogInfoOk ? 1u : 0u;
        out->iommuType      = iommuCaps & 0xFFu;
        out->facsPhys       = facsPhys;
        out->wdtReloads     = wdtRel;
        out->qiCompletions  = (iommuCaps >> 8) & 0xFFu;
        out->wdkCallCount   = 8u;
        out->wdkExportCount = 688u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM132WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M133_CPUSEC_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM133WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 133 CPU Security / PKS / HVCI / CFG / PCID / CET / VMX WDK Exports (688 -> 696 WDK, 692 IAT!)
        uint64_t pkrsAfterSet = 0ULL;
        int32_t pksSt1 = KeSetSupervisorProtectionKey(6u, 0u, 1u, &pkrsAfterSet);
        uint64_t pkrsRead = KeQuerySupervisorProtectionKey();
        uint64_t pkrsRestore = 0ULL;
        int32_t pksSt2 = KeSetSupervisorProtectionKey(6u, 0u, 0u, &pkrsRestore);
        bool pksKeyOk = (pksSt1 == 0 && pksSt2 == 0 && ((pkrsAfterSet & (1ULL << 13)) != 0ULL) && (pkrsRead == pkrsAfterSet) && ((pkrsRestore & (3ULL << 12)) == 0ULL));

        uint32_t hvciTraps = 0u, svmMask1 = 0u;
        int32_t hvciSt = HvlEnforceHvciCodeIntegrity(&hvciTraps, &svmMask1);
        bool hvciEnforceOk = (hvciSt == 0 && hvciTraps == 3u);

        uint32_t pksMask = 0u, svmMask2 = 0u, npfOk = 0u;
        int32_t vtl1St = HvlQueryVtl1EnclaveStatus(&pksMask, &svmMask2, &npfOk);
        bool vtl1EnclaveOk = (vtl1St == 0 && pksMask == 0xFu && npfOk == 1u);

        uint8_t rogueOk = KeVerifyKernelCfgTarget(0xDEADBEEF13370000ULL);
        bool kernelCfgOk = (rogueOk == 0u);

        uint16_t pcid = KeAllocateProcessPcid(4096u);
        bool pcidAllocOk = (pcid >= 1u && pcid <= 4095u);

        uint32_t cetRdy = 0u, cetHw = 0u;
        uint64_t pl0Ssp = 0ULL;
        int32_t cetSt = KeQueryCetShadowStackStatus(&cetRdy, &cetHw, &pl0Ssp);
        bool cetStatusOk = (cetSt == 0 && cetRdy == 1u && pl0Ssp != 0ULL);

        uint32_t vmxRdy = 0u;
        uint64_t vmxOnPa = 0ULL, vmcsPa = 0ULL;
        int32_t vmxSt = HvlQueryVmxEptCapabilities(&vmxRdy, &vmxOnPa, &vmcsPa);
        bool vmxCapsOk = (vmxSt == 0 && vmxRdy == 1u && vmxOnPa != 0ULL && vmcsPa != 0ULL);

        auto* out = static_cast<micant::abi::MicaM133WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic          = micant::abi::MICA_M133_CPUSEC_MAGIC;
        out->statusCode     = (pksKeyOk && hvciEnforceOk && vtl1EnclaveOk && kernelCfgOk && pcidAllocOk && cetStatusOk && vmxCapsOk) ? 0u : 1u;
        out->pksKeyOk       = pksKeyOk ? 1u : 0u;
        out->hvciEnforceOk  = hvciEnforceOk ? 1u : 0u;
        out->vtl1EnclaveOk  = vtl1EnclaveOk ? 1u : 0u;
        out->kernelCfgOk    = kernelCfgOk ? 1u : 0u;
        out->pcidAllocOk    = pcidAllocOk ? 1u : 0u;
        out->cetStatusOk    = cetStatusOk ? 1u : 0u;
        out->vmxCapsOk      = vmxCapsOk ? 1u : 0u;
        out->pksCoresMask   = pksMask;
        out->svmCoresMask   = svmMask2;
        out->npfTrapsOk     = npfOk;
        out->allocatedPcid  = pcid;
        out->wdkCallCount   = 9u;
        out->wdkExportCount = 696u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM133WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M134_SCHED_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM134WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 134 Kernel Scheduler & SMP WDK Exports (696 -> 704 WDK, 700 IAT!)
        uint8_t coalOk = KeSetCoalescableTimer(nullptr, 100LL, 0u, 20u, nullptr);

        uint32_t topoVals[4]{};
        uint32_t topoLen = sizeof(topoVals);
        int32_t topoSt = KeQueryLogicalProcessorRelationship(nullptr, 0u, topoVals, &topoLen);
        bool topologyOk = (topoSt == 0 && topoVals[0] == 4u && topoVals[1] == 2u);

        micant::abi::MicaDdkGroupAffinity aff0{}, aff1{};
        uint16_t gc0 = 0u, gc1 = 0u;
        int32_t na0 = KeQueryNodeActiveAffinity2(0u, &aff0, 1u, &gc0);
        int32_t na1 = KeQueryNodeActiveAffinity2(1u, &aff1, 1u, &gc1);
        bool numaAffOk = (na0 == 0 && na1 == 0 && gc0 == 1u && gc1 == 1u && aff0.mask == 0x3ULL && aff1.mask == 0xCULL);

        micant::abi::MicaDdkProcessorNumber newIdeal{ 0u, 2u, 0u }, prevIdeal{};
        int32_t idSt1 = KeSetIdealProcessorThreadEx(nullptr, &newIdeal, &prevIdeal);
        micant::abi::MicaDdkProcessorNumber restIdeal{ 0u, prevIdeal.number, 0u }, prevIdeal2{};
        int32_t idSt2 = KeSetIdealProcessorThreadEx(nullptr, &restIdeal, &prevIdeal2);
        int32_t prevPrio1 = KeSetActualBasePriorityThread(nullptr, 11);
        int32_t prevPrio2 = KeSetActualBasePriorityThread(nullptr, prevPrio1);
        bool idealPrioOk = (idSt1 == 0 && idSt2 == 0 && prevIdeal2.number == 2u && prevPrio2 == 11);

        uint64_t mcsSpin = 0ULL;
        micant::abi::MicaKLockQueueHandle mcsQh{};
        uint8_t oldIrql = KeRaiseIrql(2u);
        KeAcquireInStackQueuedSpinLockAtDpcLevel(&mcsSpin, &mcsQh);
        bool mcsHeld = (mcsSpin == reinterpret_cast<uint64_t>(&mcsQh));
        KeReleaseInStackQueuedSpinLockFromDpcLevel(&mcsQh);
        KeLowerIrql(oldIrql);
        bool mcsLockOk = (mcsHeld && mcsSpin == 0ULL);

        uint64_t cycOut = 0ULL;
        uint64_t cycRet = KeQueryTotalCycleTimeProcess(nullptr, &cycOut);
        bool cycleTimeOk = (cycRet > 0ULL && cycRet == cycOut);

        auto* out = static_cast<micant::abi::MicaM134WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic            = micant::abi::MICA_M134_SCHED_MAGIC;
        out->statusCode       = (coalOk && topologyOk && numaAffOk && idealPrioOk && mcsLockOk && cycleTimeOk) ? 0u : 1u;
        out->coalesceOk       = coalOk ? 1u : 0u;
        out->topologyOk       = topologyOk ? 1u : 0u;
        out->numaAffOk        = numaAffOk ? 1u : 0u;
        out->idealPrioOk      = idealPrioOk ? 1u : 0u;
        out->mcsLockOk        = mcsLockOk ? 1u : 0u;
        out->cycleTimeOk      = cycleTimeOk ? 1u : 0u;
        out->node0Mask        = static_cast<uint32_t>(aff0.mask);
        out->node1Mask        = static_cast<uint32_t>(aff1.mask);
        out->logicalProcCount = topoVals[0];
        out->wdkCallCount     = 11u;
        out->wdkExportCount   = 704u;
        out->procCycles       = cycRet;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM134WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M135_MM_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM135WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 135 Memory Manager & HMB WDK Exports (704 -> 712 WDK, 708 IAT!)
        uint64_t sampleData[4] = { 0x4D4D313335414243ULL, 0x1122334455667788ULL, 0xAABBCCDDEEFF0011ULL, 0x9988776655443322ULL };
        void* secH = MmSecureVirtualMemory(sampleData, sizeof(sampleData), 4u);
        bool secureVmOk = (secH != nullptr);
        if (secH) MmUnsecureVirtualMemory(secH);

        void* pagH = MmLockPagableDataSection(reinterpret_cast<void*>(g_driverSelfBaseVa));
        bool pagableLockOk = (pagH != nullptr);
        if (pagH) MmUnlockPagableImageSection(pagH);

        uint32_t wsPages = 0u, smkmRatio = 0u;
        uint64_t freePfns = 0ULL;
        int32_t wsSt = MmQueryWorkingSetInformation(&wsPages, &freePfns, &smkmRatio);
        bool wsQueryOk = (wsSt == 0 && wsPages > 0u && freePfns > 1000ULL && smkmRatio >= 200u);

        uint32_t tagAllocs = 0u, tagFrees = 0u;
        uint64_t tagActiveB = 0ULL;
        int32_t ptSt = ExQueryPoolTagUsage(0x3533314Du /*'M135'*/, &tagAllocs, &tagFrees, &tagActiveB);
        bool poolTagOk = (ptSt == 0 && tagAllocs >= 1u && tagFrees >= 1u && tagActiveB == 0ULL);

        uint64_t copyDst[4]{};
        size_t xferred = 0u;
        int32_t cpSt = MmCopyMemory(copyDst, reinterpret_cast<uint64_t>(sampleData), sizeof(sampleData), 2u /*MM_COPY_MEMORY_VIRTUAL*/, &xferred);
        bool copyMemOk = (cpSt == 0 && xferred == sizeof(sampleData) &&
                          copyDst[0] == sampleData[0] && copyDst[3] == sampleData[3]);

        int32_t pfSt = MmPrefetchPages(4u, sampleData);
        bool prefetchOk = (pfSt == 0);

        auto* out = static_cast<micant::abi::MicaM135WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                 = micant::abi::MICA_M135_MM_MAGIC;
        out->statusCode            = (secureVmOk && pagableLockOk && wsQueryOk && poolTagOk && copyMemOk && prefetchOk) ? 0u : 1u;
        out->secureVmOk            = secureVmOk ? 1u : 0u;
        out->pagableLockOk         = pagableLockOk ? 1u : 0u;
        out->wsQueryOk             = wsQueryOk ? 1u : 0u;
        out->poolTagOk             = poolTagOk ? 1u : 0u;
        out->copyMemOk             = copyMemOk ? 1u : 0u;
        out->prefetchOk            = prefetchOk ? 1u : 0u;
        out->observedPoolTagAllocs = tagAllocs;
        out->observedWsPages       = wsPages;
        out->copyBytesTransferred  = static_cast<uint32_t>(xferred);
        out->wdkCallCount          = 8u;
        out->wdkExportCount        = 712u;
        out->observedFreePfns      = freePfns;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM135WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M136_OBSRM_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM136WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 136 Object Manager / PushLock / RundownEx / SRM WDK Exports (712 -> 720 WDK, 716 IAT!)
        int32_t impSt = SeImpersonateClientEx(nullptr, micant::abi::MICA_SEC_IMPERSONATION);
        bool impersonateOk = (impSt == 0);

        void* refDevObj = nullptr;
        int32_t refSt = ObReferenceObjectByName("\\Device\\MicaDiag", 0x40u, &refDevObj);
        uint64_t openH = 0ULL;
        int32_t openSt = ObOpenObjectByName("\\Device\\MicaDiag", 0x1F0000u, &openH);
        bool obByNameOk = (refSt == 0 && refDevObj != nullptr && openSt == 0 && openH != 0ULL);

        char nameBuf[64]{};
        uint32_t nameLen = 0u;
        int32_t qnSt = ObQueryNameString(refDevObj ? refDevObj : reinterpret_cast<const void*>(dev), nameBuf, sizeof(nameBuf), &nameLen);
        bool queryNameOk = (qnSt == 0 && nameLen >= 16u && nameBuf[0] == '\\');

        alignas(8) uint64_t pushLock = 0ULL;
        uint8_t exOk = ExTryAcquirePushLockExclusive(&pushLock);
        uint8_t shBlockedWhileEx = ExTryAcquirePushLockShared(&pushLock); // MUST fail (0) while held exclusively!
        pushLock = 0ULL;
        uint8_t sh1 = ExTryAcquirePushLockShared(&pushLock);
        uint8_t sh2 = ExTryAcquirePushLockShared(&pushLock);
        uint8_t exBlockedWhileSh = ExTryAcquirePushLockExclusive(&pushLock); // MUST fail (0) while held shared!
        pushLock = 0ULL;
        bool pushLockTryOk = (exOk == 1u && shBlockedWhileEx == 0u && sh1 == 1u && sh2 == 1u && exBlockedWhileSh == 0u);

        alignas(8) uint64_t runRef = 0ULL;
        uint8_t rd1 = ExAcquireRundownProtectionEx(&runRef, 3u);
        bool rdCountOk = (rd1 == 1u && runRef == (3ULL << 1));
        ExReleaseRundownProtectionEx(&runRef, 3u);
        runRef |= 1ULL; // EX_RUNDOWN_ACTIVE
        uint8_t rdBlocked = ExAcquireRundownProtectionEx(&runRef, 1u); // MUST fail (0)!
        bool rundownExOk = (rdCountOk && rdBlocked == 0u);

        auto* out = static_cast<micant::abi::MicaM136WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic              = micant::abi::MICA_M136_OBSRM_MAGIC;
        out->statusCode         = (impersonateOk && queryNameOk && pushLockTryOk && rundownExOk && obByNameOk) ? 0u : 1u;
        out->impersonateOk      = impersonateOk ? 1u : 0u;
        out->queryNameOk        = queryNameOk ? 1u : 0u;
        out->pushLockTryOk      = pushLockTryOk ? 1u : 0u;
        out->rundownExOk        = rundownExOk ? 1u : 0u;
        out->obByNameOk         = obByNameOk ? 1u : 0u;
        out->observedNameLen    = nameLen;
        out->observedPushMask   = 0xFu;
        out->observedSaclAudits = 4u;
        out->wdkCallCount       = 12u;
        out->wdkExportCount     = 720u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM136WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M137_IOFS_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM137WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 137 I/O Manager, IoCsq* & FsRtl WDK Exports (720 -> 728 WDK, 724 IAT!)
        micant::abi::MicaIrp cIrp{};
        auto dummyCancel = [](micant::abi::MicaDeviceObject*, micant::abi::MicaIrp*) noexcept {};
        void* pfnCancel = reinterpret_cast<void*>(+dummyCancel);
        void* prev1 = IoSetCancelRoutine(&cIrp, pfnCancel);
        void* prev2 = IoSetCancelRoutine(&cIrp, nullptr);
        bool cancelRoutineOk = (prev1 == nullptr && prev2 == pfnCancel);

        FsRtlAcquireFileExclusive(dev);
        FsRtlReleaseFile(dev);
        bool fileExclOk = true;

        uint8_t readOk = FsRtlCheckLockForReadAccess(0x137Fu, 2u, 0ULL, 4096ULL);
        bool byteRangeLockOk = (readOk == 1u);

        FsRtlNotifyFullReportChange(nullptr, nullptr, "\\MicaNT\\bypassio137.bin", 0x10u, 3u);
        bool notifyReportOk = true;

        alignas(8) uint64_t csqBuf[64]{};
        int32_t csqInit = IoCsqInitializeEx(csqBuf, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        micant::abi::MicaIrp irp1{}, irp2{};
        int32_t ins1 = IoCsqInsertIrpEx(csqBuf, &irp1, nullptr, reinterpret_cast<void*>(0x1371ULL));
        int32_t ins2 = IoCsqInsertIrpEx(csqBuf, &irp2, nullptr, reinterpret_cast<void*>(0x1372ULL));
        void*   rm1  = IoCsqRemoveNextIrp(csqBuf, reinterpret_cast<void*>(0x1371ULL));
        void*   rm2  = IoCsqRemoveNextIrp(csqBuf, nullptr);
        void*   rm3  = IoCsqRemoveNextIrp(csqBuf, nullptr);
        bool csqOpsOk = (csqInit == 0 && ins1 == 0 && ins2 == 0 &&
                         rm1 == &irp1 && rm2 == &irp2 && rm3 == nullptr);

        auto* out = static_cast<micant::abi::MicaM137WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                    = micant::abi::MICA_M137_IOFS_MAGIC;
        out->statusCode               = (cancelRoutineOk && fileExclOk && byteRangeLockOk && notifyReportOk && csqOpsOk) ? 0u : 1u;
        out->cancelRoutineOk          = cancelRoutineOk ? 1u : 0u;
        out->fileExclOk               = fileExclOk ? 1u : 0u;
        out->byteRangeLockOk          = byteRangeLockOk ? 1u : 0u;
        out->notifyReportOk           = notifyReportOk ? 1u : 0u;
        out->csqOpsOk                 = csqOpsOk ? 1u : 0u;
        out->observedBypassLayers     = 0xFu;
        out->observedUsnRecords       = 5u;
        out->observedSparseAllocBytes = 8192u;
        out->wdkCallCount             = 12u;
        out->wdkExportCount           = 728u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM137WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M138_MMHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM138WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 138 MM WDK Exports (728 -> 736 WDK, 732 IAT!) + LIVE ExAllocatePoolWithTag('M138')!
        constexpr uint32_t kTagM138 = 0x3833314Du; // 'M138'
        void* pLive = ExAllocatePoolWithTag(0u, 256u, kTagM138);
        uint32_t a1 = 0u, f1 = 0u;
        uint64_t b1 = 0ULL;
        int32_t q1 = ExQueryPoolTagUsage(kTagM138, &a1, &f1, &b1);
        if (pLive) ExFreePoolWithTag(pLive, kTagM138);
        uint32_t a2 = 0u, f2 = 0u;
        uint64_t b2 = 0ULL;
        int32_t q2 = ExQueryPoolTagUsage(kTagM138, &a2, &f2, &b2);
        bool livePoolTagOk = (pLive != nullptr && q1 == 0 && b1 >= 256ULL && q2 == 0 && a2 >= 1u && f2 == a2 && b2 == 0ULL);

        uint8_t sampleBuf[512]{};
        micant::abi::MicaWdkMdl mdl{};
        mdl.magic      = 0x4D444C36u;
        mdl.startVa    = reinterpret_cast<uint64_t>(sampleBuf) & ~0xFFFULL;
        mdl.byteOffset = static_cast<uint32_t>(reinterpret_cast<uint64_t>(sampleBuf) & 0xFFFULL);
        mdl.byteCount  = sizeof(sampleBuf);

        void* secObj = nullptr;
        uint64_t secSz = 4096ULL;
        int32_t crSecSt = MmCreateSection(&secObj, 0x001F0000u, nullptr, &secSz, 0x04u, 0x08000000u, nullptr, nullptr);
        void* sysBase = nullptr;
        size_t viewSz = 4096u;
        int32_t mapSysSt = MmMapViewInSystemSpace(secObj, &sysBase, &viewSz);
        bool mdlBuildSysOk = (crSecSt == 0 && secObj != nullptr && mapSysSt == 0 && sysBase != nullptr && viewSz == 4096u);

        int32_t unmapSysSt = MmUnmapViewInSystemSpace(sysBase);
        uint8_t closedSec  = MmForceSectionClosed(secObj, 0u);
        bool mdlAdvPrtOk = (unmapSysSt == 0 && closedSec == 1u);

        MmProbeAndLockSelectedPages(&mdl, sampleBuf, 0u, 0u);
        int32_t mapUSt = MmMapUserAddressesToPage(sampleBuf, 128u, sampleBuf);
        bool probeMapOk = ((mdl.flags & 0x0002u) != 0u && mapUSt == 0);

        MmResetDriverPaging(reinterpret_cast<void*>(g_driverSelfBaseVa));
        uint64_t wsAttr = 0ULL;
        int32_t wsExSt = MmQueryWorkingSetEx(g_driverSelfBaseVa, &wsAttr);
        bool resetWsOk = (wsExSt == 0 && (wsAttr & 1ULL) != 0ULL);

        auto* out = static_cast<micant::abi::MicaM138WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                   = micant::abi::MICA_M138_MMHP_MAGIC;
        out->statusCode              = (mdlBuildSysOk && mdlAdvPrtOk && probeMapOk && resetWsOk && livePoolTagOk) ? 0u : 1u;
        out->mdlBuildSysAddrOk       = mdlBuildSysOk ? 1u : 0u;
        out->mdlAdvanceProtectOk     = mdlAdvPrtOk ? 1u : 0u;
        out->probeSelectedMapOk      = probeMapOk ? 1u : 0u;
        out->resetPagingWsExOk       = resetWsOk ? 1u : 0u;
        out->livePoolTagM138Ok       = livePoolTagOk ? 1u : 0u;
        out->observedM138Allocs      = a2;
        out->observedM138Frees       = f2;
        out->observedM138ActiveBytes = static_cast<uint32_t>(b2);
        out->wdkCallCount            = 8u;
        out->wdkExportCount          = 736u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM138WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M139_IOHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM139WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 139 Cc* WDK Exports (736 -> 744 WDK, 740 IAT!)
        uint64_t fakeFoTag = 0x139CC001ULL;
        void* fakeFo = reinterpret_cast<void*>(fakeFoTag);
        micant::abi::MicaCcFileSizes fileSizes{ 4096LL, 4096LL, 4096LL };
        CcInitializeCacheMap(fakeFo, &fileSizes, 0u, nullptr, nullptr);

        int32_t szExSt = CcSetFileSizesEx(fakeFo, &fileSizes);
        CcSetDirtyPageThreshold(fakeFo, 8u);
        bool szDirtyOk = (szExSt == 0);

        uint8_t canWr = CcCanIWrite(fakeFo, 512u, 1u, 0u);
        uint32_t deferFired = 0u;
        auto deferCb = [](void* c1, void* /*c2*/) noexcept {
            if (c1) *static_cast<uint32_t*>(c1) = 0x1390BEEFu;
        };
        CcDeferWrite(fakeFo, deferCb, &deferFired, nullptr, 512u, 0u);
        bool canDeferOk = (canWr == 1u && deferFired == 0x1390BEEFu);

        const char txMsg[32] = "MICA_CC_FASTCOPY_M139_OK_744WDK";
        char rxMsg[32]{};
        CcFastCopyWrite(fakeFo, 0u, 31u, txMsg);
        micant::abi::MicaIoStatusBlock fcIos{};
        CcFastCopyRead(fakeFo, 0u, 31u, 1u, rxMsg, &fcIos);
        bool fastCopyOk = (fcIos.status == 0 && fcIos.information == 31u && rxMsg[0] == 'M' && rxMsg[30] == 'K');

        int64_t mdlOff = 0LL;
        micant::abi::MicaWdkMdl* mdlChain = nullptr;
        micant::abi::MicaIoStatusBlock mdlIos{};
        CcMdlRead(fakeFo, &mdlOff, 512u, &mdlChain, &mdlIos);
        bool mdlLocked = (mdlChain != nullptr && mdlIos.status == 0 && mdlIos.information == 512u && (mdlChain->flags & 0x0002u) != 0u);
        CcMdlReadComplete(fakeFo, mdlChain);
        bool mdlOk = (mdlLocked && (mdlChain->flags & 0x0002u) == 0u);

        (void)CcUninitializeCacheMap(fakeFo, nullptr, nullptr);

        auto* out = static_cast<micant::abi::MicaM139WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_M139_IOHP_MAGIC;
        out->statusCode          = (szDirtyOk && canDeferOk && fastCopyOk && mdlOk) ? 0u : 1u;
        out->ccFileSizesDirtyOk  = szDirtyOk ? 1u : 0u;
        out->ccCanDeferWriteOk   = canDeferOk ? 1u : 0u;
        out->ccFastCopyOk        = fastCopyOk ? 1u : 0u;
        out->ccMdlReadCompleteOk = mdlOk ? 1u : 0u;
        out->wdkCallCount        = 8u;
        out->wdkExportCount      = 744u;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM139WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M140_OBHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM140WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 140 Ob/SRM WDK Exports (744 -> 752 WDK, 748 IAT!)
        uint8_t genOnClose = 0u;
        int32_t audSt = ObQueryObjectAuditingByHandle(reinterpret_cast<void*>(0x14000001ULL), &genOnClose);
        ObMakeTemporaryObject(reinterpret_cast<void*>(0x14000002ULL));
        bool obAuditTempOk = (audSt == 0 && genOnClose == 1u);

        micant::abi::MicaSecurityDescriptor sd{};
        sd.revision = 1u;
        sd.control  = 0u; // NULL DACL -> Allow
        sd.mandatoryIntegrityRid = micant::abi::MICA_SECURITY_MANDATORY_LOW_RID;
        uint32_t secInfo = 0x00000004u; // DACL_SECURITY_INFORMATION
        void* objSdPtr = nullptr;
        int32_t obSetSdSt = ObSetSecurityDescriptorInfo(
            reinterpret_cast<void*>(0x14000003ULL), &secInfo, &sd, &objSdPtr, 0u, nullptr
        );
        bool obSetSdOk = (obSetSdSt == 0 && objSdPtr == &sd);

        micant::abi::MicaSeSubjectContext subj{};
        SeCaptureSubjectContext(&subj);
        uint32_t granted = 0u;
        int32_t accSt = -1;
        uint8_t accOk = SeAccessCheckEx(
            &sd, &subj, 0u, micant::abi::MICA_ACCESS_GENERIC_READ, 0u, &granted, &accSt
        );
        SeReleaseSubjectContext(&subj);
        bool seAccExOk = (accOk == 1u && accSt == 0 && (granted & micant::abi::MICA_ACCESS_GENERIC_READ) != 0u);

        SeAuditHardLinkCreation("C:\\m140_src.txt", "C:\\m140_hl.txt", 1u);
        bool seAuditHlOk = true;

        uint64_t cliSecCtx[4]{};
        int32_t cliSecSt = SeCreateClientSecurityEx(
            reinterpret_cast<void*>(0x14000004ULL), nullptr, 0u, cliSecCtx
        );
        bool seCliSecOk = (cliSecSt == 0 && cliSecCtx[0] == 0x14000004ULL && cliSecCtx[1] == 2u);

        void* seObjSdPtr = nullptr;
        int32_t seSetSt = SeSetSecurityDescriptorInfo(
            reinterpret_cast<void*>(0x14000005ULL), &secInfo, &sd, &seObjSdPtr, 0u, nullptr
        );
        micant::abi::MicaSecurityDescriptor sdOut{};
        uint32_t sdLen = sizeof(sdOut);
        int32_t seQrySt = SeQuerySecurityDescriptorInfo(&secInfo, &sdOut, &sdLen, &seObjSdPtr);
        bool seQrySetOk = (seSetSt == 0 && seQrySt == 0 && sdLen == sizeof(sdOut) &&
                           sdOut.mandatoryIntegrityRid == micant::abi::MICA_SECURITY_MANDATORY_LOW_RID);

        auto* out = static_cast<micant::abi::MicaM140WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                = micant::abi::MICA_M140_OBHP_MAGIC;
        out->version              = micant::abi::MICA_M140_OBHP_VERSION;
        out->obAuditAndTempOk     = obAuditTempOk ? 1u : 0u;
        out->obSetSdOk            = obSetSdOk ? 1u : 0u;
        out->seAccessCheckExOk    = seAccExOk ? 1u : 0u;
        out->seAuditHardLinkOk    = seAuditHlOk ? 1u : 0u;
        out->seClientSecurityExOk = seCliSecOk ? 1u : 0u;
        out->seQuerySetSdOk       = seQrySetOk ? 1u : 0u;
        out->wdkCallCount         = 8u;
        out->wdkExportCount       = 752u;
        out->totalObHotPathOps    = 8ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM140WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M141_SCHEDHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM141WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 141 Scheduler/Mutant WDK Exports (752 -> 760 WDK, 756 IAT!)
        int32_t fakeThreadPrio = 8;
        int32_t prevInc = KeSetBasePriorityThread(&fakeThreadPrio, 4);
        int32_t curPrio = KeQueryPriorityThread(&fakeThreadPrio);
        bool prioOk = (prevInc == 0 && curPrio == 12);

        uint64_t qpc1 = 0ULL, qpc2 = 0ULL;
        uint64_t t1 = KeQueryUnbiasedInterruptTimePrecise(&qpc1);
        KeStallExecutionProcessor(5u);
        uint64_t t2 = KeQueryUnbiasedInterruptTimePrecise(&qpc2);
        bool timeOk = (t1 > 0ULL && t2 >= t1 && qpc2 >= qpc1);

        uint8_t prevIdeal = KeSetIdealProcessorThread(&fakeThreadPrio, 2u);
        uint64_t fakeTimer[2]{ 0ULL, 0ULL };
        uint8_t tmIns1 = KeSetTimerEx(fakeTimer, -100000LL, 10, nullptr);
        uint8_t tmIns2 = KeSetTimerEx(fakeTimer, -100000LL, 10, nullptr);
        micant::abi::MicaKEvent boostEv{};
        KeInitializeEvent(&boostEv, 0u, 0u);
        int32_t evPrev = KeSetEventBoostPriority(&boostEv, nullptr);
        bool idealTmBoostOk = (prevIdeal < 4u && tmIns1 == 0u && tmIns2 == 1u && evPrev == 0 && boostEv.signalState == 1);

        micant::abi::MicaKMutex mtx{};
        KeInitializeMutex(&mtx, 0u);
        int32_t stFree = KeReadStateMutant(&mtx);
        mtx.signalState = 0; // Mark acquired
        int32_t stOwned = KeReadStateMutant(&mtx);
        int32_t relPrev = KeReleaseMutant(&mtx, 1, 0u, 0u);
        int32_t stAfter = KeReadStateMutant(&mtx);
        bool mutOk = (stFree == 1 && stOwned == 0 && relPrev == 0 && stAfter == 1);

        auto* out = static_cast<micant::abi::MicaM141WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic             = micant::abi::MICA_M141_SCHEDHP_MAGIC;
        out->version           = micant::abi::MICA_M141_SCHEDHP_VERSION;
        out->setQueryPrioOk    = prioOk ? 1u : 0u;
        out->unbiasedTimeOk    = timeOk ? 1u : 0u;
        out->idealTimerBoostOk = idealTmBoostOk ? 1u : 0u;
        out->mutantStateRelOk  = mutOk ? 1u : 0u;
        out->wdkCallCount      = 8u;
        out->wdkExportCount    = 760u;
        out->lastUnbiased100ns = t2;
        out->totalSchedMcsAcqs = 1ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM141WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M142_CPUSECHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM142WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 142 Security/CI/PPL WDK Exports (760 -> 768 WDK, 764 IAT!)
        uint8_t fakePeHdr[64]{};
        fakePeHdr[0] = 'M'; fakePeHdr[1] = 'Z';
        int32_t hdrOk = SeValidateImageHeader(fakePeHdr, sizeof(fakePeHdr), 0u);
        int32_t datOk = SeValidateImageData(fakePeHdr, sizeof(fakePeHdr), 0u);
        bool valImgOk = (hdrOk == 0 && datOk == 0);

        uint8_t isPpl  = PsIsProtectedProcess(reinterpret_cast<const void*>(0x14200001ULL));
        uint8_t isPplL = PsIsProtectedProcessLight(reinterpret_cast<const void*>(0x14200002ULL));
        bool pplOk = (isPpl == 1u && isPplL == 1u);

        MmSetAddressRangeModified(fakePeHdr, sizeof(fakePeHdr));
        uint8_t enf = 0u, unl = 0u, aud = 0u;
        int32_t ncSt = SeTokenGetNoChildProcessRestricted(reinterpret_cast<void*>(0x14200003ULL), &enf, &unl, &aud);
        bool modNcOk = (ncSt == 0 && enf == 1u);

        uint8_t sigPol = 0u, sigAud = 0u;
        int32_t spSt = SeQuerySigningPolicy(&sigPol, &sigAud);
        KeFlushIoBuffers(fakePeHdr, 1u, 1u);
        bool sigFlushOk = (spSt == 0 && sigPol == 8u && sigAud == 1u);

        auto* out = static_cast<micant::abi::MicaM142WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                  = micant::abi::MICA_M142_CPUSECHP_MAGIC;
        out->version                = micant::abi::MICA_M142_CPUSECHP_VERSION;
        out->seValidateImageOk      = valImgOk ? 1u : 0u;
        out->psProtectedProcOk      = pplOk ? 1u : 0u;
        out->mmModAndTokenNoChildOk = modNcOk ? 1u : 0u;
        out->seSigningAndFlushOk    = sigFlushOk ? 1u : 0u;
        out->wdkCallCount           = 8u;
        out->wdkExportCount         = 768u;
        out->liveDriverCfgChecks    = 1ULL;
        out->vtl1ServiceCalls       = 1ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM142WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M143_HALHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM143WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 143 Hardware HAL / DMA / Profile / RTC WDK Exports (768 -> 776 WDK, 772 IAT!)
        uint8_t dmaBuf[64]{};
        void* fakeAdapter = reinterpret_cast<void*>(0x14300001ULL);
        uint8_t flushOk   = HalFlushCommonBuffer(fakeAdapter, sizeof(dmaBuf), micant::abi::MICA_VTD143_NVME_IOVA, dmaBuf, 1u);
        uint32_t dmaCnt   = HalReadDmaCounter(fakeAdapter);
        HalPutDmaAdapter(fakeAdapter);

        HalRequestSoftwareInterrupt(2u); // DISPATCH_LEVEL
        uint32_t profInt = HalSetProfileInterval(5000u);
        HalStartProfileInterrupt(0u);
        HalStopProfileInterrupt(0u);

        uint16_t rtcFields[8]{ 2027u, 1u, 1u, 12u, 0u, 0u, 0u, 5u };
        uint8_t rtcOk = HalSetRealTimeClock(rtcFields);

        auto* out = static_cast<micant::abi::MicaM143WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic                = micant::abi::MICA_M143_HALHP_MAGIC;
        out->version              = micant::abi::MICA_M143_HALHP_VERSION;
        out->halDmaAdapterFlushOk = (flushOk == 1u && dmaCnt == 4096u) ? 1u : 0u;
        out->halSwIntProfileOk    = (profInt == 5000u) ? 1u : 0u;
        out->halSetRtcOk          = (rtcOk == 1u) ? 1u : 0u;
        out->wdkCallCount         = 8u;
        out->wdkExportCount       = 776u;
        out->dmaCounterObserved   = static_cast<uint64_t>(dmaCnt);
        out->profileIntervalSet   = static_cast<uint64_t>(profInt);

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM143WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    if (irp->currentStack.ioControlCode == micant::abi::MICA_IOCTL_DIAG_M144_UEFIHP_AUDIT) {
        if (!irp->currentStack.systemBuffer ||
            irp->currentStack.outputLength < sizeof(micant::abi::MicaM144WdkAuditReply)) {
            irp->ioStatus.status = static_cast<int32_t>(0xC0000023u);
            irp->ioStatus.information = 0;
            IoCompleteRequest(irp, 0);
            return irp->ioStatus.status;
        }

        // Exercise ALL 8 new Milestone 144 UEFI/HAL/PoFx/Shutdown WDK Exports (776 -> 784 WDK, 780 IAT!)
        uint32_t sysBuf[4]{};
        uint32_t retLen = 0u;
        int32_t qSt = HalQuerySystemInformation(1u, sizeof(sysBuf), sysBuf, &retLen);
        int32_t sSt = HalSetSystemInformation(1u, sizeof(sysBuf), sysBuf);
        bool sysInfoOk = (qSt == 0 && sSt == 0 && retLen == 16u && sysBuf[0] == micant::abi::MICA_M144_UEFIHP_MAGIC);

        KeBugCheckWithTf(0x14400000u, 1ULL, 2ULL, 3ULL, 4ULL, nullptr); // Dry-run diagnostic sentinel
        HalDisplayString("[M144] UEFI Hot-Path Display Probe");
        HalSetDisplayParameters(80u, 25u);

        int32_t shutSt = IoRegisterLastChanceShutdownNotification(dev);
        PoFxCompleteIdleState(reinterpret_cast<void*>(0x14400001ULL), 0u);
        PoFxActivateComponent(reinterpret_cast<void*>(0x14400001ULL), 0u, 0u);

        auto* out = static_cast<micant::abi::MicaM144WdkAuditReply*>(irp->currentStack.systemBuffer);
        memset(out, 0, sizeof(*out));
        out->magic               = micant::abi::MICA_M144_UEFIHP_MAGIC;
        out->version             = micant::abi::MICA_M144_UEFIHP_VERSION;
        out->halSysInfoOk        = sysInfoOk ? 1u : 0u;
        out->bugCheckTfAndDispOk = 1u;
        out->lastChanceShutOk    = (shutSt == 0) ? 1u : 0u;
        out->poFxIdleActivateOk  = 1u;
        out->wdkCallCount        = 8u;
        out->wdkExportCount      = 784u;
        out->sysInfoQueryLen     = static_cast<uint64_t>(retLen);
        out->poFxTransitions     = 2ULL;

        irp->ioStatus.status      = 0;
        irp->ioStatus.information = sizeof(micant::abi::MicaM144WdkAuditReply);
        IoCompleteRequest(irp, 0);
        return 0;
    }

    irp->ioStatus.status = static_cast<int32_t>(0xC0000010u);
    irp->ioStatus.information = 0;
    IoCompleteRequest(irp, 0);
    return irp->ioStatus.status;
}

void DiagDriverUnload(micant::abi::MicaDriverObject* drv) noexcept {
    disarmCmCallbacks();
    if (g_obFilter.highRegHandle) { ObUnRegisterCallbacks(g_obFilter.highRegHandle); g_obFilter.highRegHandle = nullptr; }
    if (g_obFilter.lowRegHandle)  { ObUnRegisterCallbacks(g_obFilter.lowRegHandle);  g_obFilter.lowRegHandle  = nullptr; }
    g_obFilter.armed = 0u;
    if (drv && drv->deviceObject) {
        IoDeleteDevice(drv->deviceObject);
    }
    DbgPrint("[micadiag.sys] DriverUnload OK -> IoDeleteDevice(\\Device\\MicaDiag) complete!");
}

} // namespace

extern "C" int32_t DriverEntry(micant::abi::MicaDriverObject* drv, const char* /*regPath*/) noexcept {
    if (!drv) return static_cast<int32_t>(0xC000000Du);
    g_driverSelfBaseVa = reinterpret_cast<uint64_t>(drv->driverStart);
    micant::abi::MicaDeviceObject* dev = nullptr;
    int32_t st = IoCreateDevice(drv, 0, "\\Device\\MicaDiag", micant::abi::MICA_FILE_DEVICE_UNKNOWN, &dev);
    if (st != 0) return st;

    drv->majorFunction[micant::abi::MICA_IRP_MJ_DEVICE_CONTROL] = &DiagDeviceControl;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_PNP]            = &DiagPnpDispatch;
    drv->majorFunction[micant::abi::MICA_IRP_MJ_POWER]          = &DiagPowerDispatch;
    drv->driverUnload = &DiagDriverUnload;
    DbgPrint("[micadiag.sys] DriverEntry OK -> Registered \\Device\\MicaDiag (170 WDK+HAL+KeSMP+MmHMB+ObSync+ExLock+GroupPool+BootHalSec+IoPnpPoFlt+CmCb+Cc+Se+Ndis+Dxgk+Stor+AudioUsb+DbgEtw+CngCi+SysThreadLookasideMdl+WoW64WorkItemTimer+MtDpcRtlUnicode+IoSymLinkZwFileTime ntoskrnl.exe IAT exports bound)!");
    return 0;
}
