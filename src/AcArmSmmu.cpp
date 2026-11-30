/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMapper.h>
#include <IOKit/IOService.h>
#include <libkern/OSByteOrder.h>

static void
SmmuCleanInvalidateVa (uint64_t va, uint64_t len)
{
  if ((va == 0ULL) || (len == 0ULL)) {
    return;
  }

  uint64_t start = va & ~63ULL;
  uint64_t end   = (va + len + 63ULL) & ~63ULL;
  for (uint64_t p = start; p < end; p += 64ULL) {
    __asm__ volatile ("dc civac, %0" : : "r"(p) : "memory");
  }
  __asm__ volatile ("dsb sy" ::: "memory");
}

static void
SmmuCleanVa (uint64_t va, uint64_t len)
{
  if ((va == 0ULL) || (len == 0ULL)) {
    return;
  }

  uint64_t start = va & ~63ULL;
  uint64_t end   = (va + len + 63ULL) & ~63ULL;
  for (uint64_t p = start; p < end; p += 64ULL) {
    __asm__ volatile ("dc cvac, %0" : : "r"(p) : "memory");
  }
  __asm__ volatile ("dsb sy" ::: "memory");
}

// ARM SMMUv2 register offsets (GR0 and Context Bank)
static constexpr uint32_t kSmmuCr0         = 0x0000;
static constexpr uint32_t kSmmuIdr0        = 0x0020;
static constexpr uint32_t kSmmuIdr1        = 0x0024;
static constexpr uint32_t kSmmuIdr2        = 0x0028;
static constexpr uint32_t kSmmuGfsr        = 0x0048;
static constexpr uint32_t kSmmuTlbiAllNsnh = 0x0060;
static constexpr uint32_t kSmmuTlbGsync    = 0x0070;
static constexpr uint32_t kSmmuTlbGstatus  = 0x0074;
static constexpr uint32_t kSmmuSmrBase     = 0x0800;
static constexpr uint32_t kSmmuS2crBase    = 0x0C00;

// GR1 offsets (at base + pageSize)
static constexpr uint32_t kSmmuCbarBase  = 0x0000;
static constexpr uint32_t kSmmuCba2rBase = 0x0800;

// Context Bank offsets
static constexpr uint32_t kCbSctlr     = 0x0000;
static constexpr uint32_t kCbTtbr0     = 0x0020;
static constexpr uint32_t kCbTcr       = 0x0030;
static constexpr uint32_t kCbTcr2      = 0x0010;
static constexpr uint32_t kCbMair0     = 0x0038;
static constexpr uint32_t kCbMair1     = 0x003C;
static constexpr uint32_t kCbFsr       = 0x0058;
static constexpr uint32_t kCbFar       = 0x0060;
static constexpr uint32_t kCbFsynr0    = 0x0068;
static constexpr uint32_t kCbTlbiAll   = 0x0618;
static constexpr uint32_t kCbTlbSync   = 0x07F0;
static constexpr uint32_t kCbTlbStatus = 0x07F4;

static constexpr uint32_t kSmrValid          = (1u << 31);
static constexpr uint32_t kS2crTypeTrans     = (0u << 16);
static constexpr uint32_t kS2crPrivCfgUnpriv = 0u;
static constexpr uint32_t kCbarTypeS1        = (1u << 16); // Stage 1 with Stage 2 bypass
static constexpr uint32_t kCba2rVa64         = (1u << 0);

static constexpr uint32_t kCbSctlrM   = (1u << 0);
static constexpr uint32_t kCbSctlrTre = (1u << 1);
static constexpr uint32_t kCbSctlrAfe = (1u << 2);

// 96 MiB 4 KiB-page 32-bit IOVA window at l1[1] (1 GiB = 0x4000_0000, usable by both 32-bit and 64-bit masters)
static constexpr uint64_t kIovaL1Index     = 1ULL;
static constexpr uint64_t kIovaWindowBase  = (kIovaL1Index << 30); // 0x40000000
static constexpr uint32_t kIovaL3Tables    = 48u;                  // 48 x 2 MiB = 96 MiB
static constexpr uint32_t kIovaTotalPages  = kIovaL3Tables * 512u; // 24576 x 4 KiB pages
static constexpr uint32_t kIovaBitmapWords = kIovaTotalPages / 64u;

class AcArmSmmu;

class AcSmmuMapper : public IOMapper {
OSDeclareDefaultStructors (AcSmmuMapper)

  public : static AcSmmuMapper *withSmmu (AcArmSmmu *smmu);
  virtual bool     initHardware (IOService *provider) override;
  virtual void     free () override;
  virtual uint64_t getPageSize (void) const override;
  virtual IOReturn iovmMapMemory (IOMemoryDescriptor *memory, uint64_t descriptorOffset, uint64_t length,
                                  uint32_t mapOptions, const IODMAMapSpecification *mapSpecification,
                                  IODMACommand *dmaCommand, const IODMAMapPageList *pageList, uint64_t *mapAddress,
                                  uint64_t *mapLength) override;
  virtual IOReturn iovmUnmapMemory (IOMemoryDescriptor *memory, IODMACommand *dmaCommand, uint64_t mapAddress,
                                    uint64_t mapLength) override;
  virtual IOReturn iovmInsert (uint32_t options, uint64_t mapAddress, uint64_t offset, uint64_t physicalAddress,
                               uint64_t length) override;
  virtual uint64_t mapToPhysicalAddress (uint64_t mappedAddress) override;
  virtual IOReturn callPlatformFunction (const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                         void *param3, void *param4) override;
  virtual IOReturn callPlatformFunction (const char *functionName, bool waitForFunction, void *param1, void *param2,
                                         void *param3, void *param4) override;

private:
  AcArmSmmu      *mSmmu         = nullptr;
  const OSSymbol *mSetActiveSym = nullptr;
};

class AcArmSmmu : public IOService {
OSDeclareDefaultStructors (AcArmSmmu)

  public : virtual bool start (IOService *provider) override;
  virtual void     stop (IOService *provider) override;
  virtual void     free () override;
  virtual IOReturn callPlatformFunction (const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                         void *param3, void *param4) override;

  IOReturn mapIovaMemory (IOMemoryDescriptor *memory, uint64_t descriptorOffset, uint64_t length,
                          const IODMAMapPageList *pageList, uint64_t *mapAddress, uint64_t *mapLength);
  IOReturn unmapIovaMemory (uint64_t mapAddress, uint64_t mapLength);
  uint64_t translateIova (uint64_t mappedAddress);

private:
  IOMemoryMap              *mMap                          = nullptr;
  volatile uint8_t         *mBase                         = nullptr;
  uint32_t                  mPageSize                     = 0x1000;
  uint32_t                  mNumPages                     = 0;
  uint32_t                  mNumSmr                       = 0;
  uint32_t                  mNumCb                        = 0;
  int32_t                   mIdCb                         = -1;
  IOBufferMemoryDescriptor *mPtDesc                       = nullptr;
  uint64_t                  mPtPhys                       = 0;
  IOBufferMemoryDescriptor *mL2Desc                       = nullptr;
  uint64_t                  mL2Phys                       = 0;
  IOBufferMemoryDescriptor *mL3Desc                       = nullptr;
  uint64_t                 *mL3Va                         = nullptr;
  uint64_t                  mIovaBitmap[kIovaBitmapWords] = {};
  uint32_t                  mMapCount                     = 0;
  uint32_t                  mUnmapCount                   = 0;
  uint32_t                  mActivePages                  = 0;
  AcSmmuMapper             *mMapper                       = nullptr;
  bool                      mGlobalBypass                 = false;
  IOLock                   *mLock                         = nullptr;
  const OSSymbol           *mBindSym                      = nullptr;
  const OSSymbol           *mFaultSym                     = nullptr;
  const OSSymbol           *mMapperSym                    = nullptr;
  const OSSymbol           *mMapMemSym                    = nullptr;
  const OSSymbol           *mUnmapMemSym                  = nullptr;

  uint32_t rd32 (uint64_t off) const
  {
    return *(volatile uint32_t *)(mBase + off);
  }
  void wr32 (uint64_t off, uint32_t val)
  {
    *(volatile uint32_t *)(mBase + off) = val;
  }
  void wr64 (uint64_t off, uint64_t val)
  {
    wr32 (off, (uint32_t)(val & 0xFFFFFFFFULL));
    wr32 (off + 4u, (uint32_t)(val >> 32));
  }

  uint64_t gr1Off (uint32_t reg) const
  {
    return (uint64_t)mPageSize + reg;
  }
  uint64_t cbOff (uint32_t cb, uint32_t reg) const
  {
    return (uint64_t)(mNumPages + cb) * (uint64_t)mPageSize + reg;
  }

  void     tlbSyncGlobal ();
  void     tlbSyncCb (uint32_t cb);
  bool     initIdentityContextBank ();
  IOReturn bindStreamId (uint16_t sid, uint16_t mask);
};

OSDefineMetaClassAndStructors (AcSmmuMapper, IOMapper) OSDefineMetaClassAndStructors (AcArmSmmu, IOService)

  AcSmmuMapper *AcSmmuMapper::withSmmu (AcArmSmmu *smmu)
{
  if (smmu == nullptr) {
    return nullptr;
  }

  AcSmmuMapper *mapper = OSTypeAlloc (AcSmmuMapper);
  if (mapper == nullptr) {
    return nullptr;
  }

  if (!mapper->init ()) {
    mapper->release ();
    return nullptr;
  }

  mapper->mSmmu         = smmu;
  mapper->mSetActiveSym = OSSymbol::withCStringNoCopy ("setActive");
  smmu->retain ();
  return mapper;
}

bool
AcSmmuMapper::initHardware (IOService *provider)
{
  (void)provider;
  return true;
}

void
AcSmmuMapper::free ()
{
  if (mSetActiveSym != nullptr) {
    mSetActiveSym->release ();
    mSetActiveSym = nullptr;
  }

  if (mSmmu != nullptr) {
    mSmmu->release ();
    mSmmu = nullptr;
  }

  IOMapper::free ();
}

uint64_t
AcSmmuMapper::getPageSize (void) const
{
  return 4096ULL;
}

IOReturn
AcSmmuMapper::iovmMapMemory (IOMemoryDescriptor *memory, uint64_t descriptorOffset, uint64_t length,
                             uint32_t mapOptions, const IODMAMapSpecification *mapSpecification,
                             IODMACommand *dmaCommand, const IODMAMapPageList *pageList, uint64_t *mapAddress,
                             uint64_t *mapLength)
{
  (void)mapOptions;
  (void)mapSpecification;
  (void)dmaCommand;
  if (mSmmu == nullptr) {
    return kIOReturnNotReady;
  }
  return mSmmu->mapIovaMemory (memory, descriptorOffset, length, pageList, mapAddress, mapLength);
}

IOReturn
AcSmmuMapper::iovmUnmapMemory (IOMemoryDescriptor *memory, IODMACommand *dmaCommand, uint64_t mapAddress,
                               uint64_t mapLength)
{
  (void)memory;
  (void)dmaCommand;
  if (mSmmu == nullptr) {
    return kIOReturnNotReady;
  }
  return mSmmu->unmapIovaMemory (mapAddress, mapLength);
}

IOReturn
AcSmmuMapper::iovmInsert (uint32_t options, uint64_t mapAddress, uint64_t offset, uint64_t physicalAddress,
                          uint64_t length)
{
  (void)options;
  (void)mapAddress;
  (void)offset;
  (void)physicalAddress;
  (void)length;
  return kIOReturnUnsupported;
}

uint64_t
AcSmmuMapper::mapToPhysicalAddress (uint64_t mappedAddress)
{
  if (mSmmu == nullptr) {
    return mappedAddress;
  }
  return mSmmu->translateIova (mappedAddress);
}

IOReturn
AcSmmuMapper::callPlatformFunction (const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                    void *param3, void *param4)
{
  if ((functionName != nullptr) && ((functionName == mSetActiveSym) || functionName->isEqualTo ("setActive"))) {
    return kIOReturnSuccess;
  }

  return IOMapper::callPlatformFunction (functionName, waitForFunction, param1, param2, param3, param4);
}

IOReturn
AcSmmuMapper::callPlatformFunction (const char *functionName, bool waitForFunction, void *param1, void *param2,
                                    void *param3, void *param4)
{
  if ((functionName != nullptr) && (strcmp (functionName, "setActive") == 0)) {
    return kIOReturnSuccess;
  }

  return IOMapper::callPlatformFunction (functionName, waitForFunction, param1, param2, param3, param4);
}

void
AcArmSmmu::tlbSyncGlobal ()
{
  wr32 (kSmmuTlbGsync, 0);
  for (uint32_t i = 0; i < 100000; i++) {
    if ((rd32 (kSmmuTlbGstatus) & 1u) == 0u) {
      break;
    }
    IODelay (1);
  }
}

void
AcArmSmmu::tlbSyncCb (uint32_t cb)
{
  wr32 (cbOff (cb, kCbTlbSync), 0);
  for (uint32_t i = 0; i < 100000; i++) {
    if ((rd32 (cbOff (cb, kCbTlbStatus)) & 1u) == 0u) {
      break;
    }
    IODelay (1);
  }
}

bool
AcArmSmmu::initIdentityContextBank ()
{
  // Allocate one 4 KiB-aligned page for Level-1 Stage-1 identity table (512 x 1 GiB blocks = 512 GiB).
  // Use 39-bit PA mask (0x7FFFFFF000) to support DRAM above 4 GiB while guaranteeing 4 KiB alignment.
  mPtDesc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask (
    kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous, 0x1000, 0x0000007FFFFFF000ULL);
  if (mPtDesc == nullptr) {
    IOLog ("AcArmSmmu: failed to allocate 4 KiB L1 identity page table\n");
    return false;
  }

  if (mPtDesc->prepare () != kIOReturnSuccess) {
    IOLog ("AcArmSmmu: failed to prepare L1 page table\n");
    return false;
  }

  mPtPhys = mPtDesc->getPhysicalSegment (0, nullptr);
  if ((mPtPhys == 0) || ((mPtPhys & 0xFFFULL) != 0)) {
    IOLog ("AcArmSmmu: L1 page table phys 0x%llx misaligned\n", (unsigned long long)mPtPhys);
    return false;
  }

  uint64_t *l1      = (uint64_t *)mPtDesc->getBytesNoCopy ();
  uint32_t  idr2Pre = rd32 (kSmmuIdr2);
  uint32_t  oasPre  = (idr2Pre >> 4) & 0x7u;
  uint64_t  maxGb   = 64ULL; // oas=1 -> 36-bit PA (64 GiB)
  if (oasPre == 0u) {
    maxGb = 4ULL;
  } else if (oasPre == 2u) {
    maxGb = 512ULL; // 40-bit PA (1 TiB), L1 covers 512 GiB
  } else if (oasPre >= 3u) {
    maxGb = 512ULL;
  }

  // L1 1 GiB block descriptor (4 KiB granule, T0SZ=25 => 39-bit IA starting at Level 1):
  // Leave [0, 2 GiB) unmapped so stray NULL/low-address DMA faults safely in SMMU instead
  // of hitting SoC MMIO or TZ/XPU-protected space; map DRAM range [2 GiB, maxGb).
  // Use non-coherent DMA attributes (MAIR0[7:0]=0x44 Normal-NC, SH=2 Outer Shareable).
  for (uint64_t idx = 0; idx < 512; idx++) {
    if ((idx >= 2ULL) && (idx < maxGb) && (idx != kIovaL1Index)) {
      uint64_t pa = idx << 30;
      l1[idx]     = pa | (1ULL << 10) | (2ULL << 8) | (1ULL << 6) | 1ULL;
    } else {
      l1[idx] = 0ULL;
    }
  }

  // Allocate L2 (4 KiB) and 48 x L3 tables (192 KiB -> 96 MiB of 4 KiB 32-bit IOVA pages at l1[1])
  mL2Desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask (
    kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous, 0x1000, 0x0000007FFFFFF000ULL);
  mL3Desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask (kernel_task, kIODirectionInOut, kIovaL3Tables * 0x1000u,
                                                              0x0000007FFFFFF000ULL);
  if ((mL2Desc != nullptr) && (mL3Desc != nullptr) && (mL2Desc->prepare () == kIOReturnSuccess) &&
      (mL3Desc->prepare () == kIOReturnSuccess)) {
    mL2Phys      = mL2Desc->getPhysicalSegment (0, nullptr, kIOMemoryMapperNone);
    uint64_t *l2 = (uint64_t *)mL2Desc->getBytesNoCopy ();
    mL3Va        = (uint64_t *)mL3Desc->getBytesNoCopy ();
    bzero (l2, 0x1000u);
    bzero (mL3Va, kIovaL3Tables * 0x1000u);
    for (uint32_t t = 0; t < kIovaL3Tables; t++) {
      uint64_t l3Pa = mL3Desc->getPhysicalSegment ((IOByteCount)(t * 0x1000u), nullptr, kIOMemoryMapperNone);
      l2[t]         = (l3Pa & ~0xFFFULL) | 3ULL; // Table descriptor
    }
    SmmuCleanVa ((uint64_t)(uintptr_t)mL3Va, kIovaL3Tables * 0x1000u);
    SmmuCleanVa ((uint64_t)(uintptr_t)l2, 0x1000u);
    if ((mL2Phys != 0ULL) && (maxGb > kIovaL1Index)) {
      l1[kIovaL1Index] = (mL2Phys & ~0xFFFULL) | 3ULL; // Table descriptor at 1 GiB (0x40000000)
    }
  } else {
    IOLog ("AcArmSmmu: WARNING failed to allocate L2/L3 IOVA tables (mapper disabled)\n");
  }

  // Clean L1 page table to PoC so non-coherent SMMU table walks observe all entries in DRAM.
  SmmuCleanVa ((uint64_t)(uintptr_t)l1, 0x1000u);

  uint64_t mapLen = mMap->getLength ();

  // Scan down from the top non-secure CB for an unused, NS-writable bank (SCTLR.M == 0)
  for (int32_t cb = (int32_t)mNumCb - 1; cb >= 0; cb--) {
    if ((uint64_t)(mNumPages + (uint32_t)cb + 1u) * (uint64_t)mPageSize > mapLen) {
      continue;
    }

    uint32_t sctlr = rd32 (cbOff ((uint32_t)cb, kCbSctlr));
    if ((sctlr & kCbSctlrM) != 0u) {
      continue;
    }

    // Probe NS writability (skips TZ-protected context banks whose writes are RAZ/WI)
    wr32 (gr1Off (kSmmuCba2rBase + (uint32_t)cb * 4u), kCba2rVa64);
    wr32 (gr1Off (kSmmuCbarBase + (uint32_t)cb * 4u), kCbarTypeS1 | (((uint32_t)cb + 1u) & 0xFFu));
    wr64 (cbOff ((uint32_t)cb, kCbTtbr0), mPtPhys);
    __asm__ volatile ("dsb sy" ::: "memory");
    uint64_t rbLo = rd32 (cbOff ((uint32_t)cb, kCbTtbr0));
    uint64_t rbHi = rd32 (cbOff ((uint32_t)cb, kCbTtbr0 + 4u));
    if (((rbHi << 32) | rbLo) == mPtPhys) {
      mIdCb = cb;
      break;
    }
  }

  if (mIdCb < 0) {
    IOLog ("AcArmSmmu: no free writable Context Bank found (numCb=%u, mapLen=0x%llx)\n", mNumCb,
           (unsigned long long)mapLen);
    return false;
  }

  uint32_t cb = (uint32_t)mIdCb;
  // Configure GR1 CBAR (Stage 1 with Stage 2 bypass, VMID=cb+1) and CBA2R (AArch64)
  wr32 (gr1Off (kSmmuCba2rBase + cb * 4u), kCba2rVa64);
  wr32 (gr1Off (kSmmuCbarBase + cb * 4u), kCbarTypeS1 | ((cb + 1u) & 0xFFu));

  // Program Context Bank registers using hardware IDR2.OAS
  uint32_t idr2 = rd32 (kSmmuIdr2);
  uint32_t oas  = (idr2 >> 4) & 0x7u;
  if (oas > 5u) {
    oas = 5u;
  }

  wr32 (cbOff (cb, kCbSctlr), 0);
  wr32 (cbOff (cb, kCbFsr), 0xFFFFFFFFu);
  wr32 (cbOff (cb, kCbTcr2), (7u << 15) | (oas << 0)); // SEP=upstream(7), PA=oas
  // TCR: T0SZ=25 (39-bit VA -> L1 starts at 1 GiB blocks), IRGN0=1 (WB-WA), ORGN0=1 (WB-WA),
  //      SH0=3 (Inner Shareable), TG0=0 (4 KiB), EPD1=1 (disable TTBR1)
  uint32_t tcr = 25u | (1u << 8) | (1u << 10) | (3u << 12) | (0u << 14) | (1u << 23);
  wr32 (cbOff (cb, kCbTcr), tcr);
  wr32 (cbOff (cb, kCbMair0), 0x00000044u); // Attr0 = Normal Inner/Outer Non-Cacheable
  wr32 (cbOff (cb, kCbMair1), 0x00000000u);
  wr64 (cbOff (cb, kCbTtbr0), mPtPhys);

  __asm__ volatile ("dsb sy" ::: "memory");
  wr32 (cbOff (cb, kCbTlbiAll), 0);
  tlbSyncCb (cb);

  // Enable Stage-1 translation with AFE=1, TRE=1, CFRE=0 (no fault stall)
  wr32 (cbOff (cb, kCbSctlr), kCbSctlrM | kCbSctlrAfe | kCbSctlrTre);
  __asm__ volatile ("dsb sy; isb" ::: "memory");

  IOLog ("AcArmSmmu: identity Stage-1 CB %d ready (L1=0x%llx, oas=%u, pageSize=0x%x, numSmr=%u, numCb=%u)\n", mIdCb,
         (unsigned long long)mPtPhys, oas, mPageSize, mNumSmr, mNumCb);
  return true;
}

IOReturn
AcArmSmmu::mapIovaMemory (IOMemoryDescriptor *memory, uint64_t descriptorOffset, uint64_t length,
                          const IODMAMapPageList *pageList, uint64_t *mapAddress, uint64_t *mapLength)
{
  if ((mBase == nullptr) || (mL3Va == nullptr) || (mIdCb < 0) || (mapAddress == nullptr) || (mapLength == nullptr) ||
      (length == 0ULL)) {
    return kIOReturnBadArgument;
  }

  // On non-coherent ARM64 kernels where _flush_dcache is a no-op, clean+invalidate newly
  // allocated Normal-NC (WIMG_WCOMB) DMA buffers before DMA writes to evict stale WB-WA lines.
  if (memory != nullptr) {
    if (IOBufferMemoryDescriptor *bmd = OSDynamicCast (IOBufferMemoryDescriptor, memory)) {
      uint64_t va = (uint64_t)(uintptr_t)bmd->getBytesNoCopy ();
      uint64_t sz = (uint64_t)bmd->getCapacity ();
      if ((va != 0ULL) && (sz > 0ULL)) {
        SmmuCleanInvalidateVa (va, sz);
      }
    }
  }

  // Determine initial page offset and total 4 KiB pages needed
  uint64_t pageOff = 0ULL;
  if (memory != nullptr) {
    IOByteCount segLen = 0;
    uint64_t pa0 = (uint64_t)memory->getPhysicalSegment ((IOByteCount)descriptorOffset, &segLen, kIOMemoryMapperNone);
    if ((pa0 == 0ULL) || (segLen == 0u)) {
      return kIOReturnNoMemory;
    }
    pageOff = pa0 & 0xFFFULL;
  } else if ((pageList != nullptr) && (pageList->pageList != nullptr) && (pageList->pageListCount > 0u)) {
    pageOff = pageList->pageOffset & 0xFFFULL;
  } else {
    return kIOReturnBadArgument;
  }

  uint32_t numPages = (uint32_t)((pageOff + length + 0xFFFULL) >> 12);
  if ((numPages == 0u) || (numPages > kIovaTotalPages)) {
    return kIOReturnNoResources;
  }

  IOLockLock (mLock);

  // Allocate contiguous run aligned to 4 pages (16 KiB) to satisfy DMA alignment requirements
  int32_t  startPage = -1;
  uint32_t align     = 4u;
  for (uint32_t base = 0u; (base + numPages) <= kIovaTotalPages; base += align) {
    bool ok = true;
    for (uint32_t k = 0u; k < numPages; k++) {
      uint32_t p = base + k;
      if ((mIovaBitmap[p >> 6] & (1ULL << (p & 63u))) != 0ULL) {
        ok = false;
        break;
      }
    }
    if (ok) {
      startPage = (int32_t)base;
      break;
    }
  }

  if (startPage < 0) {
    IOLockUnlock (mLock);
    IOLog ("AcArmSmmu: IOVA pool exhausted (req=%u pages, active=%u/%u)\n", numPages, mActivePages, kIovaTotalPages);
    return kIOReturnNoResources;
  }

  // Mark bitmap and populate L3 4 KiB page descriptors (Normal-NC MAIR0=0x44, Outer Shareable)
  const uint64_t pteAttr = (1ULL << 10) | (2ULL << 8) | (1ULL << 6) | 3ULL;
  if (memory != nullptr) {
    uint64_t pos = 0ULL;
    for (uint32_t k = 0u; k < numPages; k++) {
      IOByteCount segLen = 0;
      uint64_t    pa =
        (uint64_t)memory->getPhysicalSegment ((IOByteCount)(descriptorOffset + pos), &segLen, kIOMemoryMapperNone);
      if ((pa == 0ULL) || (segLen == 0u)) {
        for (uint32_t r = 0u; r < k; r++) {
          mL3Va[(uint32_t)startPage + r] = 0ULL;
        }
        IOLockUnlock (mLock);
        return kIOReturnNoMemory;
      }
      mL3Va[(uint32_t)startPage + k] = (pa & ~0xFFFULL) | pteAttr;
      uint64_t step                  = 0x1000ULL - (pa & 0xFFFULL);
      pos += step;
    }
  } else {
    // Fallback: UPL pageList (host 16 KiB pages = 4 x 4 KiB SMMU pages)
    uint32_t skip4k = pageList->pageOffset >> 12;
    for (uint32_t k = 0u; k < numPages; k++) {
      uint32_t idx4k   = skip4k + k;
      uint32_t uplIdx  = idx4k >> 2;
      uint32_t subPage = idx4k & 3u;
      if (uplIdx >= pageList->pageListCount) {
        for (uint32_t r = 0u; r < k; r++) {
          mL3Va[(uint32_t)startPage + r] = 0ULL;
        }
        IOLockUnlock (mLock);
        return kIOReturnBadArgument;
      }
      uint64_t pa = ((uint64_t)pageList->pageList[uplIdx].opaque[0] << 14) + ((uint64_t)subPage << 12);
      mL3Va[(uint32_t)startPage + k] = (pa & ~0xFFFULL) | pteAttr;
    }
  }

  for (uint32_t k = 0u; k < numPages; k++) {
    uint32_t p = (uint32_t)startPage + k;
    mIovaBitmap[p >> 6] |= (1ULL << (p & 63u));
  }

  SmmuCleanVa ((uint64_t)(uintptr_t)&mL3Va[startPage], (uint64_t)numPages * sizeof (uint64_t));
  wr32 (cbOff ((uint32_t)mIdCb, kCbTlbiAll), 0);
  tlbSyncCb ((uint32_t)mIdCb);

  mMapCount++;
  mActivePages += numPages;
  IOLockUnlock (mLock);

  *mapAddress = kIovaWindowBase + ((uint64_t)startPage << 12) + pageOff;
  *mapLength  = length;
  return kIOReturnSuccess;
}

IOReturn
AcArmSmmu::unmapIovaMemory (uint64_t mapAddress, uint64_t mapLength)
{
  if ((mBase == nullptr) || (mL3Va == nullptr) || (mIdCb < 0) || (mapLength == 0ULL)) {
    return kIOReturnSuccess;
  }

  if ((mapAddress < kIovaWindowBase) || (mapAddress >= (kIovaWindowBase + ((uint64_t)kIovaTotalPages << 12)))) {
    return kIOReturnSuccess;
  }

  uint32_t startPage = (uint32_t)((mapAddress - kIovaWindowBase) >> 12);
  uint32_t numPages  = (uint32_t)(((mapAddress & 0xFFFULL) + mapLength + 0xFFFULL) >> 12);
  if ((startPage + numPages) > kIovaTotalPages) {
    numPages = kIovaTotalPages - startPage;
  }

  IOLockLock (mLock);
  for (uint32_t k = 0u; k < numPages; k++) {
    uint32_t p = startPage + k;
    mL3Va[p]   = 0ULL;
    if ((mIovaBitmap[p >> 6] & (1ULL << (p & 63u))) != 0ULL) {
      mIovaBitmap[p >> 6] &= ~(1ULL << (p & 63u));
      if (mActivePages > 0u) {
        mActivePages--;
      }
    }
  }
  SmmuCleanVa ((uint64_t)(uintptr_t)&mL3Va[startPage], (uint64_t)numPages * sizeof (uint64_t));
  wr32 (cbOff ((uint32_t)mIdCb, kCbTlbiAll), 0);
  tlbSyncCb ((uint32_t)mIdCb);
  mUnmapCount++;
  IOLockUnlock (mLock);

  return kIOReturnSuccess;
}

uint64_t
AcArmSmmu::translateIova (uint64_t mappedAddress)
{
  if ((mL3Va != nullptr) && (mappedAddress >= kIovaWindowBase) &&
      (mappedAddress < (kIovaWindowBase + ((uint64_t)kIovaTotalPages << 12)))) {
    uint32_t p   = (uint32_t)((mappedAddress - kIovaWindowBase) >> 12);
    uint64_t pte = mL3Va[p];
    if ((pte & 3ULL) == 3ULL) {
      return (pte & 0x0000FFFFFFFFF000ULL) | (mappedAddress & 0xFFFULL);
    }
  }
  return mappedAddress;
}

IOReturn
AcArmSmmu::bindStreamId (uint16_t sid, uint16_t mask)
{
  if (mGlobalBypass) {
    IOLog ("AcArmSmmu: SID 0x%x/0x%x allowed (SMMU in global CLIENTPD bypass)\n", sid, mask);
    return kIOReturnSuccess;
  }

  if ((mBase == nullptr) || (mIdCb < 0)) {
    return kIOReturnNotReady;
  }

  sid &= 0x7FFFu;
  mask &= 0x7FFFu;

  IOLockLock (mLock);

  int32_t  slot         = -1;
  int32_t  freeSlot     = -1;
  uint32_t existingSmr  = 0;
  uint32_t existingS2cr = 0;
  uint16_t mergedMask   = mask;
  for (uint32_t i = 0; i < mNumSmr; i++) {
    uint32_t smr = rd32 (kSmmuSmrBase + i * 4u);
    if ((smr & kSmrValid) != 0u) {
      uint16_t existingId   = (uint16_t)(smr & 0x7FFFu);
      uint16_t existingMask = (uint16_t)((smr >> 16) & 0x7FFFu);
      uint16_t unionMask    = (uint16_t)(existingMask | mergedMask);
      if (((existingId ^ sid) & (uint16_t)~unionMask) == 0u) {
        mergedMask = unionMask;
        if (slot < 0) {
          slot         = (int32_t)i;
          existingSmr  = smr;
          existingS2cr = rd32 (kSmmuS2crBase + i * 4u);
        } else {
          // Clear any secondary overlapping SMR to avoid MULTI-match faults.
          wr32 (kSmmuSmrBase + i * 4u, 0u);
        }
      }
    } else if (freeSlot < 0) {
      freeSlot = (int32_t)i;
    }
  }

  if (slot < 0) {
    slot = freeSlot;
  }

  if (slot < 0) {
    IOLockUnlock (mLock);
    IOLog ("AcArmSmmu: no free SMR slot for SID 0x%x/0x%x\n", sid, mask);
    return kIOReturnNoResources;
  }

  uint16_t finalId = (uint16_t)(sid & (uint16_t)~mergedMask);
  uint32_t smrVal  = kSmrValid | ((uint32_t)mergedMask << 16) | (uint32_t)finalId;
  uint32_t s2crVal = kS2crTypeTrans | kS2crPrivCfgUnpriv | ((uint32_t)mIdCb & 0xFFu);

  // Program S2CR before validating SMR, or update in place and invalidate TLBs
  wr32 (kSmmuS2crBase + (uint32_t)slot * 4u, s2crVal);
  wr32 (kSmmuSmrBase + (uint32_t)slot * 4u, smrVal);
  __asm__ volatile ("dsb sy" ::: "memory");

  wr32 (kSmmuTlbiAllNsnh, 0);
  tlbSyncGlobal ();
  wr32 (cbOff ((uint32_t)mIdCb, kCbTlbiAll), 0);
  tlbSyncCb ((uint32_t)mIdCb);

  uint32_t rbSmr  = rd32 (kSmmuSmrBase + (uint32_t)slot * 4u);
  uint32_t rbS2cr = rd32 (kSmmuS2crBase + (uint32_t)slot * 4u);
  IOLockUnlock (mLock);

  IOLog ("AcArmSmmu: bound SID 0x%x/0x%x -> SMR[%d]=0x%08x (was 0x%08x) S2CR=0x%08x (was 0x%08x) CB=%d\n", sid, mask,
         slot, rbSmr, existingSmr, rbS2cr, existingS2cr, mIdCb);
  return kIOReturnSuccess;
}

bool
AcArmSmmu::start (IOService *provider)
{
  if (!IOService::start (provider)) {
    return false;
  }

  mLock        = IOLockAlloc ();
  mBindSym     = OSSymbol::withCString ("AcSmmuBindStream");
  mFaultSym    = OSSymbol::withCString ("AcSmmuLogFaults");
  mMapperSym   = OSSymbol::withCString ("AcSmmuGetMapper");
  mMapMemSym   = OSSymbol::withCString ("AcSmmuMapMemory");
  mUnmapMemSym = OSSymbol::withCString ("AcSmmuUnmapMemory");
  if ((mLock == nullptr) || (mBindSym == nullptr) || (mFaultSym == nullptr) || (mMapperSym == nullptr) ||
      (mMapMemSym == nullptr) || (mUnmapMemSym == nullptr)) {
    return false;
  }

  mMap = provider->mapDeviceMemoryWithIndex (0);
  if (mMap == nullptr) {
    IOLog ("AcArmSmmu: failed to map MMIO\n");
    return false;
  }

  mBase         = (volatile uint8_t *)mMap->getVirtualAddress ();
  uint32_t idr0 = rd32 (kSmmuIdr0);
  uint32_t idr1 = rd32 (kSmmuIdr1);
  uint32_t cr0  = rd32 (kSmmuCr0);

  mPageSize = ((idr1 & (1u << 31)) != 0u) ? 0x10000u : 0x1000u;
  mNumPages = 1u << (((idr1 >> 28) & 0x7u) + 1u);
  mNumSmr   = idr0 & 0xFFu;
  mNumCb    = idr1 & 0xFFu;

  IOLog ("AcArmSmmu: start cr0=0x%08x idr0=0x%08x idr1=0x%08x pageSize=0x%x numPages=%u numSmr=%u numCb=%u\n", cr0,
         idr0, idr1, mPageSize, mNumPages, mNumSmr, mNumCb);

  if ((cr0 & 1u) != 0u) {
    mGlobalBypass = true;
    IOLog ("AcArmSmmu: SMMU_CR0.CLIENTPD=1 (global bypass active)\n");
    registerService ();
    return true;
  }

  if ((mNumSmr == 0u) || (mNumCb == 0u)) {
    IOLog ("AcArmSmmu: invalid SMMU geometry\n");
    return false;
  }

  // Clear any stale global fault status
  uint32_t gfsr = rd32 (kSmmuGfsr);
  if (gfsr != 0u) {
    wr32 (kSmmuGfsr, gfsr);
  }

  if (!initIdentityContextBank ()) {
    return false;
  }

  if (mL3Va != nullptr) {
    mMapper = AcSmmuMapper::withSmmu (this);
    if (mMapper != nullptr) {
      IOLog ("AcArmSmmu: AcSmmuMapper ready (IOVA 0x%llx..0x%llx, %u x 4K pages)\n",
             (unsigned long long)kIovaWindowBase,
             (unsigned long long)(kIovaWindowBase + ((uint64_t)kIovaTotalPages << 12)), kIovaTotalPages);
    }
  }

  registerService ();
  return true;
}

IOReturn
AcArmSmmu::callPlatformFunction (const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                 void *param3, void *param4)
{
  if ((functionName != nullptr) && ((functionName == mBindSym) || functionName->isEqualTo ("AcSmmuBindStream"))) {
    uint16_t sid  = (uint16_t)(uintptr_t)param1;
    uint16_t mask = (uint16_t)(uintptr_t)param2;
    return bindStreamId (sid, mask);
  }

  if ((functionName != nullptr) && ((functionName == mMapMemSym) || functionName->isEqualTo ("AcSmmuMapMemory"))) {
    IOMemoryDescriptor *md     = reinterpret_cast<IOMemoryDescriptor *> (param1);
    uint64_t           *outVa  = reinterpret_cast<uint64_t *> (param2);
    uint64_t           *outLen = reinterpret_cast<uint64_t *> (param3);
    if ((md == nullptr) || (outVa == nullptr) || (outLen == nullptr)) {
      return kIOReturnBadArgument;
    }
    return mapIovaMemory (md, 0ULL, (uint64_t)md->getLength (), nullptr, outVa, outLen);
  }

  if ((functionName != nullptr) && ((functionName == mUnmapMemSym) || functionName->isEqualTo ("AcSmmuUnmapMemory"))) {
    uint64_t iova = (uint64_t)(uintptr_t)param1;
    uint64_t len  = (uint64_t)(uintptr_t)param2;
    return unmapIovaMemory (iova, len);
  }

  if ((functionName != nullptr) && (functionName == mMapperSym)) {
    IOMapper **outMapper = (IOMapper **)param1;
    if ((outMapper != nullptr) && (mMapper != nullptr)) {
      mMapper->retain ();
      *outMapper = mMapper;
      return kIOReturnSuccess;
    }
    return kIOReturnUnsupported;
  }

  if ((functionName != nullptr) && (functionName == mFaultSym)) {
    if ((mBase != nullptr) && !mGlobalBypass && (mIdCb >= 0)) {
      uint32_t gfsr = rd32 (kSmmuGfsr);
      uint32_t fsr  = rd32 (cbOff ((uint32_t)mIdCb, kCbFsr));
      // SMMU_CBn_FSR[10:9] is read-only FORMAT (0b10 = AArch64 -> 0x400), not a fault bit.
      // Actual fault status bits are MULTI(31), SS(30), UUT(8)..TF(1).
      uint32_t fsrFault = fsr & 0xC00001FEu;
      if ((gfsr != 0u) || (fsrFault != 0u)) {
        uint32_t fsynr0 = rd32 (cbOff ((uint32_t)mIdCb, kCbFsynr0));
        uint64_t farLo  = rd32 (cbOff ((uint32_t)mIdCb, kCbFar));
        uint64_t farHi  = rd32 (cbOff ((uint32_t)mIdCb, kCbFar + 4u));
        uint64_t far    = (farHi << 32) | farLo;
        IOLog (
          "AcArmSmmu: FAULT maps=%u unmaps=%u active4k=%u gfsr=0x%x cb%d fsr=0x%x(fault=0x%x) fsynr0=0x%x far=0x%llx\n",
          mMapCount, mUnmapCount, mActivePages, gfsr, mIdCb, fsr, fsrFault, fsynr0, (unsigned long long)far);
        if (fsrFault != 0u) {
          wr32 (cbOff ((uint32_t)mIdCb, kCbFsr), fsrFault);
        }
        if (gfsr != 0u) {
          wr32 (kSmmuGfsr, gfsr);
        }
      } else {
        IOLog ("AcArmSmmu: stats maps=%u unmaps=%u active4k=%u cb%d faults=0 (fsr=0x%x)\n", mMapCount, mUnmapCount,
               mActivePages, mIdCb, fsr);
      }
    }
    return kIOReturnSuccess;
  }

  return IOService::callPlatformFunction (functionName, waitForFunction, param1, param2, param3, param4);
}

void
AcArmSmmu::stop (IOService *provider)
{
  IOService::stop (provider);
}

void
AcArmSmmu::free ()
{
  if (mMapper != nullptr) {
    mMapper->release ();
    mMapper = nullptr;
  }

  if (mL3Desc != nullptr) {
    mL3Desc->complete ();
    mL3Desc->release ();
    mL3Desc = nullptr;
    mL3Va   = nullptr;
  }

  if (mL2Desc != nullptr) {
    mL2Desc->complete ();
    mL2Desc->release ();
    mL2Desc = nullptr;
  }

  if (mPtDesc != nullptr) {
    mPtDesc->complete ();
    mPtDesc->release ();
    mPtDesc = nullptr;
  }

  if (mMap != nullptr) {
    mMap->release ();
    mMap = nullptr;
  }

  if (mUnmapMemSym != nullptr) {
    mUnmapMemSym->release ();
    mUnmapMemSym = nullptr;
  }

  if (mMapMemSym != nullptr) {
    mMapMemSym->release ();
    mMapMemSym = nullptr;
  }

  if (mMapperSym != nullptr) {
    mMapperSym->release ();
    mMapperSym = nullptr;
  }

  if (mFaultSym != nullptr) {
    mFaultSym->release ();
    mFaultSym = nullptr;
  }

  if (mBindSym != nullptr) {
    mBindSym->release ();
    mBindSym = nullptr;
  }

  if (mLock != nullptr) {
    IOLockFree (mLock);
    mLock = nullptr;
  }

  IOService::free ();
}
