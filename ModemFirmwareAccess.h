// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "ModemFirmwareFat.h"
#include "ModemFirmwareGpt.h"
#include "ThorWifiFirmware.h"
#include "ModemFirmwareMetadata.h"

#if __has_include("ThorModemSlot.h")
#include "ThorModemSlot.h"
#endif

struct ModemFirmwareProbe {
  bool admitted;
  unsigned slot;
  unsigned reads;
  unsigned readBudget;
  uint64_t deadline;
  unsigned commands, nextCache;
  uint64_t cachedBlock[2];
  // Small reads alternate between the primary and mirror FAT during the walk.
  uint8_t cache[2][kModemFirmwareBlockBytes];
  uint8_t fatScratch[kModemFirmwareBlockBytes];
  ThorModemFatMetadata metadata;
  // The GPT table and streamed FAT clusters reuse the same scratch allocation.
  uint8_t transferScratch[4 * kModemFirmwareBlockBytes];
};

// v242: what the last partition-table check of the modem firmware LUN failed on.  v239 and v241, the
// first two boots from flash, each lost Wi-Fi, the modem and with them the battery to one failed
// check two seconds into the boot, and nothing recorded which step had failed or what the device said.
struct ModemFirmwareGptFault {
  uint32_t step = 0;      // 0: none.  1 TEST UNIT READY, 2 READ CAPACITY, 3 geometry, 4 primary header read,
                          // 5 primary header, 6 backup header read, 7 backup header, 8 the two differ,
                          // 9 primary entries read, 10 primary entries, 11 backup entries read, 12 backup entries
  uint32_t result = 0;    // IOReturn of the failing command
  uint32_t scsi = 0, sense = 0, residual = 0, protocol = 0, ocs = 0;
  uint64_t lba = 0;       // the block address of the last read
  uint32_t signature = 0; // the first four bytes of the payload after the failing read
  uint32_t detail = 0;    // step 3: the block size; 5 and 7: the failing header checks; 8: the backup's table CRC; 10: the entries' CRC
  uint32_t first = 0;     // step 3: the last block the device reported; 8: the primary's table CRC
};
static ModemFirmwareGptFault gModemFirmwareGptFault;
constexpr uint64_t kModemFirmwareGptWaitUs = 45000000;   // how long the radio driver waits for the table
static uint64_t modemFirmwareNowUs(void)
{
  uint64_t ns = 0;
  absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
  return ns / 1000;
}

// The checks of modemFirmwareGptHeader, as bits, for the console.
static uint32_t modemFirmwareGptHeaderFault(const uint8_t *p, bool backup)
{
  constexpr uint64_t lastBlock = kModemFirmwareLunBlocks - 1;
  const uint32_t bytes = le32(p + 12);
  uint32_t bits = 0;
  if (memcmp(p, "EFI PART", 8)) bits |= 1u;
  if (le32(p + 8) != 0x10000) bits |= 2u;
  if (bytes < 92 || bytes > kModemFirmwareBlockBytes) bits |= 4u;
  if (le32(p + 20)) bits |= 8u;
  if (!(bits & 4u) && rootCrc32(p, bytes, true) != le32(p + 16)) bits |= 16u;
  if (le64(p + 24) != (backup ? lastBlock : 1)) bits |= 32u;
  if (le64(p + 32) != (backup ? 1 : lastBlock)) bits |= 64u;
  if (le64(p + 40) != kModemFirmwareFirstUsable || le64(p + 48) != kModemFirmwareLastUsable) bits |= 128u;
  if (!rootEntryUsed(p + 56)) bits |= 256u;
  if (le64(p + 72) != (backup ? kModemFirmwareBackupEntries : kModemFirmwarePrimaryEntries)) bits |= 512u;
  if (le32(p + 80) != kModemFirmwareEntryCount || le32(p + 84) != kModemFirmwareEntrySize) bits |= 1024u;
  return bits;
}

// v243: how the backup partition table of the firmware LUN differs from the primary one, examined
// after the primary has been verified.  LUN 4 is the firmware LUN: boot_a, modem_a and the rest of the
// A/B partitions live there.  The bootloader rewrites the primary table on every normal boot of a slot
// that is not marked successful (it counts the slot's retries down there), and the backup lags behind:
// in all boots from flash of v239 to v242 the two named different CRCs (step 8 in v242), so Wi-Fi, the
// modem and the battery never came up, while the same v242 image passed when it was temporary-booted.
struct ModemFirmwareBackupLag {
  uint32_t bits = 0;        // 1 backup header not read, 2 backup header invalid, 4 its disk GUID or its table CRC
                            // differs from the primary's, 8 backup entries not read, 16 backup entries differ from
                            // the CRC their own header names, 32 backup entries differ from the primary ones
  uint32_t headerFault = 0; // the failing checks of the backup header, as above
  uint32_t entriesCrc = 0;  // the CRC of the backup entries as read
  uint32_t bytes = 0;       // how many bytes of the two entry arrays differ
  uint32_t entry = 0, offset = 0, primary = 0, backup = 0;   // the first difference
};
static ModemFirmwareBackupLag gModemFirmwareBackupLag;

static int modemFirmwareGptVerifyLocked(ModemFirmwareProbe &probe)
{
  const uint8_t tur[6] = {}, capacity[10] = {0x25};
  const auto *dma = gHost.virt + kDataOffset;
  gModemFirmwareGptFault = ModemFirmwareGptFault{};
  gModemFirmwareBackupLag = ModemFirmwareBackupLag{};
  const auto note = [&](uint32_t step, IOReturn rc) {
    auto &f = gModemFirmwareGptFault;
    f.step = step;
    f.result = static_cast<uint32_t>(rc);
    f.scsi = gRootDiagnostic.scsi;
    f.sense = gRootDiagnostic.sense;
    f.residual = gRootDiagnostic.residual;
    f.protocol = gRootDiagnostic.protocol;
    f.ocs = gRootDiagnostic.ocs;
    f.lba = gRootDiagnostic.lba;
    f.signature = loadBe32(dma);
    return step <= 3 ? ENXIO : EIO;
  };
  uint32_t scsi = 0;
  IOReturn rc = hostScsi(kModemFirmwareLun, tur, sizeof(tur), false, 0, 200000, &scsi);
  if (rc != kIOReturnSuccess) return note(1, rc);
  rc = hostScsi(kModemFirmwareLun, capacity, sizeof(capacity), true, 8, 200000, &scsi);
  if (rc != kIOReturnSuccess) return note(2, rc);
  if (loadBe32(dma) != kModemFirmwareLunBlocks - 1 || loadBe32(dma + 4) != kModemFirmwareBlockBytes) {
    gModemFirmwareGptFault.first = loadBe32(dma);
    gModemFirmwareGptFault.detail = loadBe32(dma + 4);
    return note(3, kIOReturnSuccess);
  }
  gHost.modemFirmwareBlocks = kModemFirmwareLunBlocks;

  // v243: the primary table decides.  It is pinned: a valid header, entries whose CRC that header
  // names, and exactly the two expected partitions at their expected places.  The backup is examined
  // too, but whatever is amiss with it is only recorded: no read ever depends on it, and the firmware
  // read through it is verified against pinned digests afterwards.  Up to v242 a backup that lagged
  // behind the primary failed the whole check.
  ModemFirmwareGptIdentity primary{}, backup{};
  auto &lag = gModemFirmwareBackupLag;
  if ((rc = hostRead4kLocked(kModemFirmwareLun, 1, 1)) != kIOReturnSuccess) return note(4, rc);
  if (!modemFirmwareGptHeader(dma, false, primary)) {
    gModemFirmwareGptFault.detail = modemFirmwareGptHeaderFault(dma, false);
    return note(5, kIOReturnSuccess);
  }
  if ((rc = hostRead4kLocked(kModemFirmwareLun, kModemFirmwareLunBlocks - 1, 1)) != kIOReturnSuccess) {
    lag.bits |= 1;
  } else if (!modemFirmwareGptHeader(dma, true, backup)) {
    lag.bits |= 2;
    lag.headerFault = modemFirmwareGptHeaderFault(dma, true);
  } else if (primary.tableCrc != backup.tableCrc ||
             memcmp(primary.diskGuid, backup.diskGuid, sizeof(primary.diskGuid))) {
    lag.bits |= 4;
  }
  if ((rc = hostRead4kLocked(kModemFirmwareLun, kModemFirmwarePrimaryEntries,
                             kModemFirmwareEntryBlocks)) != kIOReturnSuccess) return note(9, rc);
  if (!modemFirmwareGptEntries(dma, primary.tableCrc)) {
    gModemFirmwareGptFault.detail = rootCrc32(dma, kModemFirmwareEntryBytes);
    gModemFirmwareGptFault.first = primary.tableCrc;
    return note(10, kIOReturnSuccess);
  }
  static_assert(kModemFirmwareEntryBytes <= sizeof(probe.transferScratch));
  static_assert(sizeof(probe.transferScratch) <= kDataMax);
  memcpy(probe.transferScratch, dma, kModemFirmwareEntryBytes);
  if ((rc = hostRead4kLocked(kModemFirmwareLun, kModemFirmwareBackupEntries,
                             kModemFirmwareEntryBlocks)) != kIOReturnSuccess) {
    lag.bits |= 8;
  } else {
    lag.entriesCrc = rootCrc32(dma, kModemFirmwareEntryBytes);
    if (!(lag.bits & 3) && lag.entriesCrc != backup.tableCrc) lag.bits |= 16;
    for (uint32_t i = 0; i < kModemFirmwareEntryBytes; ++i) {
      if (probe.transferScratch[i] == dma[i]) continue;
      if (!lag.bytes++) {
        lag.entry = i / kModemFirmwareEntrySize;
        lag.offset = i % kModemFirmwareEntrySize;
        lag.primary = probe.transferScratch[i];
        lag.backup = dma[i];
      }
    }
    if (lag.bytes) lag.bits |= 32;
  }
  gHost.modemFirmwareGptVerified = true;
  return 0;
}

static void modemFirmwareResetReads(ModemFirmwareProbe &probe)
{
  probe.reads = probe.commands = probe.nextCache = 0;
  probe.cachedBlock[0] = probe.cachedBlock[1] = UINT64_MAX;
}

static bool modemFirmwareReadBlocks(ModemFirmwareProbe &probe, uint64_t lba,
                                     unsigned blocks, void *out)
{
  const unsigned before = probe.reads;
  probe.reads += blocks;
  if (probe.reads > probe.readBudget)
    return false;
  // Yield once per 256 KiB, with the shared root-storage lock released.
  if (probe.deadline && before / 64 != probe.reads / 64)
    IOSleep(1);
  if (probe.deadline && mach_absolute_time() >= probe.deadline)
    return false;
  ++probe.commands;
  return hostRead4k(kModemFirmwareLun, lba, blocks, out) == kIOReturnSuccess;
}

static bool modemFirmwareSlotRead(void *context, uint64_t offset, void *to, uint32_t bytes)
{
  auto &probe = *static_cast<ModemFirmwareProbe *>(context);
  if ((probe.deadline && mach_absolute_time() >= probe.deadline) ||
      !to || !bytes || bytes > sizeof(probe.transferScratch) ||
      offset > kModemFirmwareSlotBytes || bytes > kModemFirmwareSlotBytes - offset)
    return false;
  auto *out = static_cast<uint8_t *>(to);
  while (bytes) {
    const uint64_t lba = offset / kModemFirmwareBlockBytes + kModemFirmwareSlotStart[probe.slot];
    const unsigned inside = offset % kModemFirmwareBlockBytes;
    unsigned count;
    if (!inside && bytes >= kModemFirmwareBlockBytes) {
      const unsigned blocks = bytes / kModemFirmwareBlockBytes;
      if (!modemFirmwareReadBlocks(probe, lba, blocks, out))
        return false;
      count = blocks * kModemFirmwareBlockBytes;
    } else {
      unsigned line = 0;
      if (probe.cachedBlock[0] != lba) {
        line = 1;
        if (probe.cachedBlock[1] != lba) {
          line = probe.nextCache;
          probe.nextCache ^= 1U;
          probe.cachedBlock[line] = UINT64_MAX;
          if (!modemFirmwareReadBlocks(probe, lba, 1, probe.cache[line]))
            return false;
          probe.cachedBlock[line] = lba;
        }
      }
      count = kModemFirmwareBlockBytes - inside;
      if (count > bytes) count = bytes;
      memcpy(out, probe.cache[line] + inside, count);
    }
    out += count;
    offset += count;
    bytes -= count;
  }
  return true;
}

static bool modemFirmwareSha384Matches(const void *contents, unsigned bytes,
                                         const uint8_t *expected)
{
  static_assert(SHA384_DIGEST_LENGTH == kThorModemDigestBytes);
  SHA384_CTX hash;
  uint8_t digest[SHA384_DIGEST_LENGTH];
  SHA384_Init(&hash);
  SHA384_Update(&hash, contents, bytes);
  SHA384_Final(digest, &hash);
  return !memcmp(digest, expected, sizeof(digest));
}

static void modemFirmwarePayloadSamples(ModemFirmwareProbe &probe,
                                         const ThorModemFat::Volume &volume)
{
  static_assert(ThorModemFat::boundedFileBytes <= sizeof(probe.transferScratch));
  constexpr unsigned sampleLimit = 4;
  const auto &metadata = probe.metadata;
  unsigned count = 0, bytes = 0, mask = 0;
  const char *state = "sample-verified";
  if (!modemFirmwareSha384Matches(metadata.mdt, kThorModemMdtPrefixBytes,
                                 thorModemSignedDigest(metadata, 0))) {
    state = "header-digest-mismatch";
  } else {
    for (unsigned i = 1; i < kThorModemMdtHeaders - 1 && count < sampleLimit; ++i) {
      ThorModemFat::File file{};
      if (!thorModemSmallPayload(metadata, i, file))
        continue;
      if (!volume.readFile(file, probe.transferScratch)) {
        state = "sample-read-failed";
        break;
      }
      if (!modemFirmwareSha384Matches(probe.transferScratch, file.size,
                                     thorModemSignedDigest(metadata, i))) {
        state = "sample-digest-mismatch";
        break;
      }
      ++count;
      bytes += file.size;
      mask |= 1U << i;
    }
    if (!count && !strcmp(state, "sample-verified"))
      state = "no-bounded-payload";
  }
  IOLog("THOR MODEM FW V164: slot=%c state=%s pieces=%u bytes=%u piece-mask=0x%08x block-reads=%u\n",
        'a' + probe.slot, state, count, bytes, mask, probe.reads);
}

static const char *modemFirmwareOpen(ModemFirmwareProbe &probe, ThorModemFat::Volume &volume)
{
  if (!thorModemReadFat(modemFirmwareSlotRead, &probe, kModemFirmwareSlotBytes,
                       probe.metadata, probe.fatScratch, &volume))
    return "fat-unavailable";
  SHA256_CTX hash;
  uint8_t digest[sizeof(kThorModemMdtDigest)];
  SHA256_Init(&hash);
  SHA256_Update(&hash, probe.metadata.mdt, sizeof(probe.metadata.mdt));
  SHA256_Final(digest, &hash);
  if (memcmp(digest, kThorModemMdtDigest, sizeof(digest)))
    return "mdt-digest-mismatch";
  if (!thorModemMdtLayout(probe.metadata))
    return "mdt-layout-mismatch";
  return nullptr;
}

// Firmware readers share the validated, read-only GPT admission. The last
// reader releases it. Access remains restricted to the two known partitions.
static unsigned gThorFirmwareReaders;
static int modemFirmwareAdmit(ModemFirmwareProbe &probe)
{
  IOLockLock(gHost.lock);
  int status = ENXIO;
  if (gHost.ready && !gHost.poisoned)
    status = gThorFirmwareReaders ? 0 : modemFirmwareGptVerifyLocked(probe);
  probe.admitted = status == 0;
  if (probe.admitted) {
    ++gThorFirmwareReaders;
  } else if (!gThorFirmwareReaders) {
    gHost.modemFirmwareGptVerified = false;
    gHost.modemFirmwareBlocks = 0;
  }
  IOLockUnlock(gHost.lock);
  return status;
}

static void modemFirmwareFinish(ModemFirmwareProbe *probe)
{
  IOLockLock(gHost.lock);
  if (probe->admitted && --gThorFirmwareReaders == 0) {
    gHost.modemFirmwareGptVerified = false;
    gHost.modemFirmwareBlocks = 0;
  }
  IOLockUnlock(gHost.lock);
  bzero(probe, sizeof(*probe));
  IOFreeData(probe, sizeof(*probe));
}

#if defined(THOR_MODEM_PREFLIGHT_SLOT) && (THOR_MODEM_PREFLIGHT_SLOT == 0 || THOR_MODEM_PREFLIGHT_SLOT == 1)
#include "ThorAdspFirmwareAccess.inc"

// Called once on the full-verification worker after the selected image passed
// GPT, pinned MDT, segment geometry, and every segment hash.  The selected
// split MDT already consists of the ELF/program headers followed by the hash
// segment, as required by Qualcomm's metadata loader.
static const char *modemFirmwareStageMetadata(const ThorModemFatMetadata &metadata,
                                             uint64_t &physical)
{
  constexpr uint32_t leaseBytes = 0x10000; // kind 0 of thor_modem_dma_lease
  constexpr uint32_t pageBytes = 4096;
  constexpr size_t bytes = sizeof(metadata.mdt);
  constexpr size_t mappedBytes = (bytes + pageBytes - 1) & ~(size_t(pageBytes) - 1);
  static_assert(bytes % 4 == 0 && mappedBytes <= leaseBytes);
  physical = 0;
  uint64_t base = 0;
  if (!thor_modem_dma_lease || !thor_modem_dma_lease(0, leaseBytes, &base) ||
      !base || (base & (pageBytes - 1)) || base > 0x100000000ULL - leaseBytes)
    return "lease-unavailable";

  OSSharedPtr<IOMemoryMap> mapping;
  const uintptr_t address = mapPhys(base, mappedBytes, mapping);
  if (!address || !mapping || mapping->getLength() != mappedBytes)
    return "map-failed";
  auto *words = reinterpret_cast<volatile uint32_t *>(address);
  for (size_t off = 0; off < mappedBytes; off += 4)
    words[off / 4] = off < bytes ? le32(metadata.mdt + off) : 0;
  __asm__ volatile("dsb sy" ::: "memory");
  for (size_t off = 0; off < mappedBytes; off += 4) {
    const uint32_t expected = off < bytes ? le32(metadata.mdt + off) : 0;
    if (words[off / 4] != expected) {
      for (size_t i = 0; i < mappedBytes / 4; ++i)
        words[i] = 0;
      __asm__ volatile("dsb sy" ::: "memory");
      return "readback-mismatch";
    }
  }
  physical = base;
  return "staged";
}

struct ModemFirmwareLoadCounts {
  unsigned pieces = 0, bytes = 0, mask = 0, loads = 0;
  uint64_t zeroBytes = 0;
};

// Published only after all payload digests and the staged metadata readback.
static uint32_t gModemFirmwareStaged;
static uint32_t gModemFirmwareLoading;

static const char *modemFirmwareTransfer(ModemFirmwareProbe &probe,
    ModemFirmwareLoadCounts &counts, ThorModemWrite write, void *context)
{
  const unsigned slot = THOR_MODEM_PREFLIGHT_SLOT;
  probe.slot = slot;
  modemFirmwareResetReads(probe);
  // 109 MB payload plus FAT lookups, with a separate time bound.
  probe.readBudget = 100000;
  clock_interval_to_deadline(90, NSEC_PER_SEC, &probe.deadline);
  const char *error = nullptr;
  ThorModemFat::Volume volume{};
  const bool admitted = modemFirmwareAdmit(probe) == 0;
  if (!admitted)
    error = "gpt-unavailable";
  else
    error = modemFirmwareOpen(probe, volume);
  if (!error && !modemFirmwareSha384Matches(probe.metadata.mdt, kThorModemMdtPrefixBytes,
                                            thorModemSignedDigest(probe.metadata, 0)))
    error = "header-digest-mismatch";
  if (!error && write)
    IOLog("THOR MODEM FW V220: stage=begin slot=%c max-read=%zu\n",
          'a' + slot, sizeof(probe.transferScratch));
  uint64_t nextProgress = 64ULL * 1024 * 1024;
  // modemFirmwareOpen verifies the pinned MDT and validates *all* PT_LOAD
  // ranges, non-overlap and file sizes before exposing any destination offset.
  for (unsigned index = 1; !error && index < kThorModemMdtHeaders - 1; ++index) {
    const uint8_t *ph = probe.metadata.mdt + 52 + index * 32;
    const uint32_t memoryBytes = le32(ph + 20);
    if (le32(ph) != 1 || !memoryBytes) continue;
    const uint32_t fileBytes = le32(ph + 16);
    const uint64_t offset = uint64_t(le32(ph + 12)) - kThorModemBase;
    if (fileBytes) {
      ThorModemFat::File file{};
      if (!thorModemPayload(probe.metadata, index, file))
        return "unexpected-payload-source";
      struct Transfer {
        SHA384_CTX hash;
        ThorModemWrite write;
        void *context;
        uint64_t offset;
        bool rejected;
      } transfer{{}, write, context, offset, false};
      SHA384_Init(&transfer.hash);
      const auto chunk = [](void *arg, const uint8_t *data, uint32_t size) {
        auto &t = *static_cast<Transfer *>(arg);
        if (t.write && !t.write(t.context, t.offset, data, size)) {
          t.rejected = true;
          return false;
        }
        SHA384_Update(&t.hash, data, size);
        t.offset += size;
        return true;
      };
      if (!volume.streamFile(file, probe.transferScratch, chunk, &transfer)) {
        error = transfer.rejected ? "destination-rejected" : "segment-read-failed";
        break;
      }
      uint8_t digest[SHA384_DIGEST_LENGTH];
      SHA384_Final(digest, &transfer.hash);
      if (transfer.offset != offset + fileBytes ||
          memcmp(digest, thorModemSignedDigest(probe.metadata, index), sizeof(digest))) {
        error = "segment-digest-mismatch";
        break;
      }
      ++counts.pieces;
      counts.bytes += fileBytes;
      counts.mask |= 1U << index;
    }
    const uint32_t zeroBytes = memoryBytes - fileBytes;
    if (write) {
      // Limit individual stores and leave padding/gaps between segments alone.
      for (uint32_t done = 0; done != zeroBytes;) {
        if (mach_absolute_time() >= probe.deadline)
          return "deadline";
        const uint32_t left = zeroBytes - done;
        const uint32_t n = left < 65536 ? left : 65536;
        if (!write(context, offset + fileBytes + done, nullptr, n))
          return "destination-rejected";
        done += n;
      }
    }
    ++counts.loads;
    counts.zeroBytes += zeroBytes;
    const uint64_t staged = counts.bytes + counts.zeroBytes;
    if (write && staged >= nextProgress) {
      IOLog("THOR MODEM FW V220: stage=progress load=%u file=%u zero=%llu commands=%u blocks=%u\n",
            counts.loads, counts.bytes, static_cast<unsigned long long>(counts.zeroBytes),
            probe.commands, probe.reads);
      nextProgress = ((staged >> 26) + 1) << 26;
    }
  }
  if (!error && (counts.loads != 30 || counts.pieces != 27 || counts.bytes != 109060028))
    error = "segment-coverage-mismatch";
  // The final destination callback may consume the remaining time after
  // the last UFS read. Never acknowledge an overdue load as complete.
  if (mach_absolute_time() >= probe.deadline)
    error = "deadline";
  else if (error && probe.reads > probe.readBudget)
    error = "read-budget";
  return error;
}

static int modemFirmwareLoad(uint64_t base, uint64_t length, ThorModemWrite write,
                             void *context)
{
  if (!write || base != kThorModemBase || length != kThorModemEnd - kThorModemBase)
    return EINVAL;
  if (!__atomic_load_n(&gModemFirmwareStaged, __ATOMIC_ACQUIRE))
    return EAGAIN;
  if (__atomic_exchange_n(&gModemFirmwareLoading, 1U, __ATOMIC_ACQ_REL))
    return EBUSY;
  auto *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  int result = ENOMEM;
  const char *error = "allocation-failed";
  ModemFirmwareLoadCounts counts{};
  if (probe) {
    error = modemFirmwareTransfer(*probe, counts, write, context);
    result = error ? EIO : 0;
    modemFirmwareFinish(probe);
  }
  IOLog("THOR MODEM FW V186: stream=%s loads=%u file=%u zero=%llu\n",
        error ? error : "delivered", counts.loads, counts.bytes,
        static_cast<unsigned long long>(counts.zeroBytes));
  __atomic_store_n(&gModemFirmwareLoading, 0U, __ATOMIC_RELEASE);
  return result;
}

// Sample only the always-on GCC block. Reading PARF, DBI or endpoint BARs
// before the PCIe power/clock sequence is complete can fault the interconnect.
static void thorWifiObservePcieClocks()
{
  constexpr uint64_t gccPcie0Page = 0x0017b000;
  constexpr unsigned pageBytes = 4096;
  IODeviceMemory *memory = IODeviceMemory::withRange(gccPcie0Page, pageBytes);
  IOMemoryMap *map = memory ?
      memory->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly) : nullptr;
  if (memory) memory->release();
  const auto address = map && map->getLength() == pageBytes ? map->getVirtualAddress() : 0;
  if (address) {
    const auto *registers = reinterpret_cast<const volatile uint32_t *>(address);
    // GCC base 0x100000, PCIe0 GDSCR 0x7b004 and the four CBCR halt registers.
    const uint32_t gdsc = registers[0x04 / 4];
    const uint32_t ahb = registers[0x30 / 4];
    const uint32_t master = registers[0x28 / 4];
    const uint32_t slave = registers[0x20 / 4];
    const uint32_t pipe = registers[0x3c / 4];
    IOLog("THOR WLAN V221: pcie0=gcc-observed gdsc=0x%x cfg-ahb=0x%x master-axi=0x%x slave-axi=0x%x pipe=0x%x\n",
          gdsc, ahb, master, slave, pipe);
  } else {
    IOLog("THOR WLAN V221: pcie0=gcc-map-unavailable\n");
  }
  if (map) map->release();
}

constexpr unsigned kThorWifiVerifySeconds = 3;

// The scheduled worker holds its own validated slot lease during all reads.
static void thorWifiFirmwareVerify(ModemFirmwareProbe &probe)
{
  modemFirmwareResetReads(probe);
  probe.readBudget = 2048;
  clock_interval_to_deadline(kThorWifiVerifySeconds, NSEC_PER_SEC, &probe.deadline);
  ThorModemFat::Volume volume{};
  volume.read = modemFirmwareSlotRead;
  volume.context = &probe;
  volume.bytes = kModemFirmwareSlotBytes;
  ThorModemFat::File files[ThorWifiFirmware::blobCount]{};
  const char *state = volume.open(probe.fatScratch) ?
      ThorWifiFirmware::find(volume, probe.fatScratch, files) : "fat-unavailable";
  unsigned verified = 0;
  const char *attempt = "directory";
  for (unsigned i = 0; !state && i < ThorWifiFirmware::blobCount; ++i) {
    const auto &expected = ThorWifiFirmware::blobs[i];
    attempt = expected.name;
    SHA256_CTX hash;
    SHA256_Init(&hash);
    const auto consume = [](void *context, const uint8_t *data, uint32_t size) {
      SHA256_Update(static_cast<SHA256_CTX *>(context), data, size);
      return true;
    };
    if (!volume.streamFile(files[i], probe.transferScratch, consume, &hash)) {
      state = "chain-read";
      break;
    }
    uint8_t digest[sizeof(expected.digest)];
    SHA256_Final(digest, &hash);
    if (memcmp(digest, expected.digest, sizeof(digest))) state = "content-mismatch";
    else ++verified;
  }
  if (mach_absolute_time() >= probe.deadline) state = "deadline";
  IOLog("THOR WLAN V221: slot=%c firmware=%s file=%s verified=%u commands=%u blocks=%u\n",
        'a' + probe.slot, state ? state : "stock-match", attempt, verified,
        probe.commands, probe.reads);
  if (!state && verified == ThorWifiFirmware::blobCount && pong_thor_wifi_pcie_host)
    pong_thor_wifi_pcie_host();
}

// v229: hand one stock Wi-Fi firmware file to the QCA6490 driver. The driver
// reads image/qca6490/<NAME> from the installed modem partition at first use, so
// the kernel carries no radio firmware of its own. Read-only, like the verify
// pass above; the caller runs on the Wi-Fi worker after UFS is ready.
static const char *thorWifiFirmwareFind(ThorModemFat::Volume &volume, uint8_t (&scratch)[ThorModemFat::blockSize],
                                        const char *name, ThorModemFat::File &file)
{
  using namespace ThorModemFat;
  uint16_t image = 0, qca = 0;
  if (!imageDirectory(volume, scratch, image)) return "image-directory";
  if (!visitDirectory(volume, image, scratch, [&](const char *entryName, const uint8_t *entry) {
        if (strcmp(entryName, "QCA6490")) return true;
        const uint16_t cluster = read16(entry + 26);
        if (qca || !(entry[11] & 0x10) || read16(entry + 20) || !volume.valid(cluster)) return false;
        qca = cluster;
        return true;
      }) || !qca)
    return "qca-directory";
  if (!visitDirectory(volume, qca, scratch, [&](const char *entryName, const uint8_t *entry) {
        if (strcmp(entryName, name)) return true;
        const File candidate{read16(entry + 26), read32(entry + 28)};
        if (file.cluster || (entry[11] & 0x10) || read16(entry + 20) || !volume.valid(candidate.cluster))
          return false;
        file = candidate;
        return true;
      }))
    return "qca-entries";
  return file.cluster ? nullptr : "missing-file";
}

static int thorWifiFirmwareRead(const char *name, uint8_t *destination, uint32_t capacity, uint32_t *bytes)
{
  if (bytes) *bytes = 0;
  // The stock directory uses 8.3 upper-case names; accept only such a spelling.
  char upper[48] = {};
  unsigned n = 0;
  for (; name[n] && n < sizeof(upper) - 1; ++n) {
    const char c = name[n];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
          c == '.' || c == '-' || c == '_'))
      return EINVAL;
    upper[n] = c >= 'a' && c <= 'z' ? char(c - 'a' + 'A') : c;
  }
  if (!n || name[n] || !destination || !bytes) return EINVAL;
  auto *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  if (!probe) return ENOMEM;
  probe->slot = THOR_MODEM_PREFLIGHT_SLOT;
  int status = modemFirmwareAdmit(*probe);
  // v242: the partition table of the firmware LUN was not verified on the first two boots from flash
  // (v239, v241) and the radio stayed off for the whole boot.  Wait a while and ask again: the
  // modem side's preflight retries the same check, and whichever succeeds first lets the other pass.
  if (status) {
    const uint64_t began = modemFirmwareNowUs();
    unsigned tries = 1;
    while (status && modemFirmwareNowUs() - began < kModemFirmwareGptWaitUs) {
      IOSleep(20);
      status = modemFirmwareAdmit(*probe);
      ++tries;
    }
    if (!status)
      IOLog("THOR WLAN V242: the partition table of the firmware LUN answered at attempt %u of the radio driver, %llu ms after its first\n",
            tries, (unsigned long long)((modemFirmwareNowUs() - began) / 1000));
  }
  if (status) {
    modemFirmwareFinish(probe);
    return status;
  }
  modemFirmwareResetReads(*probe);
  probe->readBudget = 8192;
  clock_interval_to_deadline(20, NSEC_PER_SEC, &probe->deadline);
  ThorModemFat::Volume volume{};
  volume.read = modemFirmwareSlotRead;
  volume.context = probe;
  volume.bytes = kModemFirmwareSlotBytes;
  ThorModemFat::File file{};
  const char *state = "fat-unavailable";
  if (volume.open(probe->fatScratch)) state = thorWifiFirmwareFind(volume, probe->fatScratch, upper, file);
  if (!state) {
    struct Sink { uint8_t *destination; uint32_t capacity, size; bool tooLarge;} sink{destination, capacity, 0, false};
    const auto consume = [](void *context, const uint8_t *data, uint32_t size) {
      auto &s = *static_cast<Sink *>(context);
      if (size > s.capacity - s.size) { s.tooLarge = true; return false; }
      memcpy(s.destination + s.size, data, size);
      s.size += size;
      return true;
    };
    if (!volume.streamFile(file, probe->transferScratch, consume, &sink)) state = sink.tooLarge ? "too-large" : "chain-read";
    else *bytes = sink.size;
  }
  IOLog("THOR WLAN V229: firmware file=%s state=%s bytes=%u commands=%u blocks=%u\n",
        upper, state ? state : "read", *bytes, probe->commands, probe->reads);
  modemFirmwareFinish(probe);
  return state ? EIO : 0;
}

static void modemFirmwareFullVerify(thread_call_param_t, thread_call_param_t)
{
  const unsigned slot = THOR_MODEM_PREFLIGHT_SLOT;
  auto *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  if (!probe) {
    IOLog("THOR MODEM FW V174: slot=%c state=allocation-failed\n", 'a' + slot);
    return;
  }
  ModemFirmwareLoadCounts counts{};
  const char *error = modemFirmwareTransfer(*probe, counts, nullptr, nullptr);
  if (!error)
    IOLog("THOR MODEM FW V186: layout=verified loads=%u file=%u zero=%llu gap=%llu\n",
          counts.loads, counts.bytes, static_cast<unsigned long long>(counts.zeroBytes),
          static_cast<unsigned long long>(kThorModemEnd - kThorModemBase - counts.bytes - counts.zeroBytes));
  IOLog("THOR MODEM FW V174: slot=%c state=%s pieces=%u bytes=%u piece-mask=0x%08x block-reads=%u\n",
        'a' + slot, error ? error : "all-segment-hashes-match", counts.pieces, counts.bytes, counts.mask, probe->reads);
  uint64_t metadataPhysical = 0;
  if (!error) {
    const char *state = modemFirmwareStageMetadata(probe->metadata, metadataPhysical);
    IOLog("THOR MODEM FW V182: slot=%c pas=4 metadata=%s physical=0x%llx bytes=%zu\n",
          'a' + slot, state, static_cast<unsigned long long>(metadataPhysical),
          metadataPhysical ? sizeof(probe->metadata.mdt) : size_t(0));
  }
  modemFirmwareFinish(probe);
  // Staging sets its output address only after readback of the whole image.
  if (metadataPhysical) {
    __atomic_store_n(&gModemFirmwareStaged, 1U, __ATOMIC_RELEASE);
    if (pong_thor_mss_after_metadata)
      pong_thor_mss_after_metadata();
  }
}

// Schedule both phases on a single non-reentrant call. Finish all WLAN I/O
// and transient power votes before exposing modem metadata to the PAS worker.
struct ThorFirmwareBootWork {
  thread_call_t call;
  uint64_t modemDeadline;
};

static void thorFirmwareBootWorker(thread_call_param_t context, thread_call_param_t modemPhase)
{
  auto *work = static_cast<ThorFirmwareBootWork *>(context);
  if (modemPhase) {
    modemFirmwareFullVerify(nullptr, nullptr);
    thread_call_free(work->call);
    work->call = nullptr;
    return;
  }

  auto *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  if (probe) {
    probe->slot = THOR_MODEM_PREFLIGHT_SLOT;
    const int status = modemFirmwareAdmit(*probe);
    if (!status) {
      thorWifiObservePcieClocks();
      thorWifiFirmwareVerify(*probe);
      const int adsp = thorAdspRead(*probe, nullptr, nullptr, nullptr);
      IOLog("THOR ADSP FW V226: slot=%c phase=directory-metadata rc=%d\n",
            'a' + probe->slot, adsp);
    } else {
      IOLog("THOR WLAN V222: firmware=gpt-unavailable status=%d\n", status);
    }
    modemFirmwareFinish(probe);
  } else {
    IOLog("THOR WLAN V222: firmware=allocation-failed\n");
  }
  thread_call_enter1_delayed(work->call, work, work->modemDeadline);
}
#endif

// v242: the preflight of the modem firmware.  Up to v241 it checked the partition table once, two
// seconds into the boot, and one failure left Wi-Fi, the modem and with them the battery off for the
// rest of the boot (v239 and v241, the first two boots from flash: status 5, three times in the first
// second).  Now a failed check is retried with growing pauses, on a thread call of its own, and every
// failure records the step and the device's answer.  The rest of the preflight runs at the first
// success, or after the last attempt as before.
static const uint32_t kModemFirmwareRetryMs[] = {20, 50, 100, 200, 400, 800, 1600, 3200, 6400,
                                                12800, 25600, 51200, 102400};
static thread_call_t gModemFirmwareRetryCall;
static unsigned gModemFirmwareRetryAttempt;
static uint64_t gModemFirmwareRetryBeganUs;

static void modemFirmwarePreflightDone(int status, ModemFirmwareProbe *probe)
{
  const unsigned attempt = gModemFirmwareRetryAttempt + 1;
  const unsigned long long waited = (modemFirmwareNowUs() - gModemFirmwareRetryBeganUs) / 1000;
  if (status) {
    const auto &f = gModemFirmwareGptFault;
    IOLog("THOR MODEM FW V242: state=gpt-unavailable status=%d after %u attempts in %llu ms: step=%u rc=%#x "
          "scsi=%#x sense=%06x residual=%u protocol=%u ocs=%#x lba=%llu sig=%08x detail=%#x first=%#x\n",
          status, attempt, waited, f.step, f.result, f.scsi, f.sense, f.residual, f.protocol, f.ocs,
          (unsigned long long)f.lba, f.signature, f.detail, f.first);
  } else {
    IOLog("THOR MODEM FW V163: state=gpt-verified lun=4 slots=2 selected=none\n");
    const auto &lag = gModemFirmwareBackupLag;
    if (lag.bits)
      IOLog("THOR MODEM FW V243: the backup table of the firmware LUN differs from the primary one: what=%#x "
            "header-fault=%#x entries-crc=%08x differing-bytes=%u first=entry %u offset %u primary=%02x "
            "backup=%02x; the primary decides\n", lag.bits, lag.headerFault, lag.entriesCrc, lag.bytes,
            lag.entry, lag.offset, lag.primary, lag.backup);
    if (attempt > 1)
      IOLog("THOR MODEM FW V242: the partition table answered at attempt %u, %llu ms after the first\n", attempt, waited);
    for (unsigned slot = 0; slot != 2; ++slot) {
      probe->slot = slot;
      modemFirmwareResetReads(*probe);
      ThorModemFat::Volume volume{};
      const char *error = modemFirmwareOpen(*probe, volume);
      IOLog("THOR MODEM FW V163: slot=%c state=%s block-reads=%u\n", 'a' + slot,
            error ? error : "mdt-and-piece-sizes-verified", probe->reads);
      if (!error)
        modemFirmwarePayloadSamples(*probe, volume);
    }
  }

  modemFirmwareFinish(probe);
#if defined(THOR_MODEM_PREFLIGHT_SLOT) && (THOR_MODEM_PREFLIGHT_SLOT == 0 || THOR_MODEM_PREFLIGHT_SLOT == 1)
  if (status)
    return;
  static ThorFirmwareBootWork work{};
  work.call = thread_call_allocate_with_options(thorFirmwareBootWorker, &work,
      THREAD_CALL_PRIORITY_LOW, THREAD_CALL_OPTIONS_ONCE);
  if (!work.call) {
    IOLog("THOR MODEM FW V174: state=worker-unavailable\n");
    return;
  }
  constexpr unsigned modemDelaySeconds = 30;
  static_assert(modemDelaySeconds > kThorWifiVerifySeconds);
  uint64_t wlanDeadline = 0;
  clock_interval_to_deadline(modemDelaySeconds - kThorWifiVerifySeconds, NSEC_PER_SEC, &wlanDeadline);
  clock_interval_to_deadline(modemDelaySeconds, NSEC_PER_SEC, &work.modemDeadline);
  thread_call_enter_delayed(work.call, wlanDeadline);
  IOLog("THOR MODEM FW V174: slot=%c state=scheduled\n", 'a' + THOR_MODEM_PREFLIGHT_SLOT);
#endif
}

static void modemFirmwarePreflightAttempt()
{
  auto *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  if (!probe) {
    IOLog("THOR MODEM FW V163: state=allocation-failed\n");
    return;
  }
  probe->readBudget = 96;
  probe->deadline = 0;
  int status = modemFirmwareAdmit(*probe);
  if (status) {
    // v242: after the third failure also ask the device once more for its active power mode, as the
    // transport's bring-up does (the same START STOP UNIT the filter allows), then ask again at once.
    static uint32_t failed;
    if (++failed == 3) {
      uint32_t scsi = 0;
      const uint8_t ssu[6] = {0x1b, 0, 0, 0, 0x10, 0};
      IOLockLock(gHost.lock);
      const IOReturn wake = gHost.ready && !gHost.poisoned ? hostScsi(0xd0, ssu, sizeof(ssu), false, 0, 500000, &scsi) : kIOReturnNotReady;
      IOLockUnlock(gHost.lock);
      IOLog("THOR MODEM FW V242: after three failed checks the device was asked for its active power mode again: rc=%#x scsi=%#x\n",
            static_cast<unsigned>(wake), scsi);
      status = modemFirmwareAdmit(*probe);
    }
  }
  const auto &f = gModemFirmwareGptFault;
  if (status && gModemFirmwareRetryCall && gModemFirmwareRetryAttempt < sizeof(kModemFirmwareRetryMs) / sizeof(kModemFirmwareRetryMs[0])) {
    IOLog("THOR MODEM FW V242: preflight attempt %u failed status=%d step=%u rc=%#x scsi=%#x sense=%06x "
          "residual=%u protocol=%u ocs=%#x lba=%llu sig=%08x detail=%#x first=%#x; next in %u ms\n",
          gModemFirmwareRetryAttempt + 1, status, f.step, f.result, f.scsi, f.sense, f.residual, f.protocol,
          f.ocs, (unsigned long long)f.lba, f.signature, f.detail, f.first, kModemFirmwareRetryMs[gModemFirmwareRetryAttempt]);
    modemFirmwareFinish(probe);
    uint64_t deadline = 0;
    clock_interval_to_deadline(kModemFirmwareRetryMs[gModemFirmwareRetryAttempt++], NSEC_PER_MSEC, &deadline);
    thread_call_enter_delayed(gModemFirmwareRetryCall, deadline);
    return;
  }
  modemFirmwarePreflightDone(status, probe);
}

static void modemFirmwarePreflightRetry(thread_call_param_t, thread_call_param_t)
{
  modemFirmwarePreflightAttempt();
}

static void modemFirmwarePreflight()
{
  if (!__atomic_load_n(&gWifiUfsReady, __ATOMIC_ACQUIRE)) {
    IOLog("THOR MODEM FW V163: state=transport-not-ready\n");
    return;
  }
  static uint32_t attempted;
  if (__atomic_exchange_n(&attempted, 1, __ATOMIC_ACQ_REL)) {
    return;
  }
  gModemFirmwareRetryAttempt = 0;
  gModemFirmwareRetryBeganUs = modemFirmwareNowUs();
  gModemFirmwareRetryCall = thread_call_allocate_with_options(modemFirmwarePreflightRetry, nullptr,
      THREAD_CALL_PRIORITY_KERNEL, THREAD_CALL_OPTIONS_ONCE);
  modemFirmwarePreflightAttempt();
}
