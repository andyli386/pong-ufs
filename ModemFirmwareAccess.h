// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "ModemFirmwareFat.h"
#include "ModemFirmwareGpt.h"
#include "ModemFirmwareMetadata.h"

#if __has_include("ThorModemSlot.h")
#include "ThorModemSlot.h"
#endif

struct ModemFirmwareProbe {
  unsigned slot;
  unsigned reads;
  unsigned readBudget;
  uint64_t deadline;
  uint64_t cachedBlock;
  uint8_t cache[kModemFirmwareBlockBytes];
  uint8_t fatScratch[kModemFirmwareBlockBytes];
  ThorModemFatMetadata metadata;
  // GPT mirror verification completes before this is reused for a small FAT payload.
  uint8_t transferScratch[kModemFirmwareEntryBytes];
};

static int modemFirmwareGptVerifyLocked(ModemFirmwareProbe &probe)
{
  const uint8_t tur[6] = {}, capacity[10] = {0x25};
  uint32_t scsi = 0;
  if (hostScsi(kModemFirmwareLun, tur, sizeof(tur), false, 0, 200000, &scsi) != kIOReturnSuccess ||
      hostScsi(kModemFirmwareLun, capacity, sizeof(capacity), true, 8, 200000, &scsi) != kIOReturnSuccess)
    return ENXIO;
  const auto *dma = gHost.virt + kDataOffset;
  if (loadBe32(dma) != kModemFirmwareLunBlocks - 1 || loadBe32(dma + 4) != kModemFirmwareBlockBytes)
    return ENXIO;
  gHost.modemFirmwareBlocks = kModemFirmwareLunBlocks;

  ModemFirmwareGptIdentity primary{}, backup{};
  if (hostRead4kLocked(kModemFirmwareLun, 1, 1) != kIOReturnSuccess ||
      !modemFirmwareGptHeader(dma, false, primary) ||
      hostRead4kLocked(kModemFirmwareLun, kModemFirmwareLunBlocks - 1, 1) != kIOReturnSuccess ||
      !modemFirmwareGptHeader(dma, true, backup) ||
      primary.tableCrc != backup.tableCrc ||
      memcmp(primary.diskGuid, backup.diskGuid, sizeof(primary.diskGuid)) ||
      hostRead4kLocked(kModemFirmwareLun, kModemFirmwarePrimaryEntries,
                       kModemFirmwareEntryBlocks) != kIOReturnSuccess ||
      !modemFirmwareGptEntries(dma, primary.tableCrc))
    return EIO;
  memcpy(probe.transferScratch, dma, sizeof(probe.transferScratch));
  if (hostRead4kLocked(kModemFirmwareLun, kModemFirmwareBackupEntries,
                       kModemFirmwareEntryBlocks) != kIOReturnSuccess ||
      memcmp(probe.transferScratch, dma, sizeof(probe.transferScratch)))
    return EIO;
  gHost.modemFirmwareGptVerified = true;
  return 0;
}

static bool modemFirmwareSlotRead(void *context, uint64_t offset, void *to, uint32_t bytes)
{
  auto &probe = *static_cast<ModemFirmwareProbe *>(context);
  if ((probe.deadline && mach_absolute_time() >= probe.deadline) ||
      !to || !bytes || bytes > kModemFirmwareBlockBytes ||
      offset > kModemFirmwareSlotBytes || bytes > kModemFirmwareSlotBytes - offset)
    return false;
  auto *out = static_cast<uint8_t *>(to);
  while (bytes) {
    const uint64_t lba = offset / kModemFirmwareBlockBytes + kModemFirmwareSlotStart[probe.slot];
    const uint32_t inside = offset % kModemFirmwareBlockBytes;
    uint32_t count = kModemFirmwareBlockBytes - inside;
    if (count > bytes)
      count = bytes;
    if (probe.cachedBlock != lba) {
      if (++probe.reads > probe.readBudget)
        return false;
      // Keep bulk verification cooperative and never sleep holding the UFS lock.
      if (probe.deadline && (probe.reads % 64) == 0)
        IOSleep(1);
      if (hostRead4k(kModemFirmwareLun, lba, 1, probe.cache) != kIOReturnSuccess)
        return false;
      probe.cachedBlock = lba;
    }
    memcpy(out, probe.cache + inside, count);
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

static int modemFirmwareAdmit(ModemFirmwareProbe &probe)
{
  IOLockLock(gHost.lock);
  int status = ENXIO;
  if (gHost.ready && !gHost.poisoned)
    status = modemFirmwareGptVerifyLocked(probe);
  IOLockUnlock(gHost.lock);
  return status;
}

static void modemFirmwareFinish(ModemFirmwareProbe *probe)
{
  IOLockLock(gHost.lock);
  gHost.modemFirmwareGptVerified = false;
  gHost.modemFirmwareBlocks = 0;
  IOLockUnlock(gHost.lock);
  bzero(probe, sizeof(*probe));
  IOFreeData(probe, sizeof(*probe));
}

#if defined(THOR_MODEM_PREFLIGHT_SLOT) && (THOR_MODEM_PREFLIGHT_SLOT == 0 || THOR_MODEM_PREFLIGHT_SLOT == 1)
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
  probe.reads = 0;
  // 109 MB payload plus FAT lookups, with a separate time bound.
  probe.readBudget = 100000;
  probe.cachedBlock = UINT64_MAX;
  clock_interval_to_deadline(90, NSEC_PER_SEC, &probe.deadline);
  const char *error = nullptr;
  ThorModemFat::Volume volume{};
  if (modemFirmwareAdmit(probe))
    error = "gpt-unavailable";
  else
    error = modemFirmwareOpen(probe, volume);
  if (!error && !modemFirmwareSha384Matches(probe.metadata.mdt, kThorModemMdtPrefixBytes,
                                            thorModemSignedDigest(probe.metadata, 0)))
    error = "header-digest-mismatch";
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
      if (!volume.streamFile(file, probe.fatScratch, chunk, &transfer)) {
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
#endif

static void modemFirmwarePreflight()
{
  if (!__atomic_load_n(&gWifiUfsReady, __ATOMIC_ACQUIRE)) {
    IOLog("THOR MODEM FW V163: state=transport-not-ready\n");
    return;
  }
  auto *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  if (!probe) {
    IOLog("THOR MODEM FW V163: state=allocation-failed\n");
    return;
  }

  static uint32_t attempted;
  if (__atomic_exchange_n(&attempted, 1, __ATOMIC_ACQ_REL)) {
    IOFreeData(probe, sizeof(*probe));
    return;
  }
  probe->readBudget = 96;
  probe->deadline = 0;
  const int status = modemFirmwareAdmit(*probe);
  if (status) {
    IOLog("THOR MODEM FW V163: state=gpt-unavailable status=%d\n", status);
  } else {
    IOLog("THOR MODEM FW V163: state=gpt-verified lun=4 slots=2 selected=none\n");
    for (unsigned slot = 0; slot != 2; ++slot) {
      probe->slot = slot;
      probe->reads = 0;
      probe->cachedBlock = UINT64_MAX;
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
  auto call = thread_call_allocate_with_options(modemFirmwareFullVerify, nullptr,
      THREAD_CALL_PRIORITY_LOW, THREAD_CALL_OPTIONS_ONCE);
  if (!call) {
    IOLog("THOR MODEM FW V174: state=worker-unavailable\n");
    return;
  }
  uint64_t deadline = 0;
  clock_interval_to_deadline(30, NSEC_PER_SEC, &deadline);
  thread_call_enter_delayed(call, deadline);
  IOLog("THOR MODEM FW V174: slot=%c state=scheduled\n", 'a' + THOR_MODEM_PREFLIGHT_SLOT);
#endif
}
