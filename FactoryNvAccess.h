// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Internal implementation. The exported C ABI is the same one consumed by
// PongModemRmtfs.h. Controller ownership stays with the native UFS queue.
static bool gFactoryNvVerified;
static bool gFactoryNvReportedError;
static uint8_t gFactoryNvPrimary[kFactoryNvGptBytes];

static int factoryNvVerifyLocked()
{
  const uint8_t tur[6] = {}, capacity[10] = {0x25};
  uint32_t scsi = 0;
  if (hostScsi(kFactoryNvLun, tur, sizeof(tur), false, 0, 200000, &scsi) != kIOReturnSuccess ||
      hostScsi(kFactoryNvLun, capacity, sizeof(capacity), true, 8, 200000, &scsi) != kIOReturnSuccess)
    return ENXIO;

  auto *dma = gHost.virt + kDataOffset;
  if (loadBe32(dma) != kFactoryNvLunBlocks - 1 || loadBe32(dma + 4) != kFactoryNvBlockBytes)
    return ENXIO;
  gHost.factoryNvBlocks = kFactoryNvLunBlocks;
  // The READ CAPACITY result gates every LUN 5 data transfer. Read only the
  // four GPT blocks specified by the verified Thor LUN 5 geometry.
  FactoryNvGptIdentity primary{}, backup{};
  if (hostRead4kLocked(kFactoryNvLun, 1, 1) != kIOReturnSuccess || !factoryNvHeader(dma, false, primary) ||
      hostRead4kLocked(kFactoryNvLun, kFactoryNvLunBlocks - 1, 1) != kIOReturnSuccess ||
      !factoryNvHeader(dma, true, backup) || primary.entriesCrc != backup.entriesCrc ||
      memcmp(primary.diskGuid, backup.diskGuid, sizeof(primary.diskGuid)) != 0 ||
      hostRead4kLocked(kFactoryNvLun, 2, 1) != kIOReturnSuccess)
    return EIO;
  memcpy(gFactoryNvPrimary, dma, sizeof(gFactoryNvPrimary));
  if (!factoryNvEntries(gFactoryNvPrimary, primary.entriesCrc) ||
      hostRead4kLocked(kFactoryNvLun, kFactoryNvLastUsable + 1, 1) != kIOReturnSuccess ||
      memcmp(gFactoryNvPrimary, dma, sizeof(gFactoryNvPrimary)) != 0)
    return EIO;
  return 0;
}

static int factoryNvPrepareLocked()
{
  if (!gHost.ready || gHost.poisoned) return ENXIO;
  if (gFactoryNvVerified) return 0;
  const int status = factoryNvVerifyLocked();
  if (status) {
    gHost.factoryNvBlocks = 0;
    if (!gFactoryNvReportedError) {
      gFactoryNvReportedError = true;
      IOLog("THOR UFS NV V161: LUN5 GPT unavailable errno=%d\n", status);
    }
    return status;
  }
  gFactoryNvVerified = true;
  IOLog("THOR UFS NV V161: LUN5 GPT verified, 4 read-only partitions\n");
  return 0;
}

static int factoryNvAccess(unsigned slot, uint64_t offset, void *dst, uint32_t count, uint64_t *bytes)
{
  if (!bytes) return EINVAL;
  *bytes = 0;
  if (slot >= kFactoryNvSlotCount || count > kDataMax ||
      (count ? !dst : (dst || offset))) return EINVAL;
  const auto &partition = kFactoryNvPartitions[slot];
  const uint64_t length = uint64_t(partition.blocks) * kFactoryNvBlockBytes;
  if (offset > length || count > length - offset) return EINVAL;
  if (!__atomic_load_n(&gWifiUfsReady, __ATOMIC_ACQUIRE)) return ENXIO;
  IOLockLock(gHost.lock);
  int status = factoryNvPrepareLocked();
  auto *out = static_cast<uint8_t *>(dst);
  uint32_t remaining = count;
  while (!status && remaining) {
    const uint32_t inside = offset % kFactoryNvBlockBytes;
    const uint32_t payload = remaining < kDataMax - inside ? remaining : kDataMax - inside;
    const uint32_t blocks = (inside + payload + kFactoryNvBlockBytes - 1) / kFactoryNvBlockBytes;
    const uint64_t lba = partition.first + offset / kFactoryNvBlockBytes;
    if (hostRead4kLocked(kFactoryNvLun, lba, blocks) != kIOReturnSuccess) {
      status = EIO;
      break;
    }
    memcpy(out, gHost.virt + kDataOffset + inside, payload);
    offset += payload;
    out += payload;
    remaining -= payload;
  }
  IOLockUnlock(gHost.lock);
  if (!status) *bytes = length;
  return status;
}
