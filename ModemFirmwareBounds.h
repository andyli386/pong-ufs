// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

// Found on the Thor stock LUN4 GPT. Addresses are 4096-byte LBAs.
static constexpr unsigned kModemFirmwareLun = 4;
static constexpr uint32_t kModemFirmwareBlockBytes = 4096;
static constexpr uint32_t kModemFirmwareSlotBlocks = 97280;
static constexpr uint64_t kModemFirmwareSlotStart[] = {5126, 330539};
static constexpr uint64_t kModemFirmwareSlotBytes =
    uint64_t(kModemFirmwareSlotBlocks) * kModemFirmwareBlockBytes;

static bool modemFirmwareWithin(uint64_t lba, uint32_t blocks, uint64_t first, uint64_t limit)
{
  return blocks && lba >= first && lba < limit && blocks <= limit - lba;
}

static constexpr uint64_t kModemFirmwareLunBlocks = 713728;
static constexpr uint64_t kModemFirmwareFirstUsable = 6;
static constexpr uint64_t kModemFirmwareLastUsable = 713722;
static constexpr uint64_t kModemFirmwarePrimaryEntries = 2;
static constexpr uint64_t kModemFirmwareBackupEntries = 713723;
static constexpr uint32_t kModemFirmwareEntryCount = 96;
static constexpr uint32_t kModemFirmwareEntrySize = 128;
static constexpr uint32_t kModemFirmwareEntryBytes =
    kModemFirmwareEntryCount * kModemFirmwareEntrySize;
static constexpr uint32_t kModemFirmwareEntryBlocks =
    kModemFirmwareEntryBytes / kModemFirmwareBlockBytes;
static_assert(kModemFirmwareEntryBlocks * kModemFirmwareBlockBytes == kModemFirmwareEntryBytes);

static bool modemFirmwareReadAllowed(uint64_t lba, uint32_t blocks, bool verified)
{
  if (modemFirmwareWithin(lba, blocks, 1, 2) ||
      modemFirmwareWithin(lba, blocks, kModemFirmwareLunBlocks - 1, kModemFirmwareLunBlocks) ||
      modemFirmwareWithin(lba, blocks, kModemFirmwarePrimaryEntries,
                         kModemFirmwarePrimaryEntries + kModemFirmwareEntryBlocks) ||
      modemFirmwareWithin(lba, blocks, kModemFirmwareBackupEntries,
                         kModemFirmwareBackupEntries + kModemFirmwareEntryBlocks))
    return true;
  if (verified) {
    for (const uint64_t start : kModemFirmwareSlotStart) {
      if (modemFirmwareWithin(lba, blocks, start, start + kModemFirmwareSlotBlocks))
        return true;
    }
  }
  return false;
}

// THOR OS PATCH V249: boot_a is a partition of the same LUN, at these 4 KiB blocks of the stock table.  The OS
// patch is read from it as a file of the boot image's FAT volume, and only inside the range the device tree names
// (PongUfsTransport.cpp sets it from thor-os-patch-offset and thor-os-patch-bytes).  This is the one allowance
// for boot_a in hostScsiDir: nothing else of it is ever read, and it is never written.
static constexpr uint64_t kBootImageFirst4k = 131334;
static constexpr uint64_t kBootImageBlocks4k = 49152;
static uint64_t gBootImagePatchFirst4k = 0, gBootImagePatchEnd4k = 0;   // no range while the first is not below the end
static uint32_t gBootImagePatchShift = 0;                               // the file does not begin at a block's first byte

static bool bootImageReadAllowed(uint64_t lba, uint32_t blocks)
{
  return blocks && lba >= gBootImagePatchFirst4k && lba < gBootImagePatchEnd4k &&
         blocks <= gBootImagePatchEnd4k - lba;
}
