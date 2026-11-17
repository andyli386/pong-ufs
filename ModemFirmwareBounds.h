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
