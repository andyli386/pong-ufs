// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

struct ModemFirmwareGptIdentity {
  uint8_t diskGuid[16];
  uint32_t tableCrc;
};

static bool modemFirmwareGptHeader(const uint8_t *p, bool backup, ModemFirmwareGptIdentity &identity)
{
  constexpr uint64_t lastBlock = kModemFirmwareLunBlocks - 1;
  const uint32_t bytes = le32(p + 12);
  if (memcmp(p, "EFI PART", 8) || le32(p + 8) != 0x10000 ||
      bytes < 92 || bytes > kModemFirmwareBlockBytes || le32(p + 20) ||
      rootCrc32(p, bytes, true) != le32(p + 16) ||
      le64(p + 24) != (backup ? lastBlock : 1) ||
      le64(p + 32) != (backup ? 1 : lastBlock) ||
      le64(p + 40) != kModemFirmwareFirstUsable || le64(p + 48) != kModemFirmwareLastUsable ||
      !rootEntryUsed(p + 56) ||
      le64(p + 72) != (backup ? kModemFirmwareBackupEntries : kModemFirmwarePrimaryEntries) ||
      le32(p + 80) != kModemFirmwareEntryCount || le32(p + 84) != kModemFirmwareEntrySize)
    return false;
  memcpy(identity.diskGuid, p + 56, sizeof(identity.diskGuid));
  identity.tableCrc = le32(p + 88);
  return true;
}

static bool modemFirmwareGptName(const uint8_t *name, const char *expected)
{
  for (unsigned i = 0; i != 36; ++i) {
    const uint8_t low = name[2 * i], high = name[2 * i + 1];
    if (high || low != static_cast<uint8_t>(expected[i]))
      return false;
    if (!low)
      return true;
  }
  return false;
}

static bool modemFirmwareGptEntries(const uint8_t *table, uint32_t crc)
{
  if (rootCrc32(table, kModemFirmwareEntryBytes) != crc)
    return false;
  static constexpr const char *names[] = {"modem_a", "modem_b"};
  unsigned found = 0;
  for (unsigned i = 0; i < kModemFirmwareEntryCount; ++i) {
    const auto *entry = table + i * kModemFirmwareEntrySize;
    if (!rootEntryUsed(entry))
      continue;
    const uint64_t first = le64(entry + 32), last = le64(entry + 40);
    if (first < kModemFirmwareFirstUsable || last < first ||
        last > kModemFirmwareLastUsable || !rootEntryUsed(entry + 16))
      return false;
    for (unsigned j = 0; j < i; ++j) {
      const auto *other = table + j * kModemFirmwareEntrySize;
      if (rootEntryUsed(other) &&
          ((first <= le64(other + 40) && le64(other + 32) <= last) ||
           !memcmp(entry + 16, other + 16, 16)))
        return false;
    }
    for (unsigned slot = 0; slot != sizeof(names) / sizeof(names[0]); ++slot) {
      if (!modemFirmwareGptName(entry + 56, names[slot]))
        continue;
      if ((found & (1U << slot)) || first != kModemFirmwareSlotStart[slot] ||
          last - first + 1 != kModemFirmwareSlotBlocks)
        return false;
      found |= 1U << slot;
    }
  }
  return found == 3;
}
