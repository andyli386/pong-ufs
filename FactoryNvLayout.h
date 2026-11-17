// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Included after RootLayout.h. The Thor profile is from the physical LUN 5
// primary and backup GPT read in Recovery, with both independent CRCs checked.
static constexpr unsigned kFactoryNvEntryCount = 32;
static constexpr unsigned kFactoryNvEntryBytes = 128;
static constexpr unsigned kFactoryNvGptBytes = kFactoryNvEntryCount * kFactoryNvEntryBytes;
static constexpr uint64_t kFactoryNvLastUsable = 8186;
static constexpr uint64_t kFactoryNvFirstUsable = 6;

struct FactoryNvPartition {
  const char *name;
  uint32_t first;
  uint32_t blocks;
};

static constexpr FactoryNvPartition kFactoryNvPartitions[] = {
  {"modemst1", 256, 2048},
  {"modemst2", 2304, 2048},
  {"fsg", 4352, 2048},
  {"fsc", 6400, 256},
};

static constexpr unsigned kFactoryNvSlotCount = sizeof(kFactoryNvPartitions) / sizeof(kFactoryNvPartitions[0]);

struct FactoryNvGptIdentity {
  uint32_t entriesCrc;
  uint8_t diskGuid[16];
};

static bool factoryNvHeader(const uint8_t *p, bool backup, FactoryNvGptIdentity &identity)
{
  static constexpr uint64_t alternate = kFactoryNvLunBlocks - 1;
  if (le32(p) != 0x20494645U || le32(p + 4) != 0x54524150U ||
      le32(p + 8) != 0x00010000U || le32(p + 12) != 92 ||
      rootCrc32(p, 92, true) != le32(p + 16) || le32(p + 20) != 0 ||
      le64(p + 24) != (backup ? alternate : 1) || le64(p + 32) != (backup ? 1 : alternate) ||
      le64(p + 40) != kFactoryNvFirstUsable || le64(p + 48) != kFactoryNvLastUsable ||
      le64(p + 72) != (backup ? kFactoryNvLastUsable + 1 : 2) ||
      le32(p + 80) != kFactoryNvEntryCount || le32(p + 84) != kFactoryNvEntryBytes) return false;
  identity.entriesCrc = le32(p + 88);
  memcpy(identity.diskGuid, p + 56, sizeof(identity.diskGuid));
  return true;
}

static bool factoryNvName(const uint8_t *entry, const char *name)
{
  for (unsigned i = 0; i < 36; ++i) {
    if (entry[56 + 2 * i] != static_cast<uint8_t>(name[i]) || entry[57 + 2 * i] != 0) return false;
    if (!name[i]) return true;
  }
  return false;
}

static bool factoryNvEntries(const uint8_t *table, uint32_t crc)
{
  if (rootCrc32(table, kFactoryNvGptBytes) != crc) return false;
  unsigned found = 0;
  for (unsigned index = 0; index < kFactoryNvEntryCount; ++index) {
    const auto *entry = table + index * kFactoryNvEntryBytes;
    if (!rootEntryUsed(entry)) continue; // Includes Qualcomm's type-zero last_parti marker.
    const uint64_t first = le64(entry + 32), last = le64(entry + 40);
    if (first < kFactoryNvFirstUsable || last < first || last > kFactoryNvLastUsable) return false;
    for (unsigned prior = 0; prior < index; ++prior) {
      const auto *other = table + prior * kFactoryNvEntryBytes;
      if (rootEntryUsed(other) && first <= le64(other + 40) && le64(other + 32) <= last) return false;
    }
    for (unsigned slot = 0; slot < kFactoryNvSlotCount; ++slot) {
      const auto &p = kFactoryNvPartitions[slot];
      if (!factoryNvName(entry, p.name)) continue;
      if (index != slot + 2 || first != p.first || last - first + 1 != p.blocks) return false;
      found |= 1U << slot;
      break;
    }
  }
  return found == (1U << kFactoryNvSlotCount) - 1;
}
