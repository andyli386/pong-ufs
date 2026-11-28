// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

using ThorModemFatRead = bool (*)(void *, uint64_t, void *, uint32_t);

struct ThorModemFatMetadata {
    uint8_t mdt[5884];
    uint32_t pieceBytes[32];
    uint16_t pieceCluster[32];
    uint32_t pieceMask;
};

namespace ThorModemFat {

// Stock Thor modem_a and modem_b capacities. Every callback read is bounded
// to the identified partition and the FAT volume described by its BPB.
constexpr uint64_t imageSize = 398458880;
constexpr uint32_t blockSize = 4096;
constexpr uint32_t boundedFileBytes = 12288;
constexpr uint32_t directoryLimit = 128 * 1024;

static inline uint16_t read16(const uint8_t *p)
{
    return uint16_t(uint16_t(p[0]) | uint16_t(p[1]) << 8);
}

static inline uint32_t read32(const uint8_t *p)
{
    return uint32_t(read16(p)) | uint32_t(read16(p + 2)) << 16;
}

static inline bool matches(const uint8_t *entry, const char *name, size_t size)
{
    for (size_t i = 0; i < size; ++i) {
        if (entry[i] != static_cast<uint8_t>(name[i])) return false;
    }
    return true;
}

// The stock image uses VFAT names with unrelated generated short aliases.
struct LongName {
    bool present = false;
    bool valid = false;
    uint8_t checksum = 0;
    uint8_t remaining = 0;
    char value[27]{};

    void observe(const uint8_t *entry)
    {
        const unsigned tag = entry[0];
        const unsigned sequence = tag & 0x1f;
        const bool last = (tag & 0x40) != 0;
        present = true;
        valid = false;
        if (last) {
            remaining = sequence;
            checksum = entry[13];
            for (char &c : value) c = 0;
        }
        if ((tag & ~0x5f) || !sequence || sequence > 2 || remaining != sequence ||
            entry[13] != checksum || entry[12] || read16(entry + 26)) {
            remaining = 0;
            return;
        }
        static constexpr unsigned positions[] = {1,3,5,7,9,14,16,18,20,22,24,28,30};
        unsigned index = (sequence - 1) * 13;
        bool ended = false;
        // Exactly the highest-numbered slot may contain the terminator/padding.
        for (const unsigned offset : positions) {
            const uint16_t c = read16(entry + offset);
            if (ended ? c != 0xffff : (!c ? !last : c < 0x20 || c > 0x7e)) {
                remaining = 0;
                return;
            }
            if (!c) ended = true;
            if (!ended)
                value[index++] = static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
        }
        valid = --remaining == 0 && value[0];
    }

    template <size_t capacity>
    bool name(const uint8_t *entry, char (&out)[capacity])
    {
        static_assert(capacity >= 14);
        if (present) {
            present = false;
            remaining = 0;
            uint8_t sum = 0;
            for (unsigned i = 0; i != 11; ++i)
                sum = uint8_t((sum >> 1) + ((sum & 1) << 7) + entry[i]);
            if (!valid || sum != checksum) return false;
            for (size_t i = 0; i < capacity && i < sizeof(value); ++i) {
                out[i] = value[i];
                if (!value[i]) return true;
            }
            return false;
        }
        unsigned length = 0;
        for (unsigned i = 0; i != 8 && entry[i] != ' '; ++i) out[length++] = char(entry[i]);
        if (entry[8] != ' ') {
            out[length++] = '.';
            for (unsigned i = 8; i != 11 && entry[i] != ' '; ++i) out[length++] = char(entry[i]);
        }
        out[length] = 0;
        return true;
    }
};

struct File {
    uint16_t cluster;
    uint32_t size;
};

struct Volume {
    ThorModemFatRead read;
    void *context;
    uint64_t bytes;
    uint64_t fatOffset;
    uint64_t fatBytes;
    uint64_t rootOffset;
    uint64_t dataOffset;
    uint32_t rootBytes;
    uint32_t clusterBytes;
    uint32_t clusters;
    uint8_t fatCopies;

    bool fetch(uint64_t offset, void *out, uint32_t size) const
    {
        return size && size <= blockSize && offset < bytes && size <= bytes - offset &&
            read(context, offset, out, size);
    }

    bool valid(uint16_t cluster) const
    {
        return cluster >= 2 && cluster < 0xfff0 && cluster <= clusters + 1;
    }

    uint64_t clusterOffset(uint16_t cluster) const
    {
        return dataOffset + uint64_t(cluster - 2) * clusterBytes;
    }

    bool next(uint16_t cluster, uint16_t &value) const
    {
        uint8_t entry[2];
        const uint64_t offset = fatOffset + uint32_t(cluster) * 2;
        if (!valid(cluster) || !fetch(offset, entry, sizeof(entry))) return false;
        value = read16(entry);
        if (fatCopies == 2 &&
            (!fetch(offset + fatBytes, entry, sizeof(entry)) || read16(entry) != value)) return false;
        return value >= 0xfff8 || valid(value);
    }

    bool open(uint8_t (&scratch)[blockSize])
    {
        if (!fetch(0, scratch, 512) || !matches(scratch + 54, "FAT16   ", 8) ||
            read16(scratch + 510) != 0xaa55) return false;
        const uint32_t sectorBytes = read16(scratch + 11);
        const uint32_t clusterSectors = scratch[13];
        const uint32_t reservedSectors = read16(scratch + 14);
        const uint32_t rootEntries = read16(scratch + 17);
        const uint32_t shortSectors = read16(scratch + 19);
        const uint32_t fatSectors = read16(scratch + 22);
        const uint32_t longSectors = read32(scratch + 32);
        fatCopies = scratch[16];
        if (sectorBytes < 512 || sectorBytes > blockSize || (sectorBytes & (sectorBytes - 1)) ||
            !clusterSectors || (clusterSectors & (clusterSectors - 1)) ||
            clusterSectors * sectorBytes > 32768 || !reservedSectors ||
            !rootEntries || rootEntries > 2048 || !fatSectors ||
            (fatCopies != 1 && fatCopies != 2) || ((shortSectors == 0) == (longSectors == 0))) return false;
        const uint32_t totalSectors = shortSectors ? shortSectors : longSectors;
        const uint64_t volumeBytes = uint64_t(totalSectors) * sectorBytes;
        rootBytes = rootEntries * 32;
        const uint32_t rootSectors = (rootBytes + sectorBytes - 1) / sectorBytes;
        const uint32_t rootSector = reservedSectors + fatCopies * fatSectors;
        const uint32_t dataSector = rootSector + rootSectors;
        if (volumeBytes > bytes || dataSector >= totalSectors) return false;
        clusters = (totalSectors - dataSector) / clusterSectors;
        if (clusters < 4085 || clusters > 65524 || uint64_t(fatSectors) * sectorBytes < (clusters + 2) * 2)
            return false;
        bytes = volumeBytes;
        fatOffset = uint64_t(reservedSectors) * sectorBytes;
        fatBytes = uint64_t(fatSectors) * sectorBytes;
        rootOffset = uint64_t(rootSector) * sectorBytes;
        dataOffset = uint64_t(dataSector) * sectorBytes;
        clusterBytes = clusterSectors * sectorBytes;
        return true;
    }

    bool readFile(File file, uint8_t *data) const
    {
        if (!data || file.size > boundedFileBytes) return false;
        return visitFile(file, blockSize, [&](uint64_t offset, uint32_t size) {
            if (!fetch(offset, data, size)) return false;
            data += size;
            return true;
        });
    }

    using FileSink = bool (*)(void *, const uint8_t *, uint32_t);

    // Chunks are provisional until the entire immutable FAT chain and the
    // caller's digest have passed. The visitor may abort without reading ahead.
    template <size_t capacity>
    bool streamFile(File file, uint8_t (&scratch)[capacity],
                    FileSink sink, void *sinkContext) const
    {
        static_assert(capacity >= blockSize && capacity <= 32768);
        if (!sink) return false;
        return visitFile(file, capacity, [&](uint64_t offset, uint32_t size) {
            return offset < bytes && size <= bytes - offset && read(context, offset, scratch, size) &&
                sink(sinkContext, scratch, size);
        });
    }

private:
    template <typename Visitor>
    bool visitFile(File file, uint32_t maxChunk, const Visitor &visit) const
    {
        if (!file.size) return file.cluster >= 0xfff8;
        if (!clusterBytes || file.size > bytes || (file.size - 1) / clusterBytes >= clusters)
            return false;
        uint32_t remaining = file.size;
        uint16_t cluster = file.cluster;
        while (remaining) {
            if (!valid(cluster)) return false;
            const uint32_t bytesHere = remaining < clusterBytes ? remaining : clusterBytes;
            for (uint32_t offset = 0; offset < bytesHere;) {
                uint32_t chunk = bytesHere - offset;
                if (chunk > maxChunk) chunk = maxChunk;
                if (!visit(clusterOffset(cluster) + offset, chunk)) return false;
                offset += chunk;
            }
            remaining -= bytesHere;
            if (!next(cluster, cluster)) return false;
        }
        // A repeated cluster in immutable FAT cannot reach EOC. This bounded
        // walk also rules out valid-looking short or overlong file chains.
        return cluster >= 0xfff8;
    }
};

static inline bool regularEntry(const uint8_t *entry)
{
    return entry[0] != 0xe5 && !(entry[11] & 0x08);
}

static inline bool imageDirectory(const Volume &volume, uint8_t (&scratch)[blockSize], uint16_t &cluster)
{
    bool end = false;
    LongName pending;
    cluster = 0;
    for (uint32_t offset = 0; offset < volume.rootBytes && !end;) {
        uint32_t chunk = volume.rootBytes - offset;
        if (chunk > blockSize) chunk = blockSize;
        if (!volume.fetch(volume.rootOffset + offset, scratch, chunk)) return false;
        for (uint32_t i = 0; i < chunk; i += 32) {
            const auto *entry = scratch + i;
            if (!entry[0]) {
                end = true;
                break;
            }
            if (entry[11] == 0x0f) {
                pending.observe(entry);
                continue;
            }
            char name[14]{};
            if (!pending.name(entry, name) || !regularEntry(entry) ||
                !matches(reinterpret_cast<const uint8_t *>(name), "IMAGE", 6)) continue;
            const uint16_t candidate = read16(entry + 26);
            if (cluster || !(entry[11] & 0x10) || read16(entry + 20) || !volume.valid(candidate)) return false;
            cluster = candidate;
        }
        offset += chunk;
    }
    return cluster != 0;
}

template <typename Visitor>
static inline bool visitDirectory(const Volume &volume, uint16_t cluster, uint8_t (&scratch)[blockSize],
                                  const Visitor &visit)
{
    bool end = false;
    LongName pending;
    // Continue to FAT end even after the first empty entry. The cap rejects
    // circular chains even if their directory entries are all empty/deleted.
    for (uint32_t bytes = 0; bytes < directoryLimit; bytes += volume.clusterBytes) {
        if (!volume.valid(cluster)) return false;
        for (uint32_t offset = 0; offset < volume.clusterBytes && !end;) {
            uint32_t chunk = volume.clusterBytes - offset;
            if (chunk > blockSize) chunk = blockSize;
            if (!volume.fetch(volume.clusterOffset(cluster) + offset, scratch, chunk)) return false;
            for (uint32_t i = 0; i < chunk; i += 32) {
                const auto *entry = scratch + i;
                if (!entry[0]) {
                    end = true;
                    break;
                }
                if (entry[11] == 0x0f) {
                    pending.observe(entry);
                    continue;
                }
                char name[27]{};
                if (pending.name(entry, name) && regularEntry(entry) && !visit(name, entry))
                    return false;
            }
            offset += chunk;
        }
        if (!volume.next(cluster, cluster)) return false;
        if (cluster >= 0xfff8) return true;
    }
    return false;
}

static inline bool readDirectory(const Volume &volume, uint16_t cluster, ThorModemFatMetadata &metadata,
                                 uint8_t (&scratch)[blockSize], File &mdt)
{
    return visitDirectory(volume, cluster, scratch, [&](const char *name, const uint8_t *entry) {
        if (!matches(reinterpret_cast<const uint8_t *>(name), "MODEM.", 6)) return true;
        const File file{read16(entry + 26), read32(entry + 28)};
        const bool isMdt = matches(reinterpret_cast<const uint8_t *>(name + 6), "MDT", 4);
        const bool isPiece = name[6] == 'B' && name[7] >= '0' && name[7] <= '9' &&
            name[8] >= '0' && name[8] <= '9' && name[9] == 0;
        if (!isMdt && !isPiece) return true;
        if (entry[11] & 0x10 || read16(entry + 20) || file.size > volume.bytes ||
            (file.size ? !volume.valid(file.cluster) : file.cluster != 0)) return false;
        if (isMdt) {
            if (mdt.cluster || file.size != sizeof(metadata.mdt)) return false;
            mdt = file;
            return true;
        }
        const unsigned index = unsigned(name[7] - '0') * 10 + unsigned(name[8] - '0');
        if (index >= 32 || metadata.pieceMask & (uint32_t(1) << index)) return false;
        metadata.pieceMask |= uint32_t(1) << index;
        metadata.pieceBytes[index] = file.size;
        metadata.pieceCluster[index] = file.cluster;
        return true;
    }) && mdt.cluster != 0;
}

} // namespace ThorModemFat

static inline bool thorModemReadFat(ThorModemFatRead read, void *context, uint64_t imageBytes,
                                    ThorModemFatMetadata &metadata, uint8_t (&scratch)[4096],
                                    ThorModemFat::Volume *opened = nullptr)
{
    metadata.pieceMask = 0;
    for (auto &size : metadata.pieceBytes) size = 0;
    for (auto &cluster : metadata.pieceCluster) cluster = 0;
    ThorModemFat::Volume volume{};
    volume.read = read;
    volume.context = context;
    volume.bytes = imageBytes;
    uint16_t directory = 0;
    ThorModemFat::File mdt{};
    if (!read || imageBytes != ThorModemFat::imageSize || !volume.open(scratch) ||
        !ThorModemFat::imageDirectory(volume, scratch, directory) ||
        !ThorModemFat::readDirectory(volume, directory, metadata, scratch, mdt) ||
        !volume.readFile(mdt, metadata.mdt))
        return false;
    if (opened) *opened = volume;
    return true;
}
