// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "ModemFirmwareFat.h"

// Thor's signed cape ADSP MDT has a relocatable 49 MiB span. Only the stock
// active-slot image is admitted. Boot control belongs to the PAS1 owner.
namespace ThorAdspFirmware {
constexpr uint64_t base = 0x9fd00000, size = 0x3100000, linkBase = 0x86300000;
constexpr unsigned mdtBytes = 5404, digestTable = 1172, headers = 26, lastLoad = 24;
constexpr uint8_t mdtDigest[] = {
    0xcf,0x11,0x39,0x5d,0x02,0xa6,0xff,0xc2,0x12,0xde,0x4a,0x97,0x48,0x0c,0xdb,0x88,
    0xb6,0xfa,0xa2,0xd7,0x77,0x7d,0xaf,0x41,0x62,0x6b,0x0f,0x07,0x35,0x6b,0x08,0x10};
static_assert(digestTable + headers * 48 <= mdtBytes);
struct Index {
    ThorModemFat::File mdt{};
    ThorModemFat::File pieces[headers]{};
};
inline bool find(const ThorModemFat::Volume &v, uint8_t (&scratch)[4096], Index &index)
{
    using namespace ThorModemFat;
    uint16_t directory = 0;
    if (!imageDirectory(v,scratch,directory)) return false;
    if (!visitDirectory(v,directory,scratch,[&](const char *name,const uint8_t *entry) {
        if (strncmp(name,"ADSP.",5) != 0) return true;
        File *file;
        if (strcmp(name+5,"MDT") == 0) file = &index.mdt;
        else {
            if (name[5] != 'B' || name[6] < '0' || name[6] > '9' ||
                name[7] < '0' || name[7] > '9' || name[8] != 0) return true;
            const unsigned i = (name[6]-'0')*10 + (name[7]-'0');
            if (i >= headers) return true;
            file = &index.pieces[i];
        }
        const File f{read16(entry+26),read32(entry+28)};
        if (file->cluster || (entry[11]&0x10) || read16(entry+20) || !v.valid(f.cluster))
            return false;
        *file = f;
        return true;
    })) return false;
    return index.mdt.size == mdtBytes;
}

inline bool layout(const uint8_t *mdt,const Index &index)
{
    using namespace ThorModemFat;
    if (memcmp(mdt,"\x7f" "ELF\x01\x01\x01",7) != 0 || read16(mdt+18)!=164 ||
        read32(mdt+28)!=52 || read16(mdt+42)!=32 || read16(mdt+44)!=headers) return false;
    uint64_t end = 0;
    for (unsigned i=1;i<=lastLoad;++i) {
        const auto *p = mdt + 52 + i*32;
        const uint64_t pa=read32(p+12), file=read32(p+16), mem=read32(p+20);
        const uint32_t flags=read32(p+24);
        if (read32(p)!=1 || !(flags & (1U<<27)) || ((flags>>24)&7U)==2 ||
            !mem || file>mem || pa<linkBase || pa-linkBase<end || pa-linkBase>=size ||
            mem>size-(pa-linkBase) || (i==1 && pa!=linkBase) ||
            index.pieces[i].size!=file || (file!=0)!=(index.pieces[i].cluster!=0))
            return false;
        end=pa-linkBase+mem;
    }
    return end==size;
}
}
