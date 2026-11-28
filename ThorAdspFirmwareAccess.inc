// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "ThorAdspFirmware.h"

static int thorAdspRead(ModemFirmwareProbe &probe, void *metadata, ThorModemWrite writer, void *context)
{
  using namespace ThorAdspFirmware;
  modemFirmwareResetReads(probe);
  probe.readBudget = writer ? 24000 : 512;
  clock_interval_to_deadline(writer ? 30 : 3, NSEC_PER_SEC, &probe.deadline);
  ThorModemFat::Volume volume{};
  volume.read = modemFirmwareSlotRead;
  volume.context = &probe;
  volume.bytes = kModemFirmwareSlotBytes;
  Index index{};
  auto *mdt = probe.metadata.mdt;
  static_assert(sizeof(probe.metadata.mdt) >= mdtBytes);
  if (!volume.open(probe.fatScratch) || !find(volume,probe.fatScratch,index) ||
      !volume.readFile(index.mdt,mdt)) return EIO;
  SHA256_CTX checksum;
  uint8_t digest[sizeof(mdtDigest)];
  SHA256_Init(&checksum);
  SHA256_Update(&checksum,mdt,mdtBytes);
  SHA256_Final(digest,&checksum);
  if (memcmp(digest,mdtDigest,sizeof(digest)) || !layout(mdt,index)) return EINVAL;
  if (!writer) {
    if (metadata) memcpy(metadata,mdt,mdtBytes);
    return 0;
  }
  // Output is provisional until all segments and their secure metadata pass.
  // The caller owns the reserved carveout and must not start a partial load.
  for (unsigned i=1;i<=lastLoad;++i) {
    const uint8_t *ph = mdt + 52 + 32*i;
    const uint64_t offset = uint64_t(le32(ph+12))-linkBase;
    const uint32_t file = le32(ph+16), memory = le32(ph+20);
    if (file) {
      struct Stream { ThorModemWrite write; void *context; uint64_t pos; SHA384_CTX hash; };
      Stream s{writer,context,offset,{}};
      SHA384_Init(&s.hash);
      const auto sink=[](void *arg,const uint8_t *data,uint32_t bytes) {
        auto &s=*static_cast<Stream *>(arg);
        if (!s.write(s.context,s.pos,data,bytes)) return false;
        SHA384_Update(&s.hash,data,bytes);
        s.pos+=bytes;
        return true;
      };
      if (!volume.streamFile(index.pieces[i],probe.transferScratch,sink,&s)) return EIO;
      uint8_t segment[SHA384_DIGEST_LENGTH];
      SHA384_Final(segment,&s.hash);
      if (s.pos!=offset+file || memcmp(segment,mdt+digestTable+i*sizeof(segment),sizeof(segment))) return EIO;
    }
    for (uint32_t done=file;done<memory;) {
      const uint32_t left=memory-done;
      const uint32_t take=left<16384U?left:16384U;
      if (mach_absolute_time()>=probe.deadline || !writer(context,offset+done,nullptr,take)) return EIO;
      done+=take;
    }
  }
  return 0;
}

static int thorAdspFirmwareAccess(void *metadata, ThorModemWrite writer, void *context)
{
  if (!__atomic_load_n(&gWifiUfsReady,__ATOMIC_ACQUIRE)) return EAGAIN;
  auto *probe=static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
  if (!probe) return ENOMEM;
  probe->slot=THOR_MODEM_PREFLIGHT_SLOT;
  int rc=modemFirmwareAdmit(*probe);
  if (!rc) rc=thorAdspRead(*probe,metadata,writer,context);
  IOLog("THOR ADSP FW V226: slot=%c phase=%s rc=%d\n",'a'+probe->slot,writer?"segments":"metadata",rc);
  modemFirmwareFinish(probe);
  return rc;
}
