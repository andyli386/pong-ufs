// SPDX-License-Identifier: BSD-2-Clause-Patent
// v279 (Thor): the modem's own configuration files, read at run time from the modem firmware volume (the FAT file
// system of the modem slot, the one the firmware preflight validates) and handed to the modem's file service
// (drivers/PongPower/ThorMssServe.inc): on a Linux phone the service maps /readonly/firmware/ to that volume's root,
// and the modem asks for image/modem_pr/mcfg/... through it before DMS leaves OFFLINE (linux-msm/tqftpserv; the K90
// port's docs record the same requests and the GLINK intent that must be answered without moving the block).
//
// Only the two modem partitions are reachable (the preflight's admission), every read is bounded, and nothing is
// written.  Paths are relative to the volume's root ("image/modem_pr/mcfg/configs/..."), compared without case.
#pragma once
#include <sys/errno.h>

struct ThorModemFileProbe;

// Size of the file at `path` (relative to the volume's root).  0 on success, ENOENT when the volume or the path is
// not there, EIO when a read failed.
extern "C" int thor_modem_file_size(const char *path, uint64_t *bytes);
// Reads up to *bytes at `offset` of that file into `dst`; on success sets *bytes to what was read (the rest of the
// file when the range passes its end).  The volume's FAT is walked at every call.
extern "C" int thor_modem_file_read(const char *path, uint64_t offset, void *dst, uint32_t *bytes);
