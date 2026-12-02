// SPDX-License-Identifier: BSD-2-Clause-Patent
// v279 (Thor): the modem's own configuration files, read at run time from the modem firmware volume (the FAT file
// system of the modem slot, the one the firmware preflight validates) and handed to the modem's file service
// (drivers/PongPower/ThorMssServe.inc): on a Linux phone the service maps /readonly/firmware/ to that volume's root,
// and the modem asks for image/modem_pr/mcfg/... through it before DMS leaves OFFLINE (linux-msm/tqftpserv; the K90
// port's docs record the same requests and the GLINK intent that must be answered without moving the block).
//
// Only the two modem partitions are reachable (the preflight's admission), every read is bounded, and nothing is
// written.  Paths are relative to the volume's root ("image/modem_pr/mcfg/configs/..."), compared without case.
// One call admits the volume, walks the path and reads the whole file: a call per 32 KiB chunk re-verified the GPT and
// re-walked the FAT every time (a 4 MiB file cost 129 verifications, each holding the storage lock over several commands).
#pragma once
#include <sys/errno.h>

// Reads the whole file at `path` into `dst` (capacity `cap` bytes); on success sets *bytes to its size.  ENOENT when
// the volume or the path is not there (or it is a directory), E2BIG when it does not fit, EIO when a read failed.
extern "C" int thor_modem_file_load(const char *path, void *dst, uint32_t cap, uint32_t *bytes);
