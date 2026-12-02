// SPDX-License-Identifier: BSD-2-Clause-Patent
// v279 (Thor): thor_modem_file_load -- a whole file of the modem firmware volume, read by path at run time.  Included by
// PongUfsTransport.cpp at global scope, after ModemFirmwareAccess.h (its FAT helpers, its probe and its admission are in
// view); the volume is the modem slot the firmware preflight validates, every read is bounded by a ten-second deadline,
// and nothing is written.
//
// After an independent review: one call admits the volume, walks the path and reads the file (a call per 32 KiB chunk
// re-verified the GPT and re-walked the FAT every time: a 4 MiB file cost 129 verifications, each holding the storage
// lock over several commands); the first cluster of the file is checked against the volume (a directory entry that says
// cluster 0 read the root directory as file data); a chain shorter than the file is an error; the lock is made once
// (two first callers could make two); and the transport is asked whether its lock exists before the admission uses it.
#include <kern/clock.h>

static IOLock *gThorModemFilesLock;

static IOLock *
thorModemFilesLockGet(void)
{
	IOLock *lock = IOLockAlloc();
	if (!lock) return nullptr;
	IOLock *expected = nullptr;
	if (!OSCompareAndSwapPtr(expected, lock, reinterpret_cast<void **>(&gThorModemFilesLock))) {
		IOLockFree(lock);                 /* another caller made it first: use that one */
	}
	return gThorModemFilesLock;
}

namespace {

/* One segment of the path, compared without case against a directory entry's name. */
static bool
thorModemSegment(const char *name, const char *segment, size_t length)
{
	size_t i = 0;
	for (; i < length && name[i]; ++i) {
		char a = name[i], b = segment[i];
		if (a >= 'a' && a <= 'z') a = char(a - 'a' + 'A');
		if (b >= 'a' && b <= 'z') b = char(b - 'a' + 'A');
		if (a != b) return false;
	}
	return i == length && !name[i];
}

/* `path` (relative to the volume's root, "image/..."), walked from the image directory down. */
static bool
thorModemWalkPath(const ThorModemFat::Volume &volume, uint8_t (&scratch)[ThorModemFat::blockSize], const char *path,
    ThorModemFat::File &file)
{
	uint16_t directory = 0;
	if (!ThorModemFat::imageDirectory(volume, scratch, directory)) return false;
	const char *at = path;
	if (!strncmp(at, "image/", 6)) at += 6;
	while (*at) {
		const char *slash = strchr(at, '/');
		const size_t length = slash ? size_t(slash - at) : strlen(at);
		if (!length) return false;
		const bool last = slash == nullptr;
		uint16_t next = 0;
		ThorModemFat::File found{};
		bool hit = false;
		const uint16_t current = directory;
		ThorModemFat::visitDirectory(volume, current, scratch, [&](const char *name, const uint8_t *entry) {
			if (hit || !thorModemSegment(name, at, length)) return true;
			const bool folder = (entry[11] & 0x10) != 0;
			if (last && !folder) {
				found.cluster = ThorModemFat::read16(entry + 26);
				found.size = ThorModemFat::read32(entry + 28);
				hit = true;
			} else if (folder) {
				next = ThorModemFat::read16(entry + 26);
				hit = true;
			}
			return true;
		});
		if (!hit) return false;
		if (last) {
			if (!found.size) return false;                    /* an empty file, or a directory asked as a file */
			if (!volume.valid(found.cluster)) return false;   /* a cluster that is not in the data area */
			file = found;
			return true;
		}
		if (!next || !volume.valid(next)) return false;
		directory = next;
		at = slash + 1;
	}
	return false;
}

}  // namespace

extern "C" int
thor_modem_file_load(const char *path, void *dst, uint32_t cap, uint32_t *bytes)
{
	if (!path || !dst || !bytes || !cap) return EINVAL;
	if (path[0] == '/' || path[0] == 0) return ENOENT;
	IOLock *lock = thorModemFilesLockGet();
	if (!lock) return ENOMEM;
	IOLockLock(lock);
	if (!gHost.lock || !gHost.ready || gHost.poisoned) {
		IOLockUnlock(lock);
		return ENXIO;
	}
	int status = EIO;
	ModemFirmwareProbe *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
	if (!probe) {
		IOLockUnlock(lock);
		return ENOMEM;
	}
	bzero(probe, sizeof(*probe));
	if (modemFirmwareAdmit(*probe) == 0) {
		uint64_t deadline = 0;
		clock_interval_to_deadline(10, NSEC_PER_SEC, &deadline);
		probe->deadline = deadline;
		probe->readBudget = 32768;
		ThorModemFat::Volume volume{};
		auto &scratch = *reinterpret_cast<uint8_t (*)[ThorModemFat::blockSize]>(probe->fatScratch);
		if (thorModemReadFat(modemFirmwareSlotRead, probe, kModemFirmwareSlotBytes, probe->metadata, scratch, &volume)) {
			ThorModemFat::File file{};
			if (!thorModemWalkPath(volume, scratch, path, file)) {
				status = ENOENT;
			} else if (file.size > cap) {
				status = E2BIG;
			} else {
				const uint32_t per = volume.clusterBytes;
				uint32_t done = 0;
				uint32_t inside = 0;
				uint16_t cluster = file.cluster;
				status = 0;
				while (done < file.size && status == 0) {
					uint32_t chunk = per - inside;
					if (chunk > file.size - done) chunk = file.size - done;
					if (chunk > ThorModemFat::blockSize) chunk = ThorModemFat::blockSize;
					if (!volume.fetch(volume.clusterOffset(cluster) + inside, static_cast<uint8_t *>(dst) + done, chunk)) {
						status = EIO;
						break;
					}
					done += chunk;
					inside += chunk;
					if (inside >= per) {
						inside = 0;
						if (!volume.next(cluster, cluster)) status = EIO;
					}
				}
				if (status == 0 && done < file.size) status = EIO;   /* the chain ends before the file does */
				if (status == 0) *bytes = done;
			}
		}
		modemFirmwareFinish(probe);
	}
	IOLockUnlock(lock);
	return status;
}
