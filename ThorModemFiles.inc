// SPDX-License-Identifier: BSD-2-Clause-Patent
// v279 (Thor): the two functions of ThorModemFiles.h -- the modem's files read by path at run time from the modem
// firmware volume.  Included by PongUfsTransport.cpp right after ModemFirmwareAccess.h (its FAT helpers, its probe and its
// admission are in view).  The volume is the one the firmware preflight validates (modem_a of the two known partitions);
// every read is bounded by a three-second deadline, and nothing is written.
#include <kern/clock.h>

static IOLock *gThorModemFilesLock;

static void
thorModemFilesLockInit()
{
	if (!gThorModemFilesLock) {
		gThorModemFilesLock = IOLockAlloc();
	}
}

namespace {

struct ThorModemWalk {
	const char *path;
	ThorModemFat::File file;
	uint16_t directory;
	bool found;
};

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
	const bool first = !strncmp(at, "image/", 6);
	if (first) at += 6;
	while (*at) {
		const char *slash = strchr(at, '/');
		const size_t length = slash ? size_t(slash - at) : strlen(at);
		if (!length) return false;
		bool last = slash == nullptr;
		uint16_t next = 0;
		ThorModemFat::File found{};
		bool hit = false;
		uint16_t current = directory;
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
			file = found;
			return found.size != 0 || found.cluster != 0;
		}
		if (!next || !volume.valid(next)) return false;
		directory = next;
		at = slash + 1;
	}
	return false;
}

}  // namespace

static int
thorModemFileOpen(const char *path, ThorModemFat::Volume &volume, ModemFirmwareProbe **out)
{
	ModemFirmwareProbe *probe = static_cast<ModemFirmwareProbe *>(IOMallocData(sizeof(ModemFirmwareProbe)));
	if (!probe) return ENOMEM;
	bzero(probe, sizeof(*probe));
	if (modemFirmwareAdmit(*probe)) {
		IOFreeData(probe, sizeof(*probe));
		return ENXIO;
	}
	uint64_t deadline = 0;
	clock_interval_to_deadline(3, NSEC_PER_SEC, &deadline);
	probe->deadline = deadline;
	probe->readBudget = 8192;
	uint8_t scratch[ThorModemFat::blockSize];
	if (!thorModemReadFat(modemFirmwareSlotRead, probe, kModemFirmwareSlotBytes, probe->metadata, scratch, &volume)) {
		modemFirmwareFinish(probe);
		return EIO;
	}
	*out = probe;
	return 0;
}

extern "C" int
thor_modem_file_size(const char *path, uint64_t *bytes)
{
	if (!path || !bytes) return EINVAL;
	thorModemFilesLockInit();
	if (!gThorModemFilesLock) return ENOMEM;
	IOLockLock(gThorModemFilesLock);
	ThorModemFat::Volume volume{};
	ModemFirmwareProbe *probe = nullptr;
	int status = thorModemFileOpen(path, volume, &probe);
	if (status == 0) {
		uint8_t scratch[ThorModemFat::blockSize];
		ThorModemFat::File file{};
		status = thorModemWalkPath(volume, scratch, path, file) ? 0 : ENOENT;
		if (status == 0) *bytes = file.size;
		modemFirmwareFinish(probe);
	}
	IOLockUnlock(gThorModemFilesLock);
	return status;
}

extern "C" int
thor_modem_file_read(const char *path, uint64_t offset, void *dst, uint32_t *bytes)
{
	if (!path || !dst || !bytes) return EINVAL;
	thorModemFilesLockInit();
	if (!gThorModemFilesLock) return ENOMEM;
	IOLockLock(gThorModemFilesLock);
	ThorModemFat::Volume volume{};
	ModemFirmwareProbe *probe = nullptr;
	int status = thorModemFileOpen(path, volume, &probe);
	if (status == 0) {
		uint8_t scratch[ThorModemFat::blockSize];
		ThorModemFat::File file{};
		status = thorModemWalkPath(volume, scratch, path, file) ? 0 : ENOENT;
		uint8_t *out = static_cast<uint8_t *>(dst);
		uint32_t wanted = *bytes;
		uint32_t done = 0;
		if (status == 0) {
			if (offset >= file.size) {
				wanted = 0;
			} else if (wanted > file.size - offset) {
				wanted = uint32_t(file.size - offset);
			}
			const uint32_t per = volume.clusterBytes;
			uint64_t cluster_index = offset / per;
			uint32_t inside = uint32_t(offset % per);
			uint16_t cluster = file.cluster;
			while (status == 0 && cluster_index && cluster < 0xfff8) {
				if (!volume.next(cluster, cluster)) status = EIO;
				--cluster_index;
			}
			while (status == 0 && done < wanted && cluster < 0xfff8) {
				uint32_t chunk = per - inside;
				if (chunk > wanted - done) chunk = wanted - done;
				if (chunk > ThorModemFat::blockSize) chunk = ThorModemFat::blockSize;
				if (!volume.fetch(volume.clusterOffset(cluster) + inside, scratch, chunk)) {
					status = EIO;
					break;
				}
				memcpy(out + done, scratch, chunk);
				done += chunk;
				inside += chunk;
				if (inside >= per) {
					inside = 0;
					if (!volume.next(cluster, cluster)) status = EIO;
				}
			}
			if (status == 0) *bytes = done;
		}
		modemFirmwareFinish(probe);
	}
	IOLockUnlock(gThorModemFilesLock);
	return status;
}
