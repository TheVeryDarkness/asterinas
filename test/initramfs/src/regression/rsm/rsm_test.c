// SPDX-License-Identifier: MPL-2.0

// Loads the observer module, attaches it to the system-call entry, makes several
// system calls, and checks that /proc/rsm/log records the observed syscall numbers
// through rsm_printk.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// RSM commands multiplexed through SYS_RSM (matches RsmCmd in rsm.rs).
#define SYS_RSM 500
#define RSM_CMD_LOAD 0
#define RSM_CMD_ATTACH 1
#define RSM_CMD_DETACH 2

// The module the test loads.
//
// It is not checked in: the format is still moving, so `make rsm-modules` produces
// it from the Rssembly checkout and the image carries the result. Reading it is
// what makes this test exercise the same load path every module goes through.
#define MODULE_PATH "./observer.rsm"

// Loads the module at `path` through `SYS_RSM` and returns zero on success.
//
// A missing file means the image was built without `make rsm-modules`, and a
// refused one means the kernel would not admit it. Both are failures of this
// test's setup, and the two are reported apart because their fixes differ.
static int load_module(const char *path)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) {
		perror("rsm: open ./observer.rsm (run `make rsm-modules`)");
		return -1;
	}
	static char buffer[64 * 1024];
	ssize_t len = read(fd, buffer, sizeof(buffer));
	close(fd);
	if (len <= 0) {
		perror("rsm: read ./observer.rsm");
		return -1;
	}
	printf("rsm: reading %s (%zd bytes)\n", path, len);
	if (syscall(SYS_RSM, RSM_CMD_LOAD, buffer, (size_t)len) < 0) {
		perror("rsm: the kernel refused ./observer.rsm");
		return -1;
	}
	puts("rsm: loaded the module from ./observer.rsm");
	return 0;
}

int main(void)
{
	if (load_module(MODULE_PATH) != 0)
		return 1;
	if (syscall(SYS_RSM, RSM_CMD_ATTACH) < 0) {
		perror("RSM_ATTACH");
		return 1;
	}

	// Each observed system call makes the observer print its number (decimal
	// digits) through rsm_printk. getpid is 39 on x86-64.
	for (int i = 0; i < 10; i++) {
		if (syscall(SYS_getpid) < 0) {
			perror("getpid");
			return 1;
		}
	}

	syscall(SYS_RSM, RSM_CMD_DETACH);

	int fd = open("/proc/rsm/log", O_RDONLY);
	if (fd < 0) {
		perror("open /proc/rsm/log");
		return 1;
	}
	char log[2048];
	ssize_t n = read(fd, log, sizeof(log) - 1);
	close(fd);
	if (n < 0) {
		perror("read /proc/rsm/log");
		return 1;
	}
	log[n] = '\0';

	printf("rsm_log (%zd bytes): %s\n", n, log);

	if (n == 0) {
		fprintf(stderr, "rsm_log is empty\n");
		return 1;
	}
	if (strstr(log, "39") == NULL) {
		fprintf(stderr, "rsm_log does not record getpid (39)\n");
		return 1;
	}
	return 0;
}
