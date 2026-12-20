// SPDX-License-Identifier: MPL-2.0

// Loads the heap round-trip module, attaches it to the system-call entry, makes a few
// system calls, and checks what it reported.
//
// The module allocates a fixed block and frees it, once per observed event; it logs one
// byte and increments the kernel's counter only when both operations returned. So the two
// totals are what says the kernel's allocator handed out memory and took it back — an
// allocation the kernel refused ends that invocation with a trap, which reports neither.
//
// The attachment observes the whole system, not just this process: other tasks' system
// calls are events too, and the detach itself is one. The checks therefore ask for at
// least the calls this test made rather than for an exact number.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

// RSM commands multiplexed through SYS_RSM (matches RsmCmd in rsm.rs).
#define SYS_RSM 500
#define RSM_CMD_LOAD 0
#define RSM_CMD_ATTACH 1
#define RSM_CMD_DETACH 2
#define RSM_CMD_READ_STATS 3

// The module the test loads, and how many system calls it makes with it attached.
#define MODULE_PATH "./heap.rsm"
#define CONTROLLED_CALLS 4

#define CHECK(condition)                                                \
	do {                                                            \
		if (!(condition)) {                                     \
			fprintf(stderr, "FAIL: %s:%d: %s (errno=%d)\n", \
				__FILE__, __LINE__, #condition, errno); \
			exit(EXIT_FAILURE);                             \
		}                                                       \
	} while (0)

static long rsm(unsigned int command, unsigned long argument1,
		unsigned long argument2)
{
	return syscall(SYS_RSM, command, argument1, argument2);
}

// Loads the module at `path` through `SYS_RSM` and returns zero on success.
static int load_module(const char *path)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) {
		perror("rsm: open ./heap.rsm (run `make rsm-modules`)");
		return -1;
	}
	static char buffer[64 * 1024];
	ssize_t len = read(fd, buffer, sizeof(buffer));
	close(fd);
	if (len <= 0) {
		perror("rsm: read ./heap.rsm");
		return -1;
	}
	printf("rsm: reading %s (%zd bytes)\n", path, len);
	if (rsm(RSM_CMD_LOAD, (uintptr_t)buffer, (size_t)len) < 0) {
		perror("rsm: the kernel refused ./heap.rsm");
		return -1;
	}
	return 0;
}

// Returns how often the module said its round trip matched.
static uint64_t counter(void)
{
	uint64_t value = 0;
	CHECK(rsm(RSM_CMD_READ_STATS, (uintptr_t)&value, 0) == 0);
	return value;
}

// Replaces the module's byte log with an empty one. Any write clears and the content is
// ignored, so the byte count is not asserted; the clear is checked through the file.
static void clear_log(void)
{
	int fd = open("/proc/rsm/log", O_WRONLY);
	CHECK(fd >= 0);
	char byte = '\n';
	CHECK(write(fd, &byte, 1) >= 0);
	CHECK(close(fd) == 0);
	char probe;
	fd = open("/proc/rsm/log", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(read(fd, &probe, 1) == 0);
	CHECK(close(fd) == 0);
}

// Counts the round-trip letters in the log. Each logged byte is followed by a newline,
// because the logging capability terminates every call it serves.
static int round_trips(void)
{
	char log[4096];
	int fd = open("/proc/rsm/log", O_RDONLY);
	CHECK(fd >= 0);
	ssize_t length = read(fd, log, sizeof(log));
	CHECK(length >= 0 && close(fd) == 0);
	int letters = 0;
	for (ssize_t index = 0; index < length; index++)
		letters += log[index] == 'H';
	return letters;
}

int main(void)
{
	if (load_module(MODULE_PATH) != 0)
		return 1;
	CHECK(counter() == 0);
	clear_log();

	CHECK(rsm(RSM_CMD_ATTACH, 0, 0) == 0);
	for (int index = 0; index < CONTROLLED_CALLS; index++)
		CHECK(syscall(SYS_getpid) > 0);
	CHECK(rsm(RSM_CMD_DETACH, 0, 0) == 0);

	uint64_t trips = counter();
	int letters = round_trips();
	printf("rsm: %d calls -> %llu round trips, %d logged\n",
	       CONTROLLED_CALLS, (unsigned long long)trips, letters);
	// Both totals count the same successful round trips, so they must agree, and both
	// must cover the calls this test made. A disagreement would mean the counter and the
	// log saw different events, which is not a heap question but is worth catching.
	CHECK(trips >= CONTROLLED_CALLS);
	CHECK(letters == (int)trips);
	puts("PASS: every observed call allocated and freed a block");
	return 0;
}
