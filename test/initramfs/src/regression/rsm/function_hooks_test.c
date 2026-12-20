// SPDX-License-Identifier: MPL-2.0

// Drives the generated function hooks with a module this kernel verified and
// compiled, and reads back what the module observed.
//
// The module is a file in the image, produced by `make rsm-modules`, so what runs
// here is the same kind of program every other test loads. It reports each event
// twice over — a letter per phase into the kernel's byte log, and one increment of
// the kernel's counter — which lets a check separate "a callback ran" from "it ran
// for this phase".
//
// It runs only in a kernel built with `FEATURES=rsm-hooks`, which generates the
// instrumented source tree at build time; without that feature `/proc/rsm/hooks` is
// empty and discovery fails before the first attachment, so `run_test.sh` asks the
// catalog before running this. Such a build also needs a task stack larger than a
// module's native claim: an entry that can call a host helper claims about 33 KiB,
// the hook adds its own dispatch reserve on top, and a release kernel's eight-page
// stack cannot hold that — the admission is skipped rather than overflowed, which
// is what the first check below reports.

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SYS_RSM 500
#define RSM_LOAD 0
#define RSM_ATTACH 1
#define RSM_DETACH 2
#define RSM_READ_STATS 3
#define RSM_ATTACH_HOOK 4
#define RSM_DETACH_HOOK 5
#define RSM_READ_HOOK_STATS 6
#define HOOK_ENTRY 0
#define HOOK_RETURN 1
#define CONTROLLED_CALLS 16
#define REATTACH_ROUNDS 32
#define ENTRY_WAIT_ROUNDS 10000
#define MODULE_PATH "./function-hook.rsm"

#define CHECK(condition)                                                \
	do {                                                            \
		if (!(condition)) {                                     \
			fprintf(stderr, "FAIL: %s:%d: %s (errno=%d)\n", \
				__FILE__, __LINE__, #condition, errno); \
			exit(EXIT_FAILURE);                             \
		}                                                       \
	} while (0)

struct hook_stats {
	uint64_t hook_id;
	uint32_t phase;
	uint32_t reserved;
	uint64_t invocations;
	uint64_t skipped;
	uint64_t traps;
};

static uint64_t getpid_hook;
static uint64_t read_hook;
static atomic_int worker_failed;
static atomic_int worker_started;
static atomic_int worker_stop;
static atomic_uint worker_calls;
static atomic_int blocked_read_start;
static atomic_int blocked_read_failed;

static long rsm(unsigned int command, unsigned long argument1,
		unsigned long argument2)
{
	return syscall(SYS_RSM, command, argument1, argument2);
}

static struct hook_stats hook_stats(uint64_t hook_id, uint32_t phase)
{
	struct hook_stats stats = { .hook_id = hook_id, .phase = phase };
	CHECK(rsm(RSM_READ_HOOK_STATS, (uintptr_t)&stats, 0) == 0);
	return stats;
}

static uint64_t program_counter(void)
{
	uint64_t stats = 0;
	CHECK(rsm(RSM_READ_STATS, (uintptr_t)&stats, 0) == 0);
	return stats;
}

// Returns how many events a phase recorded between two snapshots.
static uint64_t delta(struct hook_stats before, struct hook_stats after)
{
	return after.invocations - before.invocations;
}

// Replaces the module's byte log with an empty one, so a check can compare the
// events it caused against the whole log instead of a suffix of it. Any write
// clears and the content is ignored, which is why the byte count is not asserted:
// the file reports the clear through what it then contains.
static void clear_log(void)
{
	int log = open("/proc/rsm/log", O_WRONLY);
	CHECK(log >= 0);
	char byte = '\n';
	CHECK(write(log, &byte, 1) >= 0);
	CHECK(close(log) == 0);
	char probe;
	log = open("/proc/rsm/log", O_RDONLY);
	CHECK(log >= 0);
	CHECK(read(log, &probe, 1) == 0);
	CHECK(close(log) == 0);
}

// Checks that the log holds exactly `count` repetitions of an entry-then-return
// event and nothing else. Each logged byte is followed by a newline, because the
// logging capability terminates every call it serves; so one event is two bytes and
// one call is four of them.
static void check_log_pairs(char entry, char ret, int count)
{
	char log[4096];
	int fd = open("/proc/rsm/log", O_RDONLY);
	CHECK(fd >= 0);
	ssize_t length = read(fd, log, sizeof(log));
	CHECK(length >= 0 && close(fd) == 0);
	if (length != (ssize_t)count * 4) {
		fprintf(stderr, "FAIL: %zd bytes logged, %d expected: ", length,
			count * 4);
		for (ssize_t index = 0; index < length && index < 80; index++) {
			char byte = log[index];
			fputc(byte >= 0x20 && byte < 0x7f ? byte : '.',
			      stderr);
		}
		fputc('\n', stderr);
		exit(EXIT_FAILURE);
	}
	for (int index = 0; index < count; index++) {
		CHECK(log[index * 4] == entry);
		CHECK(log[index * 4 + 1] == '\n');
		CHECK(log[index * 4 + 2] == ret);
		CHECK(log[index * 4 + 3] == '\n');
	}
}

// Returns whether the log has the byte sequence its caller expects, so a check
// that only cares about one phase can still be explicit about the letters.
static void check_log_filled(char letter, int count)
{
	char log[4096];
	int fd = open("/proc/rsm/log", O_RDONLY);
	CHECK(fd >= 0);
	ssize_t length = read(fd, log, sizeof(log));
	CHECK(length >= 0 && close(fd) == 0);
	if (length != (ssize_t)count * 2) {
		fprintf(stderr, "FAIL: %zd bytes logged, %d expected\n", length,
			count * 2);
		exit(EXIT_FAILURE);
	}
	for (int index = 0; index < count; index++) {
		CHECK(log[index * 2] == letter);
		CHECK(log[index * 2 + 1] == '\n');
	}
}

static void cleanup(void)
{
	if (getpid_hook) {
		rsm(RSM_DETACH_HOOK, getpid_hook, HOOK_ENTRY);
		rsm(RSM_DETACH_HOOK, getpid_hook, HOOK_RETURN);
	}
	if (read_hook) {
		rsm(RSM_DETACH_HOOK, read_hook, HOOK_ENTRY);
		rsm(RSM_DETACH_HOOK, read_hook, HOOK_RETURN);
	}
	rsm(RSM_DETACH, 0, 0);
}

static void discover_hooks(void)
{
	static const char *const prefixes[] = {
		"aster_core::syscall::", "aster_core::fs::",
		"aster_core::net::",	 "aster_core::process::",
		"aster_core::vm::",	 "aster_core::ipc::",
	};
	unsigned int counts[sizeof(prefixes) / sizeof(prefixes[0])] = { 0 };
	FILE *catalog = fopen("/proc/rsm/hooks", "r");
	CHECK(catalog != NULL);
	char *line = NULL;
	size_t capacity = 0;
	size_t total = 0;
	while (getline(&line, &capacity, catalog) >= 0) {
		if (line[0] == '#' || line[0] == '\n')
			continue;
		char *cursor = line;
		char *id_text = strsep(&cursor, "\t");
		char *name = strsep(&cursor, "\t");
		char *entry_fields = strsep(&cursor, "\t");
		CHECK(name != NULL && entry_fields != NULL && cursor != NULL);
		errno = 0;
		char *end = NULL;
		uint64_t id = strtoull(id_text, &end, 16);
		CHECK(errno == 0 && end != id_text && *end == '\0' && id != 0);
		for (size_t index = 0;
		     index < sizeof(counts) / sizeof(counts[0]); index++) {
			if (strncmp(name, prefixes[index],
				    strlen(prefixes[index])) == 0)
				counts[index]++;
		}
		if (strcmp(name, "aster_core::syscall::getpid::sys_getpid") ==
		    0) {
			CHECK(getpid_hook == 0);
			getpid_hook = id;
		}
		if (strcmp(name, "aster_core::syscall::read::sys_read") == 0) {
			CHECK(read_hook == 0);
			read_hook = id;
			CHECK(strstr(entry_fields, "buf_len:usize") != NULL);
		}
		total++;
	}
	CHECK(!ferror(catalog));
	free(line);
	CHECK(fclose(catalog) == 0);
	CHECK(getpid_hook != 0 && read_hook != 0 && total >= 50);
	for (size_t index = 0; index < sizeof(counts) / sizeof(counts[0]);
	     index++) {
		CHECK(counts[index] > 0);
		printf("  %s %u hooks\n", prefixes[index], counts[index]);
	}
	printf("PASS: discovered %zu function hooks across six subsystems\n",
	       total);
}

static void check_management_errors(void)
{
	errno = 0;
	CHECK(rsm(RSM_ATTACH_HOOK, getpid_hook, 2) == -1 && errno == EINVAL);
	errno = 0;
	CHECK(rsm(RSM_ATTACH_HOOK, 0, HOOK_ENTRY) == -1 && errno == ENOENT);
	CHECK(rsm(RSM_ATTACH_HOOK, getpid_hook, HOOK_ENTRY) == 0);
	errno = 0;
	CHECK(rsm(RSM_ATTACH_HOOK, getpid_hook, HOOK_ENTRY) == -1 &&
	      errno == EBUSY);
	CHECK(rsm(RSM_DETACH_HOOK, getpid_hook, HOOK_ENTRY) == 0);
	puts("PASS: invalid phase, unknown hook, and duplicate attachment rejected");
}

static void check_getpid_hooks(void)
{
	CHECK(rsm(RSM_ATTACH_HOOK, getpid_hook, HOOK_ENTRY) == 0);
	CHECK(rsm(RSM_ATTACH_HOOK, getpid_hook, HOOK_RETURN) == 0);
	struct hook_stats entry_before = hook_stats(getpid_hook, HOOK_ENTRY);
	struct hook_stats return_before = hook_stats(getpid_hook, HOOK_RETURN);
	clear_log();
	uint64_t counter_before = program_counter();
	for (int index = 0; index < CONTROLLED_CALLS; index++)
		CHECK(syscall(SYS_getpid) > 0);
	struct hook_stats entry_after = hook_stats(getpid_hook, HOOK_ENTRY);
	struct hook_stats return_after = hook_stats(getpid_hook, HOOK_RETURN);
	uint64_t entry_calls = delta(entry_before, entry_after);
	uint64_t return_calls = delta(return_before, return_after);
	uint64_t module_calls = program_counter() - counter_before;
	uint64_t skipped = entry_after.skipped - entry_before.skipped;
	uint64_t traps = entry_after.traps - entry_before.traps;
	// The numbers are printed together because the interesting failure is a
	// disagreement between them: a declined admission moves `skipped` and leaves
	// the rest at zero, while a module that ran and trapped moves `traps`.
	printf("  getpid: %d calls -> entry %llu, return %llu, module %llu\n",
	       CONTROLLED_CALLS, (unsigned long long)entry_calls,
	       (unsigned long long)return_calls,
	       (unsigned long long)module_calls);
	printf("  getpid: skipped %llu, traps %llu\n",
	       (unsigned long long)skipped, (unsigned long long)traps);
	if (entry_calls != CONTROLLED_CALLS ||
	    return_calls != CONTROLLED_CALLS) {
		// A skipped admission is usually the stack: the hook refuses to run a
		// module whose native claim plus the dispatch reserve does not fit below
		// the current stack pointer, and a release kernel's task stack is smaller
		// than one module's claim.
		fprintf(stderr, "FAIL: %d calls produced %llu + %llu events\n",
			CONTROLLED_CALLS, (unsigned long long)entry_calls,
			(unsigned long long)return_calls);
		fprintf(stderr,
			"if they were skipped, the module's stack claim does "
			"not fit below the current stack; build with "
			"OSTD_TASK_STACK_SIZE_IN_PAGES=64\n");
		exit(EXIT_FAILURE);
	}
	CHECK(entry_after.skipped == entry_before.skipped);
	CHECK(return_after.skipped == return_before.skipped);
	CHECK(entry_after.traps == entry_before.traps);
	CHECK(return_after.traps == return_before.traps);
	// Both phases ran, so the module saw two events per call.
	CHECK(module_calls == 2 * CONTROLLED_CALLS);
	check_log_pairs('E', 'R', CONTROLLED_CALLS);
	CHECK(rsm(RSM_DETACH_HOOK, getpid_hook, HOOK_ENTRY) == 0);
	CHECK(rsm(RSM_DETACH_HOOK, getpid_hook, HOOK_RETURN) == 0);
	entry_before = hook_stats(getpid_hook, HOOK_ENTRY);
	return_before = hook_stats(getpid_hook, HOOK_RETURN);
	clear_log();
	counter_before = program_counter();
	for (int index = 0; index < CONTROLLED_CALLS; index++)
		CHECK(syscall(SYS_getpid) > 0);
	entry_after = hook_stats(getpid_hook, HOOK_ENTRY);
	return_after = hook_stats(getpid_hook, HOOK_RETURN);
	CHECK(entry_after.invocations == entry_before.invocations);
	CHECK(return_after.invocations == return_before.invocations);
	CHECK(program_counter() == counter_before);
	check_log_filled('E', 0);
	puts("PASS: independent entry/return hooks execute RSM and detach stops new calls");
}

static void check_error_return(void)
{
	CHECK(rsm(RSM_ATTACH_HOOK, read_hook, HOOK_ENTRY) == 0);
	CHECK(rsm(RSM_ATTACH_HOOK, read_hook, HOOK_RETURN) == 0);
	struct hook_stats entry_before = hook_stats(read_hook, HOOK_ENTRY);
	struct hook_stats return_before = hook_stats(read_hook, HOOK_RETURN);
	uint64_t counter_before = program_counter();
	char byte;
	for (int index = 0; index < CONTROLLED_CALLS; index++) {
		errno = 0;
		CHECK(syscall(SYS_read, -1, &byte, 1) == -1 && errno == EBADF);
	}
	struct hook_stats entry_after = hook_stats(read_hook, HOOK_ENTRY);
	struct hook_stats return_after = hook_stats(read_hook, HOOK_RETURN);
	CHECK(entry_after.invocations - entry_before.invocations ==
	      CONTROLLED_CALLS);
	CHECK(return_after.invocations - return_before.invocations ==
	      CONTROLLED_CALLS);
	CHECK(entry_after.traps == entry_before.traps);
	CHECK(return_after.traps == return_before.traps);
	CHECK(program_counter() - counter_before == 2 * CONTROLLED_CALLS);
	CHECK(rsm(RSM_DETACH_HOOK, read_hook, HOOK_ENTRY) == 0);
	CHECK(rsm(RSM_DETACH_HOOK, read_hook, HOOK_RETURN) == 0);
	puts("PASS: early error propagation fires normal-return hooks and preserves errno");
}

static void *invoke_getpid(void *unused)
{
	(void)unused;
	atomic_store(&worker_started, 1);
	while (!atomic_load(&worker_stop)) {
		if (syscall(SYS_getpid) <= 0)
			atomic_store(&worker_failed, 1);
		atomic_fetch_add(&worker_calls, 1);
	}
	return NULL;
}

static void check_concurrent_detach(void)
{
	pthread_t worker;
	CHECK(pthread_create(&worker, NULL, invoke_getpid, NULL) == 0);
	while (!atomic_load(&worker_started))
		sched_yield();
	for (int index = 0; index < REATTACH_ROUNDS; index++) {
		CHECK(rsm(RSM_ATTACH_HOOK, getpid_hook, HOOK_RETURN) == 0);
		CHECK(syscall(SYS_getpid) > 0);
		sched_yield();
		CHECK(rsm(RSM_DETACH_HOOK, getpid_hook, HOOK_RETURN) == 0);
	}
	atomic_store(&worker_stop, 1);
	CHECK(pthread_join(worker, NULL) == 0);
	CHECK(atomic_load(&worker_failed) == 0);
	CHECK(atomic_load(&worker_calls) > 0);
	struct hook_stats before = hook_stats(getpid_hook, HOOK_RETURN);
	for (int index = 0; index < CONTROLLED_CALLS; index++)
		CHECK(syscall(SYS_getpid) > 0);
	struct hook_stats after = hook_stats(getpid_hook, HOOK_RETURN);
	CHECK(after.invocations == before.invocations);
	CHECK(after.traps == 0);
	puts("PASS: concurrent calls survive repeated detach and reattach");
}

static void *blocking_read(void *argument)
{
	int fd = *(int *)argument;
	while (!atomic_load(&blocked_read_start))
		sched_yield();
	char byte = 0;
	if (syscall(SYS_read, fd, &byte, 1) != 1 || byte != 'x')
		atomic_store(&blocked_read_failed, 1);
	return NULL;
}

static void check_pending_return_generation(void)
{
	int pipe_fds[2];
	CHECK(pipe(pipe_fds) == 0);
	pthread_t worker;
	CHECK(pthread_create(&worker, NULL, blocking_read, &pipe_fds[0]) == 0);
	CHECK(rsm(RSM_ATTACH_HOOK, read_hook, HOOK_ENTRY) == 0);
	CHECK(rsm(RSM_ATTACH_HOOK, read_hook, HOOK_RETURN) == 0);
	struct hook_stats entry_before = hook_stats(read_hook, HOOK_ENTRY);
	struct hook_stats return_before = hook_stats(read_hook, HOOK_RETURN);
	atomic_store(&blocked_read_start, 1);
	struct hook_stats entry_after;
	int round;
	for (round = 0; round < ENTRY_WAIT_ROUNDS; round++) {
		entry_after = hook_stats(read_hook, HOOK_ENTRY);
		if (entry_after.invocations > entry_before.invocations)
			break;
		sched_yield();
	}
	CHECK(round < ENTRY_WAIT_ROUNDS);
	CHECK(entry_after.invocations == entry_before.invocations + 1);
	// The empty pipe keeps this call pending until after replacement. No
	// timeout or scheduler speed assumption determines which generation ran.
	CHECK(hook_stats(read_hook, HOOK_RETURN).invocations ==
	      return_before.invocations);
	CHECK(rsm(RSM_DETACH_HOOK, read_hook, HOOK_RETURN) == 0);
	CHECK(rsm(RSM_ATTACH_HOOK, read_hook, HOOK_RETURN) == 0);
	CHECK(write(pipe_fds[1], "x", 1) == 1);
	CHECK(pthread_join(worker, NULL) == 0);
	CHECK(atomic_load(&blocked_read_failed) == 0);
	struct hook_stats return_after = hook_stats(read_hook, HOOK_RETURN);
	CHECK(return_after.invocations == return_before.invocations);
	CHECK(return_after.skipped == return_before.skipped + 1);
	CHECK(return_after.traps == return_before.traps);
	errno = 0;
	CHECK(syscall(SYS_read, -1, pipe_fds, 1) == -1 && errno == EBADF);
	CHECK(hook_stats(read_hook, HOOK_RETURN).invocations ==
	      return_before.invocations + 1);
	CHECK(rsm(RSM_DETACH_HOOK, read_hook, HOOK_ENTRY) == 0);
	CHECK(rsm(RSM_DETACH_HOOK, read_hook, HOOK_RETURN) == 0);
	CHECK(close(pipe_fds[0]) == 0);
	CHECK(close(pipe_fds[1]) == 0);
	puts("PASS: blocking function holds no CPU guard and old return cannot retarget replacement");
}

static void check_legacy_attachment(void)
{
	CHECK(rsm(RSM_ATTACH, 0, 0) == 0);
	uint64_t before = program_counter();
	for (int index = 0; index < CONTROLLED_CALLS; index++)
		CHECK(syscall(SYS_getpid, 1) > 0);
	uint64_t after = program_counter();
	CHECK(rsm(RSM_DETACH, 0, 0) == 0);
	CHECK(after - before >= CONTROLLED_CALLS);
	puts("PASS: legacy syscall attachment still executes the loaded module");
}

// Loads the module the hook checks attach. A missing file is a build mistake, not
// a runtime condition: the image is supposed to carry what `make rsm-modules`
// produced, so say which command makes one instead of testing something else.
static void load_module(void)
{
	static char module[64 * 1024];
	int fd = open(MODULE_PATH, O_RDONLY);
	if (fd < 0) {
		perror("open " MODULE_PATH " (run `make rsm-modules`)");
		exit(EXIT_FAILURE);
	}
	ssize_t length = read(fd, module, sizeof(module));
	CHECK(length > 0 && close(fd) == 0);
	CHECK(rsm(RSM_LOAD, (uintptr_t)module, (size_t)length) == 0);
}

int main(void)
{
	CHECK(atexit(cleanup) == 0);
	discover_hooks();
	load_module();
	check_management_errors();
	check_getpid_hooks();
	check_error_return();
	check_concurrent_detach();
	check_pending_return_generation();
	check_legacy_attachment();
	puts("FUNCTION_HOOKS_TEST_PASS");
	return 0;
}
