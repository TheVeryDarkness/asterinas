# RSM Function Hooks (Research Prototype)

[中文：实现、使用与取舍](rsm-function-hooks-zh.md)

The optional `rsm-hooks` feature generates function-entry and normal-return hooks
for the RSM research prototype.
Build the kernel once with instrumentation,
then discover and attach observers at runtime without rebuilding it.
This is an Asterinas extension, not the Linux `bpf` ABI.

What a hook runs is an RSM **module**: a `.rsm` file that the kernel decodes,
verifies, links against its own helper table and compiles at load time. There is no
second program format and nothing is verified offline; `SYS_RSM LOAD` accepts only
modules, and the same module can also be attached to the system-call entry.

A module whose entry calls a host helper declares about 33 KiB of native stack (the
engine's trampoline allowance plus its own frame), and the hook adds a 16 KiB
dispatch reserve before it admits a call. A release kernel's task stack is 32 KiB,
so there every admission is skipped; build with a larger stack
(`OSTD_TASK_STACK_SIZE_IN_PAGES=64`) or use a debug build to run callbacks.

## Build and discover

Run development commands in the Asterinas development container.
Enable instrumentation through the existing feature option:

```sh
make kernel FEATURES=rsm-hooks
```

`kernel/core/rsm-hooks.toml` selects source paths and optional function patterns.
The default selection covers system calls, file systems, networking,
process management, virtual memory, and IPC in `aster-core`.
The generator excludes the RSM management and inspection paths.
It copies sources into Cargo's build directory and inserts ordinary safe Rust;
the source checkout is not rewritten.
Generated code undergoes the usual type checking, borrow checking, and optimization.

The build prints the location of `rsm-hooks-report.json`.
This report describes source candidates before conditional compilation,
including unsupported signatures and omitted payload fields.
The authoritative catalog of hooks in the running kernel is:

```sh
cat /proc/rsm/hooks
```

Each tab-separated row contains a hexadecimal hook ID, a qualified function name,
entry fields, and return fields.
A field is written as `name:type`; `-` means no fields.
The catalog is immutable for the lifetime of the kernel,
so partial reads are unaffected by concurrent attach and detach operations.
IDs are derived from names but are not a cross-build ABI;
rediscover the catalog after rebuilding the kernel.
Ambiguous IDs are rejected when attaching.

## Attach an observer

The existing `SYS_RSM` syscall number is 500.
Commands 0 through 3 retain their existing load, legacy attach, detach,
and statistics behavior.
The function-hook commands are:

| Command | `arg1` | `arg2` | Effect |
| --- | --- | --- | --- |
| 4 (`AttachHook`) | Hook ID | Phase | Attaches the loaded program to a vacant phase |
| 5 (`DetachHook`) | Hook ID | Phase | Detaches the phase |
| 6 (`ReadHookStats`) | Statistics pointer | Unused | Reads cumulative phase statistics |
| 8 (`Unload`) | Unused | Unused | Releases an idle loaded program and its storage |

Commands 4 through 8 keep their numbers; 7 is unassigned. A module has no named
storage: the map capability it used to name is not wired, and a module's own memory
is what its verified code dereferences.

Phase 0 is entry; phase 1 is normal return.
Loading and changing attachments require `CAP_SYS_MODULE`.
Each phase accepts one observer,
and one loaded program may be attached to multiple hooks.
An unknown ID returns `ENOENT`, an invalid phase returns `EINVAL`,
and attaching to an occupied phase returns `EBUSY`.

For example, after loading a module and obtaining `hook_id` from the catalog:

```c
syscall(500, 4, hook_id, 0); /* Observe entry. */
syscall(500, 4, hook_id, 1); /* Observe normal return. */
/* Run the workload. */
syscall(500, 5, hook_id, 0);
syscall(500, 5, hook_id, 1);
```

The module's `main` entry receives seven scalar slots:
`hook_id`, `phase`, `invocation_id`, and four payload values.
The same invocation ID relates entry and return events across task migration.
Unused payload slots are zero.
The catalog describes which payload slots are meaningful for each phase.
Primitive integers up to 64 bits, `bool`, `char`, and selected integer aliases
are copied without exporting object pointers.
Signed values use Rust's conversion to `u64`.
For supported `Result` returns, `is_error` describes the outcome;
a scalar success value is additionally exposed as `ok`, zero on errors.
Opaque objects, borrowed objects, and excess arguments are omitted from the payload
and identified in the source report.
Observers do not change arguments, return values, or syscall results.

The statistics command reads the identity fields and overwrites the counters:

```c
struct rsm_hook_stats {
    uint64_t hook_id;
    uint32_t phase;
    uint32_t reserved; /* Must be zero. */
    uint64_t invocations;
    uint64_t skipped;
    uint64_t traps;
};
```

Counters are cumulative for each hook phase and are not reset on reattachment.
Concurrent reads are approximate; compare deltas around a controlled workload.

## Keep state between hook calls

Every successful load creates a new program instance, and all of its attachments
share that instance. A module keeps state the way any Rust program does: in its own
statics, whose contents outlive an invocation, and in blocks it allocates from the
heap the kernel gives it at load time.

The heap belongs to the module, not to the invocation. A block allocated in one
callback stays allocated until the module frees it or is replaced; the kernel keeps a
live record per block (address and layout), refuses an allocation that would pass
1 MiB in total or 128 live blocks, and releases whatever is left when the module is
dropped. Exhaustion ends that invocation with a trap, which the hook counts under
`traps` and the system-call path reports as a failed observation.

`rsm_apis` declares the allocator in the word ABI: `alloc(size, align)` and
`dealloc(ptr, size, align)`. The driver recognizes those names and lowers the calls
into the heap namespace, whose signature and resource bounds are the engine's rather
than the ordinary API table's, so no numeric id is involved.

A write through the returned pointer is an unsafe site. The verifier makes the
block's ownership a place of its own, so the driver generates the proof from the
statement rules when the extent is constant, and the kernel offers no host-side peek
or poke at the bytes: what they spell is the module's to interpret.

```rust
let block = alloc(4, 4);
unsafe { *(block as *mut u32) = 0xfeed_face; }
let observed = unsafe { *(block as *mut u32) };
dealloc(block, 4, 4);
```

Named word arrays are not available: the map capability is not wired. A module that
wants an array allocates one.

Command 8 (`Unload`) requires `CAP_SYS_MODULE` and returns `EBUSY` while an
attachment, a callback, or a reader still holds a reference. Replacing the loaded
program leaves existing attachments on the old instance; its last reference releases
it, including any blocks the module left allocated. A reload starts with an empty
heap.

## Execution and lifetime contract

Native observer execution is currently supported on x86-64.
An observer runs synchronously only in a normal task context.
Callbacks are skipped in atomic or interrupt contexts,
on attachment-lock contention, or when native stack headroom is insufficient.
The callback disables local interrupts and preemption while executing native code.
Nested instrumented calls therefore skip their observers.
No hook lock or CPU guard is held while the original function body runs.
Only the existing bounded native helpers are available.

Each function invocation records the return attachment's generation.
Detaching suppresses return callbacks that have not yet captured their observer.
Reattaching does not redirect an old function invocation to the replacement program.
A callback that already captured its program may complete after detach;
its reference keeps the executable mapping alive until that callback finishes.
The token held across the original body contains no program ownership or argument borrow.
This matters for functions that return lock guards or otherwise change execution context.

Return events represent normal completion, including early `return` and `?` paths.
Panic, abort, and non-returning execution do not produce a normal-return event.
The generated wrapper runs the body in an immediately invoked closure
with explicitly forwarded parameters and a whole-receiver capture.
Body-local and parameter destructors run before the return observer;
their original destruction order is preserved.
The source report excludes signatures for which this transformation is unsupported,
including explicit borrowed, lifetime-bearing or opaque returns, `const` and `async` functions,
destructors, foreign ABIs, and special caller-tracking functions.
Functions with inner attributes or inherited lint expectations are also excluded
to preserve their source-level checking behavior.
Destructured, attributed, `ref`, and `impl Trait` parameters are also excluded.
Macro-generated functions are not automatically discovered.
Generic instantiations share their definition's descriptor and scalar schema.

The hook runtime and the generated kernel code use safe Rust, and so does the module
adapter: `aster-rsm` forbids `unsafe`, and the only two operations below it live in
OSTD — publishing compiled code, and entering an address that was published.

There is no externally verified artifact path any more. `SYS_RSM LOAD` accepts only
`.rsm` modules, and the kernel is what verifies one: it decodes it, checks it against
the same helper table the emitter uses, links it against the capabilities the kernel
declares, and compiles it inside the alternate stack. What the verifier admits is what
the module may do, and what the table declares is what it can reach; a module that
names a slot the kernel does not provide fails to link and says which slot. Generated
code is published through OSTD's `jit_image` as read-execute code and read-only data
segments, and entering it is refused unless the address lies inside a span this kernel
published. `CAP_SYS_MODULE` remains access control, not a sandbox for untrusted code.

## Validation and measurement

The generator's semantic tests compile and execute the code they generate:

```sh
cargo test --manifest-path tools/rsm-instrument/Cargo.toml
```

The hook path itself is exercised by an in-tree regression test. It loads the module
`make rsm-modules` builds (`rsm-function-hook`), attaches it to both phases of
`sys_getpid`, and checks the event stream the module reported: one letter per phase
into the byte log, one counter increment per event, and the statistics the kernel
keeps per phase. It also covers the management errors, detach, concurrent reattach, a
pending return whose attachment was replaced, and the legacy system-call attachment.

```sh
make rsm-modules
make run_kernel BOOT_PROTOCOL=multiboot AUTO_TEST=regression \
    FEATURES=rsm-hooks CMDLINE="REGRESSION_TEST_DIRS=rsm"
```

`run_test.sh` runs the test only when `/proc/rsm/hooks` is not empty, which is what a
kernel built with `FEATURES=rsm-hooks` has. A release kernel's 32 KiB task stack is
smaller than a module's native claim, so every hook admission is skipped there: use a
debug build, or pass `OSTD_TASK_STACK_SIZE_IN_PAGES=64`, to run the callbacks. The
test says which symptom it saw when an admission was skipped.

The same module can be attached to the system-call entry instead, which is how the
other regression tests measure what an extension costs: `rsm_bench` attaches
`rsm-syscall-bench` at three fanouts, fits `dispatch + k * helper` from the timings,
and reports the residual of the zero-fanout phase as a check on the fit.

Software-emulated QEMU results establish functionality, not paper-quality timing. For
performance measurements, compare the same build profile without instrumentation,
with unattached hooks, and with attached observers, and quote the release numbers:
in a debug kernel the same invocation path costs an order of magnitude more.
