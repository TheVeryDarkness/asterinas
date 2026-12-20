// SPDX-License-Identifier: MPL-2.0

//! RSM kernel extension subsystem.
//!
//! Loads RSM modules — which this kernel decodes, verifies and compiles — manages
//! syscall and function-hook attachments, and exposes what a loaded module reports
//! to userspace.

use core::sync::atomic::{AtomicU64, Ordering};

use aster_rsm::{
    KernelModule, ModuleError,
    hooks::{self, HookError, Phase},
};

use super::SyscallReturn;
use crate::{
    prelude::*,
    process::{UserNamespace, credentials::capabilities::CapSet},
    security::lsm::hooks as lsm_hooks,
};

/// Maximum accepted module size, guarding against oversized user buffers.
///
/// Decoding, verification and compilation all scale with the input, so the bound is
/// what keeps a load from becoming an unbounded amount of work inside the kernel.
const MAX_MODULE_BYTES: usize = 1024 * 1024;

/// The loaded program, replaced by each successful `LOAD`.
static PROGRAM: RwLock<Option<Arc<KernelModule>>> = RwLock::new(None);
/// The program attached to the system-call entry, if any.
static ATTACHED: RwLock<Option<Arc<KernelModule>>> = RwLock::new(None);

/// How long the last successful load took, in nanoseconds.
///
/// A module's decode, verification, linking and compilation now happen inside the
/// kernel, which is the cost this path has that placing pre-built bytes does not.
/// It is paid once per load and never on the per-event path, so it is reported
/// separately instead of being mixed into the invocation statistics.
static LOAD_NANOSECONDS: AtomicU64 = AtomicU64::new(0);

/// Invokes the attached program with the given system-call event.
///
/// Reading the attachment takes a brief lock and clones the program, so the
/// plugin runs without holding any lock and survives a concurrent detach.
pub(crate) fn observe(nr: u64, args: &[u64; 6]) {
    let program = ATTACHED.read().as_ref().cloned();
    if let Some(program) = program {
        // The module's own failures are the module's problem; the observation path
        // reports them and does not retry.
        program.observe_syscall(nr, args);
    }
}

/// Gates the RSM loader behind `CAP_SYS_MODULE`.
///
/// This is a stopgap, not the real trust boundary: a caller that holds the
/// capability can still load arbitrary machine code. It only blocks
/// unprivileged abuse until the RSM verifier runs in-kernel at load time.
fn require_rsm_capability(ctx: &Context) -> Result<()> {
    lsm_hooks::on_capable(lsm_hooks::CapableContext::new(
        UserNamespace::get_init_singleton().as_ref(),
        ctx.posix_thread,
        CapSet::SYS_MODULE,
    ))
}

/// Commands multiplexed through the single `SYS_RSM` syscall.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, TryFromInt)]
enum RsmCmd {
    /// Loads a compiled program from a user buffer.
    Load = 0,
    /// Attaches the loaded program to the system-call entry.
    Attach = 1,
    /// Detaches the currently attached program.
    Detach = 2,
    /// Copies counter and invocation statistics to a user buffer.
    ReadStats = 3,
    /// Attaches the loaded program to a generated function and phase.
    AttachHook = 4,
    /// Detaches a generated function's phase from future invocations.
    DetachHook = 5,
    /// Reads a generated function phase's cumulative statistics.
    ReadHookStats = 6,
    /// Releases the loaded program once attachments and active users have drained.
    Unload = 8,
}

/// Dispatches the multiplexed `SYS_RSM` command.
///
/// `arg1` and `arg2` are interpreted per command: `Load` reads a module of `arg2`
/// bytes from the user buffer `arg1`, `ReadStats` writes to the user buffer `arg1`,
/// and `Attach`/`Detach` ignore both.
pub(super) fn sys_rsm(cmd: u32, arg1: Vaddr, arg2: usize, ctx: &Context) -> Result<SyscallReturn> {
    match RsmCmd::try_from(cmd)? {
        RsmCmd::Load => rsm_load(arg1, arg2, ctx),
        RsmCmd::Attach => rsm_attach(ctx),
        RsmCmd::Detach => rsm_detach(ctx),
        RsmCmd::ReadStats => rsm_read_stats(arg1, ctx),
        RsmCmd::AttachHook => rsm_attach_hook(arg1 as u64, arg2 as u64, ctx),
        RsmCmd::DetachHook => rsm_detach_hook(arg1 as u64, arg2 as u64, ctx),
        RsmCmd::ReadHookStats => rsm_read_hook_stats(arg1, ctx),
        RsmCmd::Unload => rsm_unload(ctx),
    }
}

/// Attaches the loaded program to one generated hook phase.
fn rsm_attach_hook(id: u64, phase: u64, ctx: &Context) -> Result<SyscallReturn> {
    require_rsm_capability(ctx)?;
    let phase = hook_phase(phase)?;
    hooks::find(id).map_err(hook_error)?;
    let program = PROGRAM
        .read()
        .as_ref()
        .cloned()
        .ok_or_else(|| Error::new(Errno::ENOENT))?;
    hooks::attach(id, phase, program as Arc<dyn hooks::Observer>).map_err(hook_error)?;
    Ok(SyscallReturn::Return(0))
}

/// Stops admitting new function invocations to one hook phase.
fn rsm_detach_hook(id: u64, phase: u64, ctx: &Context) -> Result<SyscallReturn> {
    require_rsm_capability(ctx)?;
    let phase = hook_phase(phase)?;
    hooks::detach(id, phase).map_err(hook_error)?;
    Ok(SyscallReturn::Return(0))
}

/// Copies cumulative hook counters without exposing kernel addresses.
fn rsm_read_hook_stats(address: Vaddr, ctx: &Context) -> Result<SyscallReturn> {
    let user_space = ctx.user_space();
    let mut request = user_space
        .reader(address, size_of::<RsmHookStats>())?
        .read_val::<RsmHookStats>()?;
    if request.reserved != 0 {
        return_errno_with_message!(Errno::EINVAL, "reserved hook statistics field is nonzero");
    }
    let phase = hook_phase(u64::from(request.phase))?;
    let stats = hooks::find(request.hook_id)
        .map_err(hook_error)?
        .stats(phase);
    request.invocations = stats.invocations;
    request.skipped = stats.skipped;
    request.traps = stats.traps;
    user_space
        .writer(address, size_of::<RsmHookStats>())?
        .write_val(&request)?;
    Ok(SyscallReturn::Return(0))
}

fn hook_phase(value: u64) -> Result<Phase> {
    Phase::from_raw(value).ok_or_else(|| Error::new(Errno::EINVAL))
}

fn hook_error(error: HookError) -> Error {
    Error::new(match error {
        HookError::NotFound | HookError::NotAttached => Errno::ENOENT,
        HookError::AlreadyAttached => Errno::EBUSY,
        HookError::Ambiguous => Errno::EINVAL,
        HookError::GenerationExhausted => Errno::EOVERFLOW,
    })
}

/// The input identity and output counters for `READ_HOOK_STATS`.
#[repr(C)]
#[derive(Clone, Copy, Pod)]
struct RsmHookStats {
    hook_id: u64,
    phase: u32,
    reserved: u32,
    invocations: u64,
    skipped: u64,
    traps: u64,
}

fn rsm_unload(ctx: &Context) -> Result<SyscallReturn> {
    require_rsm_capability(ctx)?;
    let program = {
        let mut loaded = PROGRAM.write();
        let current = loaded.as_ref().ok_or_else(|| Error::new(Errno::ENOENT))?;
        // Attach and inspection must acquire a reference under this same lock.
        // An attachment or a callback already in progress retains its own Arc.
        if Arc::strong_count(current) != 1 {
            return_errno_with_message!(Errno::EBUSY, "RSM program is in use");
        }
        loaded.take()
    };
    drop(program);
    Ok(SyscallReturn::Return(0))
}

/// Loads a module from a user buffer and stores it as the loaded program.
///
/// Copying the bytes out first is what lets the pipeline run without holding the
/// caller's address space, and the copy is why the size bound applies before
/// anything else happens.
fn rsm_load(user_buf_ptr: Vaddr, user_buf_len: usize, ctx: &Context) -> Result<SyscallReturn> {
    require_rsm_capability(ctx)?;

    if user_buf_len > MAX_MODULE_BYTES {
        return_errno_with_message!(Errno::EINVAL, "module is too large");
    }
    let mut bytes = vec![0u8; user_buf_len];
    let user_space = ctx.user_space();
    let mut reader = user_space.reader(user_buf_ptr, user_buf_len)?;
    reader.read_fallible(&mut VmWriter::from(bytes.as_mut_slice()))?;

    let started = ostd::mm::jit_host::monotonic_nanoseconds();
    let module = KernelModule::load(&bytes).map_err(|error| {
        warn!("failed to load RSM module: {error:?}");
        Error::new(match error {
            ModuleError::Stack => Errno::ENOMEM,
            ModuleError::MissingEntry => Errno::ENOENT,
            _ => Errno::EINVAL,
        })
    })?;
    LOAD_NANOSECONDS.store(
        ostd::mm::jit_host::monotonic_nanoseconds().saturating_sub(started),
        Ordering::Relaxed,
    );

    let previous = PROGRAM.write().replace(Arc::new(module));
    drop(previous);
    Ok(SyscallReturn::Return(0))
}

/// Attaches the loaded program to the system-call entry.
fn rsm_attach(ctx: &Context) -> Result<SyscallReturn> {
    require_rsm_capability(ctx)?;

    let Some(program) = PROGRAM.read().as_ref().cloned() else {
        return_errno_with_message!(Errno::ENOENT, "no loaded program");
    };
    let mut attached = ATTACHED.write();
    if attached.is_some() {
        return_errno_with_message!(Errno::EBUSY, "a program is already attached");
    }
    *attached = Some(program);
    Ok(SyscallReturn::Return(0))
}

/// Detaches the currently attached program without waiting for in-flight calls.
fn rsm_detach(ctx: &Context) -> Result<SyscallReturn> {
    require_rsm_capability(ctx)?;

    let detached = ATTACHED.write().take();
    drop(detached);
    Ok(SyscallReturn::Return(0))
}

/// Copies the counter to the user buffer.
fn rsm_read_stats(user_buf_ptr: Vaddr, ctx: &Context) -> Result<SyscallReturn> {
    let stats = read_stats();
    let user_space = ctx.user_space();
    let mut writer = user_space.writer(user_buf_ptr, size_of::<RsmStats>())?;
    writer.write_val(&stats)?;
    Ok(SyscallReturn::Return(0))
}

/// Returns the current statistics.
///
/// The counter belongs to the loaded program, not to one attachment, so it
/// stays readable after a detach — that is when a run's totals are usually
/// inspected. The attached program is consulted first so the common case does
/// not touch the second lock; both handles are cloned out before the lock guard
/// is dropped.
pub(crate) fn read_stats() -> RsmStats {
    let attached = ATTACHED.read().as_ref().cloned();
    let counter = match attached {
        Some(module) => u64::from(module.calls32()),
        None => PROGRAM
            .read()
            .as_ref()
            .map_or(0, |module| u64::from(module.calls32())),
    };
    RsmStats { counter }
}

/// Returns how long the last successful load took, in nanoseconds.
///
/// The kernel does the decode, the verification, the linking and the compilation
/// itself. That is paid once per load, so it is reported beside the counter — which
/// is a per-event total — rather than mixed into it.
pub(crate) fn load_nanoseconds() -> u64 {
    LOAD_NANOSECONDS.load(Ordering::Relaxed)
}

/// Statistics reported by `READ_STATS` and `/proc/rsm_stats`.
#[repr(C)]
#[derive(Clone, Copy, Pod)]
pub(crate) struct RsmStats {
    pub(crate) counter: u64,
}
