// SPDX-License-Identifier: MPL-2.0

//! An alternate supervisor stack for work that needs more room than a task stack.
//!
//! Some kernel work needs far more stack than a task can afford to reserve
//! permanently — compiling machine code, for one. Measuring that work and
//! enlarging every task stack to fit would pay for the worst case on every
//! thread; instead the work runs on a stack sized for it, and the task keeps the
//! small stack it was created with.
//!
//! [`with_alt_stack`] switches the processor stack for the duration of one call.
//! Nothing unwinds across the switch: panics inside the call are caught *on* the
//! alternate stack and reported as [`AltStackPanic`], so the frame that restored
//! the stack pointer always runs.

use core::mem::MaybeUninit;

use crate::{
    Error,
    cpu::{AtomicCpuSet, CpuSet},
    mm::{
        CachePolicy, FrameAllocOptions, PAGE_SIZE, PageFlags, PageProperty, PrivilegedPageFlags,
        kspace::kvirt_area::KVirtArea,
        tlb::{TlbFlushOp, TlbFlusher},
    },
    task::disable_preempt,
};

/// Stack space [`with_alt_stack`] callers should request when they have no
/// measurement of their own.
///
/// Chosen from measurements of the RSM pipeline — decode, verify, compile, call —
/// on five modules spanning 519 bytes to 158 KiB and 1 to 20 functions. The deepest
/// use was 379 KiB, by a module whose types carry lifetime bounds and therefore
/// deep region proofs; the cost does not track input size or function count, so
/// the corpus bounds the *shape* dimension poorly and this keeps room for it.
pub const DEFAULT_ALT_STACK_BYTES: usize = 1024 * 1024;

/// The byte [`AltStack::paint`] writes, chosen so a valid stack slot is unlikely
/// to equal it.
const PAINT_BYTE: u8 = 0xCD;

/// The closure handed to [`with_alt_stack`] panicked.
///
/// The payload is dropped rather than resumed: a panic here comes from code that
/// was asked to handle a possibly hostile input, and turning it into an error the
/// caller can report is worth more than propagating a payload across a stack
/// switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AltStackPanic;

/// A supervisor stack that kernel work can switch to.
///
/// The usable region is bracketed by guard pages, so an overflow faults instead
/// of silently running into whatever is mapped next.
pub struct AltStack {
    area: KVirtArea,
    /// Usable bytes, a multiple of [`PAGE_SIZE`].
    len: usize,
}

impl AltStack {
    /// Allocates a stack of `bytes` usable bytes, rounded up to a page, with a
    /// guard page above and below.
    pub fn new(bytes: usize) -> Result<Self, Error> {
        let len = bytes
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Error::Overflow)?;
        if len == 0 {
            return Err(Error::InvalidArgs);
        }
        let pages = len / PAGE_SIZE;
        let segment = FrameAllocOptions::new().alloc_segment(pages)?;
        let prop = PageProperty {
            flags: PageFlags::RW,
            cache: CachePolicy::Writeback,
            priv_flags: PrivilegedPageFlags::empty(),
        };
        // Reserve one guard page on each side and map the frames past the lower one.
        let area = KVirtArea::map_frames(len + 2 * PAGE_SIZE, PAGE_SIZE, segment.into_iter(), prop);
        let target_cpus = AtomicCpuSet::new(CpuSet::new_full());
        let mut flusher = TlbFlusher::new(&target_cpus, disable_preempt());
        flusher.issue_tlb_flush(TlbFlushOp::for_range(area.range()));
        flusher.dispatch_tlb_flush();
        flusher.sync_tlb_flush();
        Ok(Self { area, len })
    }

    /// Returns the usable size of the stack in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the stack is empty, which it never is.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Fills the stack with a marker so the used span can be measured afterwards.
    ///
    /// The marker is not a valid stack value, so the lowest byte that changed is
    /// the deepest the stack pointer reached.
    pub fn paint(&mut self) {
        self.as_mut_slice().fill(PAINT_BYTE);
    }

    /// Returns how many bytes the deepest call pushed onto a painted stack.
    ///
    /// Only meaningful after [`Self::paint`] and a call. A stack that was never
    /// painted reports its whole size, because every byte already differs from the
    /// marker; painting first is what makes the answer meaningful.
    pub fn peak_usage(&self) -> usize {
        let painted = self.as_slice();
        let untouched = painted
            .iter()
            .position(|byte| *byte != PAINT_BYTE)
            .unwrap_or(painted.len());
        painted.len() - untouched
    }

    /// Returns the lowest usable byte.
    ///
    /// The frames are mapped one page past the start of the reservation, leaving
    /// that first page as the guard below the stack; reading or writing at
    /// `area.start()` faults.
    fn base(&self) -> usize {
        self.area.start() + PAGE_SIZE
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `base()` is the first mapped byte of this handle's own supervisor
        // mapping and `len` is its length.
        unsafe { core::slice::from_raw_parts(self.base() as *const u8, self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: As above; `&mut self` makes the borrow exclusive.
        unsafe { core::slice::from_raw_parts_mut(self.base() as *mut u8, self.len) }
    }

    /// Returns the address one past the highest usable byte, where a stack starts.
    fn top(&self) -> usize {
        self.base() + self.len
    }
}

/// Runs `f` with the processor stack pointing into `stack`.
///
/// The alternate stack is used only for `f`. A panic inside `f` is caught before
/// the stack is restored, so it is reported as [`AltStackPanic`] instead of
/// unwinding through a frame whose stack has already been replaced.
///
/// Preemption is disabled for the duration: while the stack pointer lives in
/// `stack`, a context switch would save the task's context against the wrong
/// stack.
#[cfg(target_arch = "x86_64")]
pub fn with_alt_stack<T>(stack: &AltStack, f: impl FnOnce() -> T) -> Result<T, AltStackPanic> {
    let _preempt_guard = disable_preempt();

    let mut outcome: MaybeUninit<Result<T, AltStackPanic>> = MaybeUninit::uninit();
    // A raw pointer, so the closure does not take ownership of the slot the
    // caller still reads after the switch.
    let outcome_ptr: *mut MaybeUninit<Result<T, AltStackPanic>> = &mut outcome;
    // `FnOnce` cannot be called through `&mut dyn`, so the closure is moved into
    // an `Option` and taken on the alternate stack; it runs exactly once.
    let mut once = Some(f);
    let mut body = move || {
        let f = once
            .take()
            .expect("the alternate stack runs its closure once");
        let caught = crate::panic::catch_unwind(core::panic::AssertUnwindSafe(f));
        let converted = match caught {
            Ok(value) => Ok(value),
            Err(_) => Err(AltStackPanic),
        };
        // SAFETY: `outcome` lives in the caller's frame, which outlives this call,
        // and it is written exactly once, before the stack is restored.
        unsafe { (*outcome_ptr).as_mut_ptr().write(converted) };
    };
    let mut body_ref: &mut dyn FnMut() = &mut body;
    let body_ptr: *mut u8 = &mut body_ref as *mut &mut dyn FnMut() as *mut u8;

    // SAFETY: `top` is the highest usable address of a mapping that is writable
    // for `stack.len()` bytes below it, 16-byte aligned so the `call` leaves the
    // stack in the state the SysV ABI requires at function entry. The trampoline
    // only reads the closure reference this frame keeps alive, and the block
    // restores `rsp` whatever the call does, because nothing unwinds out of it.
    unsafe {
        // `r12` carries the caller's stack pointer across the call: the SysV ABI
        // makes it callee-saved, so the trampoline cannot clobber it, and the
        // `lateout` tells the compiler this block changes it anyway.
        core::arch::asm!(
            "mov r12, rsp",
            "mov rsp, {top}",
            "call {trampoline}",
            "mov rsp, r12",
            top = in(reg) stack.top() & !0xf,
            trampoline = in(reg) trampoline,
            in("rdi") body_ptr,
            lateout("r12") _,
            clobber_abi("C"),
        );
    }

    // SAFETY: the block above ran the trampoline to completion, which wrote the
    // single value this frame is now reading.
    unsafe { outcome.assume_init() }
}

/// Calls the closure the switch was given.
///
/// # Safety
///
/// `ptr` must point to a live `&mut dyn FnMut()`.
extern "C" fn trampoline(ptr: *mut u8) {
    // SAFETY: the caller passes a pointer to a `&mut dyn FnMut()` that outlives
    // the call.
    let body = unsafe { &mut *(ptr as *mut &mut dyn FnMut()) };
    body();
}

/// Runs `f` on the caller's stack.
///
/// Architectures without a switch implementation keep working, at the cost of the
/// isolation this module exists to provide.
#[cfg(not(target_arch = "x86_64"))]
pub fn with_alt_stack<T>(stack: &AltStack, f: impl FnOnce() -> T) -> Result<T, AltStackPanic> {
    let _ = stack;
    match crate::panic::catch_unwind(core::panic::AssertUnwindSafe(f)) {
        Ok(value) => Ok(value),
        Err(_) => Err(AltStackPanic),
    }
}
