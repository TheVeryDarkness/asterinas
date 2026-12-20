// SPDX-License-Identifier: MPL-2.0

//! The host table a compiled module calls into.
//!
//! A module reaches the kernel only through the ordinary-API slots its machine
//! configuration declares, each of which the kernel fills with a capability of
//! its own choosing. What a capability *is* is the kernel's decision; the
//! capability's *native contract* is not, which is why the pieces that must
//! assert it live here: a handler runs on a native stack, and the amount it may
//! use is a claim only this crate is in a position to make.
//!
//! The split with `aster-rsm` is therefore deliberate. This module owns the
//! implementation of the logging capability and the ring it appends to; the
//! kernel decides which slots exist and with what signature. Nothing here knows
//! what an RSM module is beyond the ABI types `rsm-abi` hands out.

use core::{
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use rsm_abi::host::{BoundedHandler, JitHostArgument, JitHostError, JitValue};

use crate::{mm::KERNEL_VADDR_RANGE, sync::SpinLock};

/// Maximum number of bytes a single logging call may append.
///
/// The bound exists so one call cannot fill the ring and evict everything else,
/// and so the copy into the ring has a size the handler's own budget covers.
pub const MAX_MESSAGE_BYTES: usize = 1024;

/// Capacity of the message ring in bytes.
pub const LOG_CAPACITY_BYTES: usize = 4096;

/// Native stack charged for one logging call, including the frames spent inside
/// [`LogRing::append`].
const LOG_STACK_BYTES: usize = 1024;

/// Native stack charged for one clock reading.
const TIME_STACK_BYTES: usize = 512;

/// A fixed-capacity byte ring that records messages from verified programs.
///
/// New bytes are appended after the newest existing byte; when the ring is full,
/// the oldest bytes are overwritten. Appending never allocates and cannot panic,
/// which is what lets it run on the system-call path.
struct LogRing {
    bytes: [u8; LOG_CAPACITY_BYTES],
    /// Index of the oldest byte.
    head: usize,
    /// Number of valid bytes.
    len: usize,
}

impl LogRing {
    /// Creates an empty ring.
    const fn new() -> Self {
        Self {
            bytes: [0; LOG_CAPACITY_BYTES],
            head: 0,
            len: 0,
        }
    }

    /// Appends `bytes`, dropping the oldest bytes when the ring is full.
    fn append(&mut self, bytes: &[u8]) {
        let capacity = self.bytes.len();
        if bytes.len() >= capacity {
            // The message alone overflows the ring; keep only its newest tail.
            let newest = &bytes[bytes.len() - capacity..];
            self.bytes.copy_from_slice(newest);
            self.head = 0;
            self.len = capacity;
            return;
        }

        // Drop the oldest bytes to make room when the free space is insufficient.
        let free = capacity - self.len;
        if bytes.len() > free {
            let dropped = bytes.len() - free;
            self.head = (self.head + dropped) % capacity;
            self.len -= dropped;
        }

        let tail = (self.head + self.len) % capacity;
        let first_len = (capacity - tail).min(bytes.len());
        self.bytes[tail..tail + first_len].copy_from_slice(&bytes[..first_len]);
        let second_len = bytes.len() - first_len;
        if second_len > 0 {
            self.bytes[..second_len].copy_from_slice(&bytes[first_len..]);
        }
        self.len += bytes.len();
    }

    /// Copies the buffered bytes, oldest first, into `dest`.
    ///
    /// Returns the number of bytes copied.
    fn copy_out(&self, dest: &mut [u8]) -> usize {
        let count = self.len.min(dest.len());
        let first_len = (self.bytes.len() - self.head).min(count);
        dest[..first_len].copy_from_slice(&self.bytes[self.head..self.head + first_len]);
        let second_len = count - first_len;
        if second_len > 0 {
            dest[first_len..count].copy_from_slice(&self.bytes[..second_len]);
        }
        count
    }

    /// Resets the ring to empty.
    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

/// The sole ring buffer, shared by the capability and `/proc/rsm/log`.
static LOG: SpinLock<LogRing> = SpinLock::new(LogRing::new());

/// Appends `bytes` to the ring buffer, dropping the oldest bytes when full.
pub fn append(bytes: &[u8]) {
    LOG.lock().append(bytes);
}

/// Copies the buffered bytes, oldest first, into `dest`.
///
/// Returns the number of bytes copied.
pub fn snapshot(dest: &mut [u8]) -> usize {
    LOG.lock().copy_out(dest)
}

/// Resets the ring buffer to empty.
pub fn clear() {
    LOG.lock().clear();
}

/// Appends the module bytes a capability was handed to the ring.
///
/// The verifier's borrow discipline is what says the bytes are live; the check here
/// refuses a range that is not kernel memory at all, so a wild address cannot make the
/// kernel read inside some other address space, and the length is capped before the
/// range is formed so the bound applies to what the ring must accept rather than to
/// what the module asked for. Each call appends one line.
fn append_module_bytes(address: *const u8, requested: usize) -> Result<(), JitHostError> {
    let length = requested.min(MAX_MESSAGE_BYTES);
    if length == 0 {
        return Ok(());
    }
    let start = address as usize;
    let Some(end) = start.checked_add(length) else {
        return Err(JitHostError::BadArgument);
    };
    if !KERNEL_VADDR_RANGE.contains(&start) || !KERNEL_VADDR_RANGE.contains(&(end - 1)) {
        return Err(JitHostError::BadArgument);
    }

    // SAFETY: the verifier's borrow discipline says the pointer names `length` live
    // bytes, and the range was just checked to lie in kernel memory. The bytes are only
    // read, and only for this call.
    let bytes = unsafe { slice::from_raw_parts(address, length) };
    append(bytes);
    append(b"\n");
    Ok(())
}

/// Builds the byte-logging capability: `rsm_printk_bytes(ptr, len)` (ordinary API 3).
///
/// The module names its own bytes, so the address is the module's to compute. This is
/// the capability a module uses when what it has is data — digits, a buffer — rather
/// than text it can spell in its own image.
pub fn log_bytes() -> BoundedHandler {
    let handler = |arguments: &[JitHostArgument<'_>]| -> Result<JitValue, JitHostError> {
        let [
            JitHostArgument::Pointer(address),
            JitHostArgument::Scalar(JitValue::Usize(requested)),
        ] = arguments
        else {
            return Err(JitHostError::BadArgument);
        };

        append_module_bytes(*address, *requested)?;
        Ok(JitValue::Unit)
    };

    // SAFETY: the handler is a leaf whose work is bounded by `LOG_STACK_BYTES`: it
    // decodes two words, checks one range, and copies into a fixed-capacity ring under a
    // lock. It calls nothing that recurses, does not re-enter generated code, and does
    // not allocate.
    unsafe { BoundedHandler::new(LOG_STACK_BYTES, handler) }
}

/// Builds the text-logging capability: `rsm_printk(&str)` (ordinary API 2).
///
/// The same ring and the same check as [`log_bytes`]; what differs is how the module
/// names the bytes. A `&str` arrives as an address and a byte count, so nothing about
/// it has to be interpreted here.
pub fn log_text() -> BoundedHandler {
    let handler = |arguments: &[JitHostArgument<'_>]| -> Result<JitValue, JitHostError> {
        let [JitHostArgument::Text { address, len_bytes }] = arguments else {
            return Err(JitHostError::BadArgument);
        };

        append_module_bytes(*address, *len_bytes)?;
        Ok(JitValue::Unit)
    };

    // SAFETY: as `log_bytes` — the handler decodes one borrowed pair and appends it,
    // with no recursion, no re-entry and no allocation.
    unsafe { BoundedHandler::new(LOG_STACK_BYTES, handler) }
}

/// Builds the clock capability: `get_kernel_time_ns()` (ordinary API 1).
///
/// The handler takes no arguments and answers the monotonic time since boot in
/// nanoseconds, which is what a module times its own work with. It reads no module
/// memory, so the only contract to state is the stack one.
pub fn time_ns() -> BoundedHandler {
    // SAFETY: the handler reads a static and the time-stamp counter; its frames are a
    // load, a multiply and a shift, well inside `TIME_STACK_BYTES`.
    unsafe {
        BoundedHandler::new(TIME_STACK_BYTES, |_| {
            Ok(JitValue::U64(monotonic_nanoseconds()))
        })
    }
}

/// Returns the monotonic time since boot in nanoseconds.
///
/// On x86-64 the TSC is scaled by a ratio cached on first use, so a reading costs a
/// multiply and a shift instead of a 128-bit division. Other architectures fall back to
/// jiffies, whose resolution is far coarser: timing code that needs sub-millisecond
/// resolution is only meaningful on x86-64.
pub fn monotonic_nanoseconds() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        /// `(1e9 << 32) / tsc_frequency`, computed once.
        static TSC_TO_NANOSECONDS: AtomicU64 = AtomicU64::new(0);

        let cached = TSC_TO_NANOSECONDS.load(Ordering::Relaxed);
        let scale = if cached == 0 {
            let frequency = crate::arch::tsc_freq();
            if frequency == 0 {
                return 0;
            }
            let computed = ((1_000_000_000u128 << 32) / u128::from(frequency)) as u64;
            TSC_TO_NANOSECONDS.store(computed, Ordering::Relaxed);
            computed
        } else {
            cached
        };

        // The product keeps 32 fractional bits of the TSC-to-nanosecond ratio, so the
        // shift is the conversion. It cannot overflow for any TSC value a boot reaches
        // within decades.
        let nanoseconds = (u128::from(crate::arch::read_tsc()) * u128::from(scale)) >> 32;
        u64::try_from(nanoseconds).unwrap_or(u64::MAX)
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        crate::timer::Jiffies::elapsed()
            .as_u64()
            .saturating_mul(1_000_000)
    }
}

#[cfg(ktest)]
mod tests {
    use super::*;
    use crate::prelude::*;

    /// Appending and taking a snapshot round-trips when no wraparound occurs.
    #[ktest]
    fn log_round_trip() {
        let mut ring = LogRing::new();
        let message = b"rsm_printk test";

        ring.append(message);

        let mut out = [0u8; LOG_CAPACITY_BYTES];
        let count = ring.copy_out(&mut out);
        assert_eq!(count, message.len());
        assert_eq!(&out[..count], message);
    }

    /// A full ring overwrites the oldest bytes with the newest.
    #[ktest]
    fn log_overwrites_oldest() {
        let mut ring = LogRing::new();
        ring.append(&[b'a'; LOG_CAPACITY_BYTES]);
        ring.append(b"tail");

        let mut out = [0u8; LOG_CAPACITY_BYTES];
        let count = ring.copy_out(&mut out);
        assert_eq!(count, LOG_CAPACITY_BYTES);
        assert_eq!(
            &out[..LOG_CAPACITY_BYTES - 4],
            &[b'a'; LOG_CAPACITY_BYTES - 4]
        );
        assert_eq!(&out[LOG_CAPACITY_BYTES - 4..], b"tail");
    }
}
