// SPDX-License-Identifier: MPL-2.0

//! The heap of one loaded module.
//!
//! A module's heap belongs to the module, not to an invocation: a pointer it
//! obtained may still be live after the call that obtained it returns, exactly
//! as a `static` would be. That is why the storage is an object a loaded module
//! owns and every invocation shares — and why it is locked, since two CPUs may
//! be inside the same module at once.
//!
//! The allocator itself is the kernel's (`alloc`), so a module's demand is the
//! kernel's demand. What this module adds is the *record*: every live block with
//! the layout it was requested with. Freeing, writing and reading all go through
//! that record, so a module that states an address it was never given, or a
//! layout that does not match the one it was given, is refused rather than
//! allowed to corrupt the kernel allocator. Dropping the module releases whatever
//! the module did not.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{alloc::Layout, ptr};

use rsm_abi::host::{BoundedHandler, JitHostArgument, JitHostError, JitValue};

use crate::sync::SpinLock;

/// Total bytes one module may hold live at once.
pub const CAPACITY_BYTES: usize = 1024 * 1024;

/// Live blocks one module may hold at once.
pub const MAX_BLOCKS: usize = 128;

/// Native stack charged for one heap call.
const HEAP_STACK_BYTES: usize = 1024;

struct Block {
    size: usize,
    align: usize,
}

struct State {
    blocks: BTreeMap<usize, Block>,
    live_bytes: usize,
}

/// One module's heap. Shared by every invocation of that module.
pub struct JitHeap {
    state: SpinLock<State>,
}

impl Default for JitHeap {
    fn default() -> Self {
        Self::new()
    }
}

impl JitHeap {
    /// Creates an empty heap.
    pub fn new() -> Self {
        Self {
            state: SpinLock::new(State {
                blocks: BTreeMap::new(),
                live_bytes: 0,
            }),
        }
    }

    /// Allocates `size` bytes with `align` alignment, returning the block's address.
    ///
    /// The address is exposed on purpose: it is what the module is handed, and the
    /// only handle it has on the block.
    fn allocate(&self, size: usize, align: usize) -> Option<usize> {
        let layout = Layout::from_size_align(size, align).ok()?;
        if layout.size() == 0 {
            return None;
        }
        let mut state = self.state.lock();
        if state.blocks.len() >= MAX_BLOCKS || state.live_bytes.checked_add(size)? > CAPACITY_BYTES
        {
            return None;
        }
        // SAFETY: the layout has a nonzero size, which is what `alloc` requires; the
        // returned block is either null (handled below) or owned by this heap, which is
        // the only place the layout is remembered for the matching `dealloc`.
        let pointer = unsafe { alloc::alloc::alloc(layout) };
        if pointer.is_null() {
            return None;
        }
        let address = pointer.expose_provenance();
        state.blocks.insert(address, Block { size, align });
        state.live_bytes += size;
        Some(address)
    }

    /// Releases the block at `address`.
    ///
    /// The layout is part of the caller's claim, and a wrong one would corrupt the
    /// allocator: a mismatch is refused and the block stays live.
    fn deallocate(&self, address: usize, size: usize, align: usize) -> bool {
        let mut state = self.state.lock();
        let Some(block) = state.blocks.remove(&address) else {
            return false;
        };
        if block.size != size || block.align != align {
            state.blocks.insert(address, block);
            return false;
        }
        state.live_bytes -= block.size;
        let layout = Layout::from_size_align(block.size, block.align);
        let Ok(layout) = layout else {
            // A layout that cannot be rebuilt cannot have been handed out; keep the
            // record rather than free with a guess.
            state.blocks.insert(address, block);
            return false;
        };
        // SAFETY: this address came from `alloc` with this layout, the record proved it,
        // and removing the record is what makes the block unreachable from here on.
        unsafe { alloc::alloc::dealloc(ptr::with_exposed_provenance_mut(address), layout) };
        true
    }
}

impl Drop for JitHeap {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        for (address, block) in core::mem::take(&mut state.blocks) {
            let Ok(layout) = Layout::from_size_align(block.size, block.align) else {
                continue;
            };
            // SAFETY: the record names a block this heap allocated and never freed, and
            // the heap is going away, so nothing can reach it afterwards.
            unsafe { alloc::alloc::dealloc(ptr::with_exposed_provenance_mut(address), layout) };
        }
        state.live_bytes = 0;
    }
}

/// Builds the allocation capability: `heap_alloc(size, align) -> *mut u8`.
pub fn heap_allocate(heap: Arc<JitHeap>) -> BoundedHandler {
    let handler = move |arguments: &[JitHostArgument<'_>]| -> Result<JitValue, JitHostError> {
        let [
            JitHostArgument::Scalar(JitValue::Usize(size)),
            JitHostArgument::Scalar(JitValue::Usize(align)),
        ] = arguments
        else {
            return Err(JitHostError::BadArgument);
        };
        match heap.allocate(*size, *align) {
            Some(address) => Ok(JitValue::Reference(address)),
            // Exhaustion is the module's to handle, not a kernel fault.
            None => Err(JitHostError::Explicit(1)),
        }
    };

    // SAFETY: the handler takes the heap's lock and calls `alloc`; its frames are a
    // lookup and an allocator call, bounded by `HEAP_STACK_BYTES`.
    unsafe { BoundedHandler::new(HEAP_STACK_BYTES, handler) }
}

/// Builds the deallocation capability: `heap_dealloc(ptr, size, align)`.
pub fn heap_deallocate(heap: Arc<JitHeap>) -> BoundedHandler {
    let handler = move |arguments: &[JitHostArgument<'_>]| -> Result<JitValue, JitHostError> {
        let [
            JitHostArgument::Pointer(address),
            JitHostArgument::Scalar(JitValue::Usize(size)),
            JitHostArgument::Scalar(JitValue::Usize(align)),
        ] = arguments
        else {
            return Err(JitHostError::BadArgument);
        };
        if heap.deallocate(*address as usize, *size, *align) {
            Ok(JitValue::Unit)
        } else {
            Err(JitHostError::Explicit(1))
        }
    };

    // SAFETY: as `heap_allocate` — a record lookup and one allocator call.
    unsafe { BoundedHandler::new(HEAP_STACK_BYTES, handler) }
}
