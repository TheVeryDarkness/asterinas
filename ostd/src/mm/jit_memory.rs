// SPDX-License-Identifier: MPL-2.0

//! The supervisor's memory provider for Cranelift's JIT.
//!
//! Cranelift's `no_std` build does not install a memory provider of its own: it
//! leaves allocation to the embedder and panics if none is supplied. This is that
//! supplier for the kernel, built on [`JitImage`](super::jit_image::JitImage).
//!
//! It mirrors the shape Cranelift itself uses when `std` is available — three
//! arenas, one per [`JITMemoryKind`] — so that each image makes a single
//! protection decision rather than a mixed one:
//!
//! | kind | before `finalize` | after |
//! |---|---|---|
//! | [`JITMemoryKind::Executable`] | read-write | read-execute |
//! | [`JITMemoryKind::ReadOnly`] | read-write | read-only |
//! | [`JITMemoryKind::Writable`] | read-write | read-write |
//!
//! The writable arena is the one place a page stays writable past publication,
//! because Cranelift keeps writable data that generated code reads. Everything
//! else is write-then-execute, so no page is ever both writable and executable.
//!
//! Failure is confined to [`Self::allocate`]. [`Self::finalize`] applies a
//! segment table that was already validated as the arena filled, so it has
//! nothing left to reject.

use alloc::vec::Vec;

use cranelift_jit::{
    BranchProtection,
    memory::{AllocError, JITMemoryKind, JITMemoryProvider},
};
use cranelift_module::ModuleResult;

use super::{
    PAGE_SIZE,
    jit_image::{ExecutableImage, JitImage, SegmentAccess},
};

/// Bytes reserved per image before a new one is added.
///
/// A module that outgrows this simply gets another image; the reserve is a size
/// hint, not a limit.
const DEFAULT_RESERVE: usize = 1 << 20;

/// Bump allocator over a sequence of staged images.
struct Arena {
    reserve: usize,
    /// Staged images, oldest first. Earlier images are fully used; the last one
    /// is the one being filled.
    images: Vec<JitImage>,
    /// Bytes used in the last image, always a multiple of [`PAGE_SIZE`].
    used: usize,
}

impl Arena {
    const fn new() -> Self {
        Self {
            reserve: DEFAULT_RESERVE,
            images: Vec::new(),
            used: 0,
        }
    }

    /// Returns an aligned slice of writable memory for one allocation.
    ///
    /// Every allocation starts on a page boundary and occupies whole pages, so
    /// the boundary between a used and an unused part of an image is always a
    /// protection boundary later.
    fn allocate(&mut self, size: usize, align: u64) -> Result<*mut u8, AllocError> {
        let size = size
            .max(1)
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(AllocError)?;
        let align = usize::try_from(align)
            .map_err(|_| AllocError)?
            .max(PAGE_SIZE);

        if let Some(image) = self.images.last() {
            let start = self
                .used
                .checked_next_multiple_of(align)
                .ok_or(AllocError)?;
            if let Some(end) = start.checked_add(size)
                && end <= image.len()
            {
                // SAFETY: `start..end` lies inside the image's writable mapping,
                // and the borrow of `self` ends with this call.
                let ptr = unsafe { (image.base() as *mut u8).add(start) };
                self.used = end;
                return Ok(ptr);
            }
        }

        let reserve = self.reserve.max(size);
        let image = JitImage::reserve(reserve).map_err(|_| AllocError)?;
        let ptr = image.base() as *mut u8;
        self.images.push(image);
        self.used = size;
        Ok(ptr)
    }

    /// Protects every staged image and returns the published ones.
    ///
    /// Unused tail space in the last image becomes read-only, because an image's
    /// segments must tile it and nothing may stay writable after publication.
    fn publish(&mut self, access: SegmentAccess, out: &mut Vec<ExecutableImage>) {
        let mut images = core::mem::take(&mut self.images);
        let last = images.len().saturating_sub(1);
        for (index, image) in images.drain(..).enumerate() {
            // Earlier images were filled to capacity before this one was added.
            let used = if index == last {
                self.used
            } else {
                image.len()
            };
            out.push(image.finalize_uniform(used, access));
        }
        self.used = 0;
    }
}

/// Supplies Cranelift with supervisor memory that follows a write-then-execute
/// policy.
pub struct KernelJitMemory {
    code: Arena,
    readonly: Arena,
    writable: Arena,
    /// Published images. They must outlive every call into the generated code:
    /// dropping one unmaps the code it holds.
    published: Vec<ExecutableImage>,
}

impl KernelJitMemory {
    /// Creates a provider with nothing staged.
    pub fn new() -> Self {
        Self {
            code: Arena::new(),
            readonly: Arena::new(),
            writable: Arena::new(),
            published: Vec::new(),
        }
    }

    /// Returns the number of published images, for diagnostics.
    pub fn published_images(&self) -> usize {
        self.published.len()
    }
}

impl Default for KernelJitMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl JITMemoryProvider for KernelJitMemory {
    fn allocate(
        &mut self,
        size: usize,
        align: u64,
        kind: JITMemoryKind,
    ) -> Result<*mut u8, AllocError> {
        let label = match kind {
            JITMemoryKind::Executable => "exec",
            JITMemoryKind::ReadOnly => "ro",
            JITMemoryKind::Writable => "rw",
        };
        {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
            let nth = ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            if nth < 8 {
                crate::early_println!(
                    "[jit-mem] allocate #{}: {} bytes, align {}, {}",
                    nth,
                    size,
                    align,
                    label
                );
            }
        }
        match kind {
            JITMemoryKind::Executable => self.code.allocate(size, align),
            JITMemoryKind::ReadOnly => self.readonly.allocate(size, align),
            JITMemoryKind::Writable => self.writable.allocate(size, align),
        }
    }

    fn finalize(&mut self, _branch_protection: BranchProtection) -> ModuleResult<()> {
        // The writable arena is deliberately not published: it stays read-write,
        // which is what Cranelift's own `std` provider does with it as well.
        let mut published = core::mem::take(&mut self.published);
        self.code.publish(SegmentAccess::Execute, &mut published);
        self.readonly.publish(SegmentAccess::Read, &mut published);
        self.published = published;
        Ok(())
    }

    unsafe fn free_memory(&mut self) {
        // SAFETY: The caller guarantees that no generated code or data from this
        // provider is reachable. Dropping the published images and the staged
        // arenas unmaps them.
        self.published.clear();
        self.code = Arena::new();
        self.readonly = Arena::new();
        self.writable = Arena::new();
    }
}
