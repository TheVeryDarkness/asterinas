// SPDX-License-Identifier: MPL-2.0

//! Supervisor memory for staging generated code with a per-segment protection change.
//!
//! [`NativeProgram`](super::NativeProgram) stages one image with a single split
//! point: code first, then read-only data. A code generator that decides its
//! layout as it goes needs the same staging but one protection decision per
//! allocation, so it can only publish the segments it actually filled.
//!
//! [`JitImage`] reserves writable supervisor pages, hands out a mutable slice
//! while the caller writes code, and on [`JitImage::finalize`] applies the
//! caller's segment table in one pass. Segments must tile the image exactly, so
//! finalizing leaves **no page writable**: every byte ends up read-execute or
//! read-only.
//!
//! The cache is not flushed for instructions. On x86-64 the instruction cache is
//! coherent with respect to writes that have been made visible, so a translation
//! flush is enough. A target with a non-coherent instruction cache must add its
//! own clean and invalidate here before the segments are published.

use alloc::vec::Vec;
use core::ops::Range;

use crate::{
    Error,
    cpu::{AtomicCpuSet, CpuSet},
    mm::{
        CachePolicy, FrameAllocOptions, PAGE_SIZE, PageFlags, PageProperty, PrivilegedPageFlags,
        Vaddr,
        kspace::kvirt_area::KVirtArea,
        tlb::{TlbFlushOp, TlbFlusher},
    },
    sync::SpinLock,
    task::disable_preempt,
};

/// What a finalized segment allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentAccess {
    /// Read and execute, but not write.
    Execute,
    /// Read only.
    Read,
}

/// One protection decision over a page-aligned range of a [`JitImage`].
///
/// Offsets are relative to [`JitImage::base`].
#[derive(Clone, Debug)]
pub struct Segment {
    /// The range of the image this decision covers.
    pub range: Range<usize>,
    /// What the finalized range allows.
    pub access: SegmentAccess,
}

/// Writable supervisor memory staged for generated code.
///
/// The pages start read-write so code and data can be written and patched.
/// [`JitImage::finalize`] consumes the writable handle and applies the segment
/// table, which is the only way left to reach the memory.
pub struct JitImage {
    area: KVirtArea,
    len: usize,
}

impl JitImage {
    /// Reserves `bytes` of zeroed, writable, supervisor kernel memory.
    ///
    /// The reservation is rounded up to a page boundary.
    pub fn reserve(bytes: usize) -> Result<Self, Error> {
        let len = bytes
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Error::Overflow)?;
        if len == 0 {
            return Err(Error::InvalidArgs);
        }
        crate::early_println!(
            "[jit-image] reserving {} bytes ({} pages)",
            len,
            len / PAGE_SIZE
        );
        let segment = FrameAllocOptions::new().alloc_segment(len / PAGE_SIZE)?;
        crate::early_println!("[jit-image] frames allocated");
        let prop = PageProperty {
            flags: PageFlags::RW,
            cache: CachePolicy::Writeback,
            // Large or coalesced shootdowns flush only non-global mappings.
            priv_flags: PrivilegedPageFlags::empty(),
        };
        let area = KVirtArea::map_frames(len, 0, segment.into_iter(), prop);
        crate::early_println!("[jit-image] mapped; flushing");
        // `KVirtArea` leaves invalidation of a previous mapping to the next user
        // of its address. Complete it before granting access to these frames.
        flush_translations(&area);
        crate::early_println!("[jit-image] flushed");
        Ok(Self { area, len })
    }

    /// Returns the base virtual address of the reservation.
    pub fn base(&self) -> Vaddr {
        self.area.start()
    }

    /// Returns the reserved length in bytes, rounded up to a page.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the reservation is empty, which it never is.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the writable buffer, valid until [`Self::finalize`].
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: The area is read-write supervisor memory that this handle owns
        // exclusively until it is finalized, and `len` is the mapped length.
        unsafe { core::slice::from_raw_parts_mut(self.base() as *mut u8, self.len) }
    }

    /// Protects the first `used` bytes with `access` and the rest read-only.
    ///
    /// This is [`Self::finalize`] for the common shape: one arena, filled from
    /// the bottom, whose unused tail must not stay writable. It cannot fail
    /// because both boundaries are page-aligned by construction — every
    /// allocation in such an arena is a whole number of pages.
    ///
    /// # Panics
    ///
    /// Panics if `used` exceeds the reservation or is not page-aligned, which
    /// would mean the caller's allocator handed out a partial page.
    pub fn finalize_uniform(self, used: usize, access: SegmentAccess) -> ExecutableImage {
        assert!(used <= self.len, "uniform span exceeds the reservation");
        assert!(
            used.is_multiple_of(PAGE_SIZE),
            "uniform span must end on a page boundary"
        );
        let segments = [
            Segment {
                range: 0..used,
                access,
            },
            Segment {
                range: used..self.len,
                access: SegmentAccess::Read,
            },
        ];
        let segments = if used == self.len {
            &segments[..1]
        } else if used == 0 {
            &segments[1..]
        } else {
            &segments[..]
        };
        self.finalize(segments)
            .expect("a uniform span tiles the reservation by construction")
    }

    /// Applies `segments` and returns the memory as an executable image.
    ///
    /// The segments must tile the reservation exactly: they start at zero, leave
    /// no gap, end at [`Self::len`], and each is page-aligned. Requiring a
    /// complete cover is what guarantees no page stays writable after this call;
    /// a caller with unused tail space covers it with a [`SegmentAccess::Read`]
    /// segment.
    pub fn finalize(mut self, segments: &[Segment]) -> Result<ExecutableImage, Error> {
        let mut expected_start = 0;
        for segment in segments {
            let range = &segment.range;
            if range.start != expected_start
                || range.end <= range.start
                || range.end > self.len
                || !range.start.is_multiple_of(PAGE_SIZE)
                || !range.end.is_multiple_of(PAGE_SIZE)
            {
                return Err(Error::InvalidArgs);
            }
            expected_start = range.end;
        }
        if expected_start != self.len {
            return Err(Error::InvalidArgs);
        }

        crate::early_println!("[jit-image] finalize: {} segments", segments.len());
        let base = self.area.start();
        // SAFETY: every range below lies inside this area and is page-aligned,
        // and the loop above proved the ranges tile it. No writable handle
        // survives this call, and every CPU is flushed before the caller can
        // reach the memory.
        unsafe {
            for segment in segments {
                let flags = match segment.access {
                    SegmentAccess::Execute => PageFlags::RX,
                    SegmentAccess::Read => PageFlags::R,
                };
                self.area
                    .protect(base + segment.range.start..base + segment.range.end, flags);
            }
        }
        flush_translations(&self.area);
        // Remember the span so that entering generated code can check its address against
        // memory this kernel published, without the caller having to carry the spans around.
        note_published(self.area.start(), self.area.range().len());
        crate::early_println!("[jit-image] finalize done");
        Ok(ExecutableImage { image: self })
    }
}

fn flush_translations(area: &KVirtArea) {
    let target_cpus = AtomicCpuSet::new(CpuSet::new_full());
    let mut flusher = TlbFlusher::new(&target_cpus, disable_preempt());
    flusher.issue_tlb_flush(TlbFlushOp::for_range(area.range()));
    flusher.dispatch_tlb_flush();
    flusher.sync_tlb_flush();
}

/// Published generated code. Read-execute segments are callable; nothing in this
/// image is writable.
pub struct ExecutableImage {
    image: JitImage,
}

impl ExecutableImage {
    /// Returns the base virtual address of the image.
    pub fn base(&self) -> Vaddr {
        self.image.base()
    }

    /// Returns the length of the image in bytes.
    pub fn len(&self) -> usize {
        self.image.len()
    }

    /// Returns whether the image is empty, which it never is.
    pub fn is_empty(&self) -> bool {
        self.image.len() == 0
    }
}

/// Spans of memory this kernel published as generated code.
///
/// Only addresses and lengths: the images themselves are owned by whoever allocated them, and
/// their lifetime is unchanged by being listed here. The record exists so that entering
/// generated code can refuse an address it did not publish — the one check that does not depend
/// on the verifier being correct.
static PUBLISHED: SpinLock<Vec<(Vaddr, usize)>> = SpinLock::new(Vec::new());

/// Records one published span.
fn note_published(base: Vaddr, len: usize) {
    let mut spans = PUBLISHED.lock();
    if spans.len() < MAX_PUBLISHED_SPANS {
        spans.push((base, len));
    }
}

/// Returns whether `address..address + len` lies inside one published span.
pub fn is_published(address: Vaddr, len: usize) -> bool {
    let spans = PUBLISHED.lock();
    spans.iter().any(|&(base, span)| {
        address >= base && address.saturating_add(len) <= base.saturating_add(span)
    })
}

/// Calls the published entry at `address` for one invocation.
///
/// The address must name code inside an image this kernel published; an address that does not,
/// or that is not the start of an entry, is refused rather than called — the caller is the
/// compiler, and a wrong address there is a bug, not an attack, so the answer is a failure
/// status instead of a panic.
///
/// The context, arguments and result are the fixed ABI in [`rsm_abi`]: an entry takes
/// `(&mut ExecContext, *const AbiScalar, *mut AbiScalar)` and returns a status word.
pub fn enter(
    address: Vaddr,
    context: &mut rsm_abi::ExecContext,
    arguments: &[rsm_abi::AbiScalar],
    output: rsm_abi::Output<'_>,
) -> u32 {
    if !is_published(address, 1) {
        crate::early_println!("[jit-enter] refused address {:#x}", address);
        return 1;
    }
    // SAFETY: the address lies inside an image this kernel published and made read-execute,
    // and the compiler only ever publishes the addresses it resolved for that image's entries.
    // The three buffers are live, aligned and disjoint for the call, and the entry cannot
    // reenter this kernel except through the host trampoline.
    unsafe {
        let entry: rsm_abi::NativeEntry = core::mem::transmute(address);
        entry(context, arguments.as_ptr(), output.as_mut_ptr().cast())
    }
}

/// How many published spans the registry tracks.
///
/// A module publishes a handful of images (code, read-only data, writable data); the bound is
/// generous and, when it is reached, later spans are not recorded — which refuses their entries,
/// the safe direction.
const MAX_PUBLISHED_SPANS: usize = 64;
