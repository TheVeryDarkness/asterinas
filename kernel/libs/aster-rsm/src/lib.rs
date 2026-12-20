// SPDX-License-Identifier: MPL-2.0

//! RSM in the kernel: the modules this kernel verifies, compiles and invokes.
//!
//! A module arrives as `.rsm` bytes and nothing about it is trusted except the
//! format. [`KernelModule`] decodes it, verifies it against the same host table the
//! emitter uses, links it against the capabilities the kernel declares, and
//! compiles it — all here, at load time.
//!
//! The compiled code is reached two ways. The system-call entry invokes the module
//! once per observed call ([`KernelModule::observe_syscall`]); [`hooks`] is the
//! other, where an instrumented kernel function hands its event to whatever program
//! is attached to it.
//!
//! # Trust boundary
//!
//! The verifier decides what a module may do, and the helper table decided what it
//! can reach before it ran. OSTD is what publishes the compiled code and refuses to
//! enter an address it did not publish, which is the one check that does not depend
//! on the verifier being right.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod hooks;
#[cfg(feature = "ostd")]
pub mod module;

#[cfg(feature = "ostd")]
pub use module::{KernelModule, KernelPlatform, ModuleError};
