// SPDX-License-Identifier: MPL-2.0

//! A module the kernel verified, compiled and can invoke.
//!
//! This is the in-kernel replacement for placing artifact bytes: the input is a
//! `.rsm` module, the kernel decodes it, verifies it against the same helper table
//! the emitter uses ([`standard_host_config`]), links it against the kernel's own
//! capabilities, and compiles it inside the alternate stack. Nothing about the input
//! is trusted except the format.
//!
//! The invocation ABI is the hook ABI the instrumented call sites use:
//! `main(hook, phase, invocation, payload[0..4]) -> u32`, seven words in, one word
//! out. A program that exports other entries can be called through [`Self::call`].

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use ostd::mm::{
    jit_heap::{JitHeap, heap_allocate, heap_deallocate},
    jit_memory::KernelJitMemory,
};
use rsm_core::api::{ApiFuncId, HeapApiFnId, OrdinaryApiFnId, standard_host_config};
use rsm_jit::{
    InvocationLimits, JitCallError, JitEngine, JitHostHelper, JitHostRegistry, JitHostSignature,
    JitHostType, JitLoadError, JitPlatform, JitValue, SharedModule,
};

/// The hook entry's name, which every attachable program exports.
const OBSERVER_ENTRY: &str = "main";

/// Why a module could not be loaded.
#[derive(Debug)]
pub enum ModuleError {
    /// The bytes are not a module this build can decode.
    Decode,
    /// Verification, admission or compilation failed.
    Load(JitLoadError),
    /// A capability the kernel declares could not be registered.
    Link,
    /// The alternate stack the pipeline needs could not be allocated or unwound.
    Stack,
    /// The module exports no `main`, so no hook could call it.
    MissingEntry,
}

/// The kernel's side of what the JIT cannot know by itself.
///
/// `cpu_count` and `cpu_index` are wired, because a thread-local's cells are laid out
/// at compilation and a wrong count silently aliases two CPUs' state. The two that
/// matter for safety are still defaulted: `stack_floor` is `None`, which disables the
/// JIT's own headroom check (the caller's alternate stack and this module's
/// `native_stack_bytes` bound are what apply instead), and `isa_features` stays
/// baseline, which is safe but leaves the vector paths unused. Both need wiring to
/// OSTD before this path admits untrusted modules.
pub struct KernelPlatform;

impl JitPlatform for KernelPlatform {
    fn enter(
        &self,
        entry: rsm_jit::CodeEntry,
        context: &mut rsm_abi::ExecContext,
        arguments: &[rsm_abi::AbiScalar],
        output: rsm_abi::Output<'_>,
    ) -> u32 {
        // The address is checked against memory this kernel published: an address that is not
        // inside a published image is refused rather than called.
        ostd::mm::jit_image::enter(entry.address(), context, arguments, output)
    }

    fn cpu_count(&self) -> usize {
        // One cell per CPU, decided once: a cell's offset is baked into the code, so a
        // CPU that appears later has no cell and its invocations are refused.
        ostd::cpu::num_cpus()
    }

    fn cpu_index(&self) -> usize {
        // The invocation holds `disable_preempt`, so the task cannot migrate under
        // this read; `current_racy` is the read that does not require a guard.
        let raw: u32 = ostd::cpu::CpuId::current_racy().into();
        raw as usize
    }

    fn memory_provider(&self) -> Option<alloc::boxed::Box<dyn rsm_jit::JITMemoryProvider + Send>> {
        // Without this Cranelift has nothing to allocate code from, and refuses to
        // compile. The provider keeps generated pages write-then-execute and owns them
        // until the module is dropped.
        Some(alloc::boxed::Box::new(KernelJitMemory::new()))
    }
}

/// A loaded module and the kernel capabilities it links against.
pub struct KernelModule {
    shared: Arc<SharedModule>,
    /// The counter the helper table exposes to a module (ordinary API 0).
    ///
    /// It lives here rather than only inside the registry's closure so the kernel can
    /// report how often a program read it. Ordinary API 1 is the clock, not a counter, so
    /// its value lives in OSTD beside the reading that produces it.
    calls32: Arc<AtomicU32>,
}

impl KernelModule {
    /// Decodes, verifies and compiles `bytes`.
    ///
    /// The whole pipeline runs on an alternate stack: decoding and verification recurse
    /// over shapes the module chooses, and a module merely larger than the last one is
    /// enough to exhaust a task stack.
    pub fn load(bytes: &[u8]) -> Result<Self, ModuleError> {
        let module = rsm_core::codec::decode_module(bytes).map_err(|_| ModuleError::Decode)?;
        let config = standard_host_config();
        let calls32 = Arc::new(AtomicU32::new(0));
        let registry = kernel_registry(&config, Arc::clone(&calls32))?;

        let mut stack = ostd::task::AltStack::new(ostd::task::DEFAULT_ALT_STACK_BYTES)
            .map_err(|_| ModuleError::Stack)?;
        stack.paint();
        let shared = ostd::task::with_alt_stack(&stack, move || {
            JitEngine::new_with(Arc::new(KernelPlatform))
                .with_config(config)
                .with_host(Arc::new(registry))
                .compile(module)
        })
        .map_err(|_| ModuleError::Stack)?
        .map_err(ModuleError::Load)?;

        if shared.resources(OBSERVER_ENTRY).is_none() {
            return Err(ModuleError::MissingEntry);
        }
        Ok(Self {
            shared: Arc::new(shared),
            calls32,
        })
    }

    /// Invokes the entry with a system-call event: the number, then its arguments.
    ///
    /// An observer declares how much of the event it wants — the number alone, the
    /// number and the first argument, and so on — and the engine checks the argument
    /// list against that declaration exactly. So the event is trimmed to the arity the
    /// entry states rather than padded to a fixed one; an entry that wants more than a
    /// system call carries is refused, which is the honest answer for one written
    /// against a different boundary.
    ///
    /// Returns the entry's status, or a nonzero value when it trapped or the call was
    /// refused: the observation path reports failures, it does not retry them.
    pub fn observe_syscall(&self, number: u64, arguments: &[u64; 6]) -> u32 {
        let declared = self.shared.parameter_count(OBSERVER_ENTRY).unwrap_or(0);
        let mut event = [0u64; 7];
        event[0] = number;
        event[1..].copy_from_slice(arguments);
        if declared == 0 || declared > event.len() {
            return 1;
        }
        // A stack array: this runs once per observed system call, and an allocation
        // here would be charged to every call the kernel makes.
        let mut words = [JitValue::U64(0); 7];
        for (slot, word) in words.iter_mut().zip(event[..declared].iter()) {
            *slot = JitValue::U64(*word);
        }

        let bound = self.native_stack_bytes().unwrap_or(0).max(1);
        match self.call(OBSERVER_ENTRY, &words[..declared], bound) {
            Ok(JitValue::U32(status)) => status,
            Ok(_) | Err(_) => 1,
        }
    }

    /// Invokes the hook entry with one event.
    ///
    /// `max_native_stack_bytes` is the headroom the caller measured for this invocation;
    /// the engine refuses the call when the entry's own peak exceeds it. Returns the
    /// entry's status: zero for a completed invocation, non-zero when the module trapped
    /// or the call was refused.
    pub fn observe(
        &self,
        hook: u64,
        phase: u64,
        invocation: u64,
        payload: [u64; 4],
        max_native_stack_bytes: usize,
    ) -> u32 {
        let arguments = [
            JitValue::U64(hook),
            JitValue::U64(phase),
            JitValue::U64(invocation),
            JitValue::U64(payload[0]),
            JitValue::U64(payload[1]),
            JitValue::U64(payload[2]),
            JitValue::U64(payload[3]),
        ];
        match self.call(OBSERVER_ENTRY, &arguments, max_native_stack_bytes) {
            Ok(JitValue::U32(status)) => status,
            // A result of another type means the module's `main` is not the hook entry;
            // the verifier cannot see that signature, so this is where it surfaces.
            // Report a trap rather than pretending the invocation succeeded.
            Ok(_) | Err(_) => 1,
        }
    }

    /// Calls a named entry with exact argument types.
    pub fn call(
        &self,
        entry: &str,
        arguments: &[JitValue],
        max_native_stack_bytes: usize,
    ) -> Result<JitValue, JitCallError> {
        self.shared
            .call(
                entry,
                arguments,
                InvocationLimits {
                    max_native_stack_bytes,
                    fuel: None,
                },
            )
            .map(|report| report.value)
    }

    /// Returns the hook entry's native stack peak, which bounds one invocation.
    pub fn native_stack_bytes(&self) -> Option<usize> {
        self.shared
            .resources(OBSERVER_ENTRY)
            .map(|resources| resources.native_peak_bytes)
    }

    /// Returns how often the module has read its `u32` counter (ordinary API 0).
    pub fn calls32(&self) -> u32 {
        self.calls32.load(Ordering::Relaxed)
    }
}

impl crate::hooks::Observer for KernelModule {
    fn native_stack_bytes(&self) -> usize {
        KernelModule::native_stack_bytes(self).unwrap_or(0)
    }

    fn observe(&self, hook: u64, args: &[u64; 6]) -> u32 {
        let [phase, invocation, first, second, third, fourth] = *args;
        // A hook event is the same seven words the entry declares, so the payload
        // is passed through unchanged. The headroom the hook checked is the kernel
        // stack's; what it hands the engine is this entry's own peak, which the
        // hook already added its dispatch reserve to.
        let bound = KernelModule::native_stack_bytes(self).unwrap_or(0).max(1);
        KernelModule::observe(
            self,
            hook,
            phase,
            invocation,
            [first, second, third, fourth],
            bound,
        )
    }
}

/// Builds the registry of capabilities a loaded module may call.
///
/// The *signatures* come from [`standard_host_config`], the same table the emitter and
/// the verifier use; this function decides only what the kernel answers. Three slots are
/// wired — the counter, the clock and the byte log. The record, map and heap slots need
/// capabilities that are still being ported, and a module that calls one of them fails to
/// link naming the slot instead of reaching a stub.
fn kernel_registry(
    config: &rsm_core::machine::MachineConfig,
    calls32: Arc<AtomicU32>,
) -> Result<JitHostRegistry, ModuleError> {
    let mut registry = JitHostRegistry::new();
    registry.set_config(config.clone());
    // The clock and the log are implemented in OSTD (`ostd::mm::jit_host`), together
    // with the native stack each is allowed: the framework is what knows how a native
    // handler runs. The *signatures* stay this table's decision, so the two halves meet
    // here, and a handler that does not match the catalog is refused by
    // `register_api` instead of at the module's call site.
    let log_text = JitHostHelper::from_abi(
        JitHostSignature::new(alloc::vec![JitHostType::Text], JitHostType::Unit)
            .map_err(|_| ModuleError::Link)?,
        ostd::mm::jit_host::log_text(),
    )
    .map_err(|_| ModuleError::Link)?;
    let log = JitHostHelper::from_abi(
        JitHostSignature::new(
            alloc::vec![JitHostType::Pointer, JitHostType::Usize],
            JitHostType::Unit,
        )
        .map_err(|_| ModuleError::Link)?,
        ostd::mm::jit_host::log_bytes(),
    )
    .map_err(|_| ModuleError::Link)?;
    let clock = JitHostHelper::from_abi(
        JitHostSignature::new(alloc::vec![], JitHostType::U64).map_err(|_| ModuleError::Link)?,
        ostd::mm::jit_host::time_ns(),
    )
    .map_err(|_| ModuleError::Link)?;

    // The heap belongs to the module, not to an invocation: a block stays live across
    // calls, so the object is created once here and every heap capability shares it.
    let heap = Arc::new(JitHeap::new());
    for (operation, handler) in [
        (HeapApiFnId::Alloc, heap_allocate(Arc::clone(&heap))),
        (HeapApiFnId::Dealloc, heap_deallocate(Arc::clone(&heap))),
    ] {
        // The calling convention is the engine's fact, not this table's: an allocator
        // returns a pointer, which the public constructor refuses, so the signature has
        // to come from the engine that defines the operation.
        let helper = JitHostHelper::from_abi(rsm_jit::heap_operation_signature(operation), handler)
            .map_err(|_| ModuleError::Link)?;
        registry
            .register_heap_helper(operation, helper)
            .map_err(|_| ModuleError::Link)?;
    }

    // The module reaches the bytes of a block through its own verified code, not through
    // this table: an allocator hands back a `*mut u8`, and turning that into a reference is
    // the module's claim to make (a proven `deref_raw`). A host-side peek and poke would
    // have to trust that the bytes still spell the type the module last put there, which
    // neither side can know here.

    for (id, helper) in [
        (0, JitHostHelper::CounterU32(calls32)),
        (1, clock),
        (2, log_text),
        (3, log),
    ] {
        registry
            .register_api(ApiFuncId::Ordinary(OrdinaryApiFnId(id)), helper)
            .map_err(|_| ModuleError::Link)?;
    }
    Ok(registry)
}
