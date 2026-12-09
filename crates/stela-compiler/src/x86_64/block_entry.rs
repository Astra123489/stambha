//! The block ABI's entry for hosts that call native code from Rust: it
//! switches to this PE's paired-frame stack, pushes the continuation every
//! exit reloads RSP to before its `ret` ([`super::chain::EXIT_RETURN`]),
//! and jumps to the code.
//!
//! The frames live on a stack of their own, not the engine's, so an exit
//! that returns to Rust leaves them untouched: the engine's own pushes
//! cannot reach them. A run then either starts with none, at
//! [`crate::GuestState::frame_top`], or resumes at
//! [`crate::GuestState::frame_rsp`] with the frames a previous run of this
//! PE left below the top, so a return in it takes its frame instead of
//! exiting.
//!
//! A state whose `frame_top` is 0 has no frame stack and is entered on the
//! engine's own, as before: the entry then sets `exit_rsp` to its caller's
//! return address and every exit `ret`s straight back to Rust.
use crate::GuestState;

// The frames lie below `exit_rsp`, which is what `paired_call` measures from
// and what a return with no frame compares RSP against. So a resumed run
// starts at `frame_rsp` and leaves `exit_rsp` where it is, rewriting the
// continuation word that slot already holds; only a fresh run pushes one.
#[cfg(target_os = "macos")]
core::arch::global_asm!(
    ".globl _stela_block_enter",
    "_stela_block_enter:",
    "mov r11, [rdi + {frame_top}]",
    "test r11, r11",
    "jz 8f",
    "mov [rdi + {engine_rsp}], rsp",
    "mov r10, [rdi + {frame_rsp}]",
    "test r10, r10",
    "jz 1f",
    "lea r11, [rip + 9f]",
    "mov r10, [rdi + {exit_rsp}]",
    "mov [r10], r11",
    "mov rsp, [rdi + {frame_rsp}]",
    "jmp rcx",
    "1:",
    "mov rsp, [rdi + {frame_top}]",
    "lea r11, [rip + 9f]",
    "push r11",
    "mov [rdi + {exit_rsp}], rsp",
    "jmp rcx",
    "8:",
    "mov [rdi + {exit_rsp}], rsp",
    "jmp rcx",
    "9:",
    "mov rsp, [rdi + {engine_rsp}]",
    "ret",
    engine_rsp = const super::chain::ENGINE_RSP_OFFSET,
    frame_top = const super::chain::FRAME_TOP_OFFSET,
    frame_rsp = const super::chain::FRAME_RSP_OFFSET,
    exit_rsp = const super::chain::EXIT_RSP_OFFSET,
);
#[cfg(not(target_os = "macos"))]
core::arch::global_asm!(
    ".globl stela_block_enter",
    "stela_block_enter:",
    "mov r11, [rdi + {frame_top}]",
    "test r11, r11",
    "jz 8f",
    "mov [rdi + {engine_rsp}], rsp",
    "mov r10, [rdi + {frame_rsp}]",
    "test r10, r10",
    "jz 1f",
    "lea r11, [rip + 9f]",
    "mov r10, [rdi + {exit_rsp}]",
    "mov [r10], r11",
    "mov rsp, [rdi + {frame_rsp}]",
    "jmp rcx",
    "1:",
    "mov rsp, [rdi + {frame_top}]",
    "lea r11, [rip + 9f]",
    "push r11",
    "mov [rdi + {exit_rsp}], rsp",
    "jmp rcx",
    "8:",
    "mov [rdi + {exit_rsp}], rsp",
    "jmp rcx",
    "9:",
    "mov rsp, [rdi + {engine_rsp}]",
    "ret",
    engine_rsp = const super::chain::ENGINE_RSP_OFFSET,
    frame_top = const super::chain::FRAME_TOP_OFFSET,
    frame_rsp = const super::chain::FRAME_RSP_OFFSET,
    exit_rsp = const super::chain::EXIT_RSP_OFFSET,
);

unsafe extern "sysv64" {
    fn stela_block_enter(state: *mut GuestState, first: u64, second: u64, code: u64) -> u128;
}

/// Enter `code` with RDI = `state` and RSI, RDX = `first`, `second`: RAX in
/// the low and RDX in the high half of what it returns.
///
/// The run starts at [`GuestState::frame_rsp`] when it is set, keeping the
/// frames a previous run of this PE left, and at [`GuestState::frame_top`]
/// otherwise, with none. The caller sets `frame_rsp` and
/// [`crate::x86_64::chain::ChainControl::depth`] to match.
///
/// # Safety
/// `code` must be executable code of the block ABI the state and the two
/// arguments satisfy, with every requirement of that ABI upheld by the
/// caller, and `frame_top` must be 0 or name the top of a writable region
/// this PE holds alone.
pub unsafe fn enter(code: *const u8, state: *mut GuestState, first: u64, second: u64) -> u128 {
    // SAFETY: the caller's contract; the entry saves RSP in the state,
    // switches to the frames' stack when there is one, and jumps.
    unsafe { stela_block_enter(state, first, second, code as u64) }
}

/// Enter `code` as [`enter`] does, at [`GuestState::frame_rsp`]: the run
/// keeps the frames a previous run of this PE left below the top, so a
/// return in it takes its frame instead of exiting.
///
/// # Safety
/// As for [`enter`], and `frame_rsp` must lie in the same region as
/// `frame_top`, at the base of the frames `depth` counts.
pub unsafe fn resume(code: *const u8, state: *mut GuestState, first: u64, second: u64) -> u128 {
    // SAFETY: the caller's contract holds `state` for this call.
    let frames = unsafe { (*state).frame_rsp.0 };
    debug_assert_ne!(frames, 0, "a resume has frames to keep");
    // SAFETY: the caller's contract; the entry's resume branch keeps the
    // frames' stack and rewrites the continuation its slot holds.
    unsafe { enter(code, state, first, second) }
}
