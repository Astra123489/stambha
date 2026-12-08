//! The block ABI's entry for hosts that call native code from Rust: it
//! switches to this PE's paired-frame stack, pushes the continuation every
//! exit reloads RSP to before its `ret` ([`super::chain::EXIT_RETURN`]),
//! and jumps to the code.
//!
//! The frames live on a stack of their own, not the engine's, so an exit
//! that returns to Rust leaves them untouched: the engine's own pushes
//! cannot reach them, and a later run of the same PE resumes at
//! [`crate::GuestState::frame_rsp`] with them in place ([`resume`]). Only a
//! run that starts with none ([`enter`]) begins at
//! [`crate::GuestState::frame_top`].
//!
//! A state whose `frame_top` is 0 has no frame stack and is entered on the
//! engine's own, as before: the entry then sets `exit_rsp` to its caller's
//! return address and every exit `ret`s straight back to Rust.
use crate::GuestState;

#[cfg(target_os = "macos")]
core::arch::global_asm!(
    ".globl _stela_block_enter",
    "_stela_block_enter:",
    "mov r11, [rdi + {frame_top}]",
    "test r11, r11",
    "jz 8f",
    "mov [rdi + {engine_rsp}], rsp",
    "mov rsp, r11",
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
    exit_rsp = const super::chain::EXIT_RSP_OFFSET,
);
#[cfg(target_os = "macos")]
core::arch::global_asm!(
    ".globl _stela_block_resume",
    "_stela_block_resume:",
    "mov [rdi + {engine_rsp}], rsp",
    "lea r11, [rip + 9f]",
    "mov r10, [rdi + {exit_rsp}]",
    "mov [r10], r11",
    "mov rsp, [rdi + {frame_rsp}]",
    "jmp rcx",
    "9:",
    "mov rsp, [rdi + {engine_rsp}]",
    "ret",
    engine_rsp = const super::chain::ENGINE_RSP_OFFSET,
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
    "mov rsp, r11",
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
    exit_rsp = const super::chain::EXIT_RSP_OFFSET,
);
#[cfg(not(target_os = "macos"))]
core::arch::global_asm!(
    ".globl stela_block_resume",
    "stela_block_resume:",
    "mov [rdi + {engine_rsp}], rsp",
    "lea r11, [rip + 9f]",
    "mov r10, [rdi + {exit_rsp}]",
    "mov [r10], r11",
    "mov rsp, [rdi + {frame_rsp}]",
    "jmp rcx",
    "9:",
    "mov rsp, [rdi + {engine_rsp}]",
    "ret",
    engine_rsp = const super::chain::ENGINE_RSP_OFFSET,
    frame_rsp = const super::chain::FRAME_RSP_OFFSET,
    exit_rsp = const super::chain::EXIT_RSP_OFFSET,
);

unsafe extern "sysv64" {
    fn stela_block_enter(state: *mut GuestState, first: u64, second: u64, code: u64) -> u128;
    fn stela_block_resume(state: *mut GuestState, first: u64, second: u64, code: u64) -> u128;
}

/// Enter `code` with RDI = `state` and RSI, RDX = `first`, `second`, on a
/// stack holding no frames: RAX in the low and RDX in the high half of what
/// it returns.
///
/// # Safety
/// `code` must be executable code of the block ABI the state and the two
/// arguments satisfy, with every requirement of that ABI upheld by the
/// caller, and [`GuestState::frame_top`] must be 0 or name the top of a
/// writable region this PE holds alone.
pub unsafe fn enter(code: *const u8, state: *mut GuestState, first: u64, second: u64) -> u128 {
    // SAFETY: the caller's contract; the entry saves RSP in the state,
    // switches to the frames' stack when there is one, and jumps.
    unsafe { stela_block_enter(state, first, second, code as u64) }
}

/// Enter `code` as [`enter`] does, but at [`GuestState::frame_rsp`]: the run
/// keeps the frames a previous run of this PE left below the top, so a
/// return in it takes its frame instead of exiting. The caller sets
/// `frame_rsp` and [`crate::x86_64::chain::ChainControl::depth`] to match.
///
/// # Safety
/// As for [`enter`], and `frame_rsp` must lie in the same region as
/// `frame_top`, at the base of the frames `depth` counts.
pub unsafe fn resume(code: *const u8, state: *mut GuestState, first: u64, second: u64) -> u128 {
    // SAFETY: the caller's contract; the entry keeps the frames' stack and
    // replaces the continuation its slot holds.
    unsafe { stela_block_resume(state, first, second, code as u64) }
}
