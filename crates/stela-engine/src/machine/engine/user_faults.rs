//! The last faults of the one guest process that drives a watched device
//! from EL0, as a DriverKit driver does its PCI function: when macOS says
//! the driver crashed, the boot log can name the instruction. The process
//! is known by its TTBR0, taken at its accesses to the device's window
//! ([`watch`]). Only addresses are kept, the frame chain's return addresses
//! among them.
use super::*;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

/// The return addresses kept for each fault.
pub const FRAMES: usize = 8;
const KEPT: usize = 4;
/// What a [`Fault`] packs into: its PC, LR, fault address and syndrome,
/// then the frames.
const WORDS: usize = 4 + FRAMES;
/// User addresses have 47 bits; the rest is a pointer's signature.
const USER: u64 = (1 << 47) - 1;

static WINDOW: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static SPACE: AtomicU64 = AtomicU64::new(0);
static ACCESS_PC: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicUsize = AtomicUsize::new(0);
static FAULTS: [[AtomicU64; WORDS]; KEPT] = [const { [const { AtomicU64::new(0) }; WORDS] }; KEPT];

/// One fault taken from EL0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub pc: u64,
    pub lr: u64,
    pub address: u64,
    pub syndrome: u64,
    /// The return addresses up the frame chain, 0 past its end.
    pub frames: [u64; FRAMES],
}

/// Watch the process that accesses `bytes` at physical address `start`.
pub fn watch(start: u64, bytes: u64) {
    WINDOW[0].store(start, Relaxed);
    WINDOW[1].store(start.saturating_add(bytes), Relaxed);
}

/// The PC of the process's last access to the device, and its last faults,
/// oldest first; both start over.
pub fn take() -> (u64, impl Iterator<Item = Fault>) {
    SPACE.store(0, Relaxed);
    let next = NEXT.load(Relaxed);
    let faults = (0..KEPT).filter_map(move |index| {
        let slot = &FAULTS[next.wrapping_add(index) % KEPT];
        let pc = slot[0].swap(0, Relaxed);
        let word = |at: usize| slot[at].load(Relaxed);
        (pc != 0).then(|| Fault {
            pc,
            lr: word(1),
            address: word(2),
            syndrome: word(3),
            frames: core::array::from_fn(|frame| word(4 + frame)),
        })
    });
    (ACCESS_PC.swap(0, Relaxed), faults)
}

impl<H: Host, D: Devices> Machine<H, D> {
    /// A device access at `physical`: from EL0 to the watched window, its
    /// process is the one whose faults are kept.
    pub(super) fn note_user_access(&self, physical: u64) {
        if physical < WINDOW[1].load(Relaxed)
            && physical >= WINDOW[0].load(Relaxed)
            && self.cpu.pstate.el == 0
        {
            SPACE.store(self.cpu.controls(self.cpu.regime()).ttbr0, Relaxed);
            ACCESS_PC.store(self.cpu.pc, Relaxed);
        }
    }

    /// An exception about to be taken: an abort, an undefined instruction,
    /// a pointer authentication or alignment fault, or a BRK of the watched
    /// process is kept.
    pub(super) fn note_user_fault(&mut self, exception: &Exception) {
        let space = SPACE.load(Relaxed);
        if space == 0
            || self.cpu.pstate.el != 0
            || exception.vector != Vector::Synchronous
            || !matches!(
                exception.syndrome >> 26 & 0x3f,
                0x00 | 0x1c | 0x20 | 0x22 | 0x24 | 0x26 | 0x3c
            )
            || self.cpu.controls(self.cpu.regime()).ttbr0 != space
        {
            return;
        }
        let mut words = [0; WORDS];
        words[0] = exception.return_address;
        words[1] = self.cpu.state.x[30] & USER;
        words[2] = exception.fault_address.unwrap_or(0);
        words[3] = exception.syndrome;
        let mut frame = self.cpu.state.x[29] & USER;
        for word in &mut words[4..] {
            // A frame record is 16 bytes, aligned, so in one page.
            if frame == 0 || !frame.is_multiple_of(16) {
                break;
            }
            let Translated::Mapped(mapped) = self.translate_data(frame, Access::Read) else {
                break;
            };
            let mut record = [[0u8; 8]; 2];
            if !self
                .host
                .read_ram(mapped.physical, record.as_flattened_mut())
            {
                break;
            }
            let [above, lr] = record.map(|half| u64::from_le_bytes(half) & USER);
            *word = lr;
            if above <= frame {
                break;
            }
            frame = above;
        }
        let slot = &FAULTS[NEXT.fetch_add(1, Relaxed) % KEPT];
        for (kept, word) in slot.iter().zip(words).rev() {
            kept.store(word, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{FakeHost, machine};
    use super::*;
    use crate::machine::exception::{Class, Pstate};
    use alloc::vec::Vec;

    /// Only the process that accessed the window, only its faults, the last
    /// four of them, once.
    #[test]
    fn the_last_faults_of_the_device_s_process_are_kept() {
        const DEVICE: u64 = 0x6_c100_0000;
        type Guest = Machine<FakeHost, NoDevices>;
        let mut machine = machine(&[0]);
        let space = |machine: &mut Guest, table: u64| {
            machine
                .cpu
                .registers
                .set(SystemRegister::TTBR0_EL1, 0, table)
        };
        let fault = |machine: &mut Guest, class: Class, pc: u64| {
            machine.cpu.pstate = Pstate::reset(0);
            machine.cpu.state.x[30] = 0xabcd_0000_0000_0000 | (pc + 4);
            let mut exception = Exception::synchronous(class, 7, pc);
            exception.fault_address = Some(0x4000);
            machine.note_user_fault(&exception);
        };
        watch(DEVICE, 0x1_0000);
        space(&mut machine, 0x11_0000);
        fault(&mut machine, Class::DataAbortLower, 0x1000);
        // The kernel's own access names no process, nor does one elsewhere.
        machine.cpu.pstate = Pstate::reset(1);
        machine.note_user_access(DEVICE);
        machine.cpu.pstate = Pstate::reset(0);
        machine.note_user_access(DEVICE + 0x1_0000);
        fault(&mut machine, Class::DataAbortLower, 0x1000);
        assert_eq!(take().1.count(), 0);
        machine.cpu.pc = 0x7770;
        machine.note_user_access(DEVICE + 0xfffc);
        fault(&mut machine, Class::SupervisorCall, 0x1ffc);
        for pc in [0x2000, 0x3000, 0x4000, 0x5000, 0x6000] {
            fault(&mut machine, Class::DataAbortLower, pc);
        }
        space(&mut machine, 0x22_0000);
        fault(&mut machine, Class::DataAbortLower, 0x9000);
        let (access, faults) = take();
        let faults: Vec<Fault> = faults.collect();
        assert_eq!(access, 0x7770);
        let places: Vec<_> = faults.iter().map(|fault| (fault.pc, fault.lr)).collect();
        assert_eq!(
            places,
            [0x3000, 0x4000, 0x5000, 0x6000].map(|pc| (pc, pc + 4))
        );
        assert_eq!(
            (faults[3].address, faults[3].syndrome >> 26),
            (0x4000, 0x24)
        );
        assert_eq!(take().1.count(), 0);
        watch(0, 0);
    }
}
