// SPDX-License-Identifier: GPL-2.0-only
//! A refused configuration step names itself and the values it read.
use super::*;
use crate::bus::pci::regs;
use alloc::format;

fn amd_raven() -> (Function<Model>, Clock, Bar) {
    let (mut function, timer, bar) = fixture(0);
    set_identity(&mut function, AMD, 0x15e3);
    (function, timer, bar)
}

#[test]
fn final_command_refusal_names_the_written_and_read_values() {
    let (mut function, timer, bar) = amd_raven();
    function
        .config()
        .set16(regs::COMMAND, regs::COMMAND_INTX_DISABLE);
    function.config().reject_command = true;
    let error = prepare_model(&mut function, &timer, bar).unwrap_err();
    assert_eq!(
        error,
        AttachError::ConfigurationRejected(Rejection {
            site: Site::CommandNotAccepted,
            offset: regs::COMMAND,
            wrote: Some(0x0406),
            read: 0x0400,
        })
    );
    // The boot log prints this Debug text after "HD Audio native: Pci(".
    assert_eq!(
        format!("{error:?}"),
        "ConfigurationRejected(CommandNotAccepted at 0x04 wrote 0x406 read 0x400)"
    );
}

#[test]
fn unreadable_bar_names_its_offset() {
    let (mut function, timer, bar) = amd_raven();
    function.config().words[6] = u32::MAX; // BAR2
    let error = prepare_model(&mut function, &timer, bar).unwrap_err();
    assert_eq!(error, Rejection::read(Site::BarUnreadable, 0x18, u32::MAX));
    assert_eq!(
        format!("{error:?}"),
        "ConfigurationRejected(BarUnreadable at 0x18 read 0xffffffff)"
    );
    assert!(function.config().writes.is_empty());
}

#[test]
fn snoop_refusal_names_the_amd_control() {
    let (mut function, timer, bar) = amd_raven();
    function.config().reject_vendor_control = true;
    assert_eq!(
        format!(
            "{:?}",
            prepare_model(&mut function, &timer, bar).unwrap_err()
        ),
        "ConfigurationRejected(ControlNotAccepted at 0x42 wrote 0x2 read 0x0)"
    );
}

#[test]
fn interrupt_refusal_names_message_control() {
    let (mut function, timer, bar) = amd_raven();
    function.config().failed_interrupt_read = Some(0x60);
    assert_eq!(
        prepare_model(&mut function, &timer, bar).unwrap_err(),
        Rejection::read(Site::InterruptUnreadable, 0x62, u16::MAX)
    );
}

fn cold_adapter<'a>(
    function: &'a mut Function<Model>,
    timer: &Clock,
    bar: Bar,
) -> PciRegisters<MappedModel, &'a mut Function<Model>> {
    // SAFETY: the PCI function and mapped byte vector are owned by this test;
    // no firmware or background DMA can race them.
    unsafe {
        prepare_cold_with_registers(
            function,
            bar,
            timer,
            Ownership::ExclusiveLegacy,
            MappedModel::new(),
        )
    }
    .unwrap()
}

#[test]
fn bus_master_refusal_names_the_command_it_read() {
    let (mut function, timer, bar) = amd_raven();
    let mut adapter = cold_adapter(&mut function, &timer, bar);
    // Cold preparation leaves decode and INTx disable on, mastering off.
    adapter.function.config().reject_command = true;
    // SAFETY: model function; no DMA exists.
    let error = unsafe { adapter.set_bus_master(true) }.unwrap_err();
    assert_eq!(
        error,
        Rejection::wrote(Site::BusMasterNotAccepted, regs::COMMAND, 0x0406u16, 0x0402)
    );
    assert_eq!(
        format!("{error:?}"),
        "ConfigurationRejected(BusMasterNotAccepted at 0x04 wrote 0x406 read 0x402)"
    );
}

#[test]
fn bus_master_precondition_names_the_command_it_read() {
    let (mut function, timer, bar) = amd_raven();
    let mut adapter = cold_adapter(&mut function, &timer, bar);
    // Something cleared memory decode after preparation.
    adapter
        .function
        .config()
        .set16(regs::COMMAND, regs::COMMAND_INTX_DISABLE);
    // SAFETY: model function; no DMA exists.
    let error = unsafe { adapter.set_bus_master(true) }.unwrap_err();
    assert_eq!(
        format!("{error:?}"),
        "ConfigurationRejected(BusMasterPrecondition at 0x04 read 0x400)"
    );
    // Refused before any write.
    assert!(
        !adapter
            .function
            .config()
            .writes
            .iter()
            .any(|(offset, _, value, _)| *offset == regs::COMMAND
                && *value & u32::from(regs::COMMAND_MASTER) != 0)
    );
}

#[test]
fn bus_master_still_enables_on_a_healthy_function() {
    let (mut function, timer, bar) = amd_raven();
    let mut adapter = cold_adapter(&mut function, &timer, bar);
    // SAFETY: model function; no DMA exists.
    unsafe { adapter.set_bus_master(true) }.unwrap();
    assert_eq!(adapter.function.config().get16(regs::COMMAND), 0x0406);
}
