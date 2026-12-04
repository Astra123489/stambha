//! The PCIe root complex (`crate::apcie`) a `--wifi-native` boot presents,
//! the function behind each root port, and the DART each function's DMA
//! reaches RAM through.

use super::*;
use crate::Result;
use crate::apcie::Apcie;
use crate::apcie::function::{Function, Placeholder};
use stela_contracts::refuse;
use stela_soc_data::board::{EndpointKind, PcieController};

/// The root complex and, per root port with a function, the DART its DMA
/// goes through.
pub(super) struct PcieMaster {
    pub(super) apcie: DeviceId,
    pub(super) darts: Vec<(u32, DeviceId)>,
}

impl AppleDevices {
    /// Place `controller`, each port's function reaching RAM through the
    /// DART `darts` gives for that port.
    pub fn add_pcie(&mut self, controller: &PcieController, darts: &[(u32, DartId)]) -> Result<()> {
        if self.pcie.is_some() {
            return Err(refuse!("the board has a second PCIe root complex"));
        }
        let apcie = Apcie::new(controller, |port| match port.endpoint?.kind {
            EndpointKind::Placeholder => Some(Box::new(Placeholder::new()) as Box<dyn Function>),
            EndpointKind::Bcm4387 => None,
        });
        let device = self.bus.add(Box::new(apcie));
        let windows = controller
            .windows
            .iter()
            .copied()
            .chain(core::iter::once(controller.config))
            .chain(
                controller
                    .memory
                    .iter()
                    .map(|&(_, cpu, bytes)| (cpu, bytes)),
            );
        for (physical, bytes) in windows {
            // The model decodes absolute addresses: each window's device
            // offset is its guest physical address.
            self.bus
                .map(device, physical, bytes, physical)
                .map_err(|error| refuse!("PCIe window placement: {error}", ?error))?;
        }
        self.pcie = Some(PcieMaster {
            apcie: device,
            darts: darts.iter().map(|&(port, dart)| (port, dart.0)).collect(),
        });
        Ok(())
    }

    /// The root complex's boot-log lines since the last call.
    pub fn take_pcie_log(&mut self) -> Vec<String> {
        let Some(master) = &self.pcie else {
            return Vec::new();
        };
        let Some(apcie) = self.bus.device_mut::<Apcie>(master.apcie) else {
            return Vec::new();
        };
        let (mut lines, dropped) = apcie.take_log();
        if dropped > 0 {
            lines.push(format!("APCIE {dropped} more lines not kept\n"));
        }
        lines
    }
}
