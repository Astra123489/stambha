//! Whether a boot gives macOS its own Wi-Fi hardware: Apple's PCIe root
//! complex with the modeled BCM4387 behind port 0 (`stela_soc::bcm4387`),
//! which macOS's Wi-Fi menu drives through the host's own Wi-Fi station.
//!
//! It is on by default wherever the guest network's host adapter is a
//! supported Wi-Fi chip, and nowhere else: a boot whose guest network is
//! wired, or that has none, presents exactly what it did before, and says
//! nothing about it. `--no-wifi-native` turns it off and wins over every
//! other option; `--wifi-native` presents the chip whatever the adapter,
//! and `--wifi-native-port` the root complex with a neutral function only,
//! as they did when the path was opt-in.
//!
//! The chip falls back to the USB Ethernet bridge by itself when macOS's
//! driver cannot use it (`stela_soc::bcm4387::host::Watch`), so the
//! default costs no one their network.
use alloc::string::String;

/// What the root complex's port 0 presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The modeled BCM4387 Wi-Fi function.
    Chip,
    /// A neutral function no driver claims (`--wifi-native-port`).
    Port,
}

/// What the options ask for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// `--wifi-native`.
    pub chip: bool,
    /// `--wifi-native-port`.
    pub port: bool,
    /// `--no-wifi-native`.
    pub off: bool,
}

/// Why the choice is what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// `--no-wifi-native`.
    TurnedOff,
    /// `--wifi-native`.
    AskedChip,
    /// `--wifi-native-port`.
    AskedPort,
    /// The default: the guest network's adapter is a Wi-Fi chip.
    WifiAdapter,
    /// The default: the guest network's adapter is wired.
    WiredAdapter,
    /// The default: the guest has no network.
    NoGuestNetwork,
}

/// What a boot presents, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub stage: Option<Stage>,
    pub why: Why,
    /// Whether the guest network's adapter is a Wi-Fi chip.
    wifi: bool,
}

/// The choice for a boot that `asked`, whose guest network's host adapter
/// is a Wi-Fi chip (`Some(true)`), wired (`Some(false)`), or absent.
pub fn choose(asked: Asked, guest_adapter_wifi: Option<bool>) -> Choice {
    let wifi = guest_adapter_wifi == Some(true);
    let (stage, why) = if asked.off {
        (None, Why::TurnedOff)
    } else if asked.chip {
        (Some(Stage::Chip), Why::AskedChip)
    } else if asked.port {
        (Some(Stage::Port), Why::AskedPort)
    } else {
        match guest_adapter_wifi {
            Some(true) => (Some(Stage::Chip), Why::WifiAdapter),
            Some(false) => (None, Why::WiredAdapter),
            None => (None, Why::NoGuestNetwork),
        }
    };
    Choice { stage, why, wifi }
}

impl Choice {
    /// The boot log's line for the choice; none for a boot the default
    /// leaves as it was, so that it reads as before.
    pub fn line(&self) -> Option<String> {
        let text = match self.why {
            Why::WifiAdapter => {
                "WIFI NATIVE on by default: the guest network's host adapter is Wi-Fi, so macOS \
                 gets its own Wi-Fi hardware and menu (--no-wifi-native turns it off)"
            }
            Why::AskedChip => "WIFI NATIVE on: --wifi-native",
            Why::AskedPort => "WIFI NATIVE port only: --wifi-native-port",
            Why::TurnedOff if self.wifi => {
                "WIFI NATIVE off: --no-wifi-native; macOS's network is the USB Ethernet bridge"
            }
            Why::TurnedOff | Why::WiredAdapter | Why::NoGuestNetwork => return None,
        };
        let mut line = String::from(text);
        line.push('\n');
        Some(line)
    }
}

/// Whether a boot with no Wi-Fi network set still starts the PC's Wi-Fi
/// chips, scanning only, so that macOS's own menu can join a network: a
/// boot with a guest network (`guest_network`), native Wi-Fi not turned off,
/// and no install's own client (`host_client`) that would wait for a link
/// no network gives. With a network set (`network_set`) the chips start as
/// they always did.
pub fn scan_only(off: bool, guest_network: bool, host_client: bool, network_set: bool) -> bool {
    !off && guest_network && !host_client && !network_set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_on_by_default_for_a_wifi_guest_adapter_and_nowhere_else() {
        let default = Asked::default();
        assert_eq!(choose(default, Some(true)).stage, Some(Stage::Chip));
        assert_eq!(choose(default, Some(false)).stage, None);
        assert_eq!(choose(default, None).stage, None);
        assert!(
            choose(default, Some(true))
                .line()
                .unwrap()
                .contains("on by default")
        );
        // A boot the default leaves alone says nothing new.
        assert_eq!(choose(default, Some(false)).line(), None);
        assert_eq!(choose(default, None).line(), None);
    }

    #[test]
    fn the_off_switch_wins_and_the_old_options_keep_their_meaning() {
        let off = Asked {
            off: true,
            chip: true,
            port: true,
        };
        assert_eq!(choose(off, Some(true)).stage, None);
        assert!(
            choose(off, Some(true))
                .line()
                .unwrap()
                .contains("--no-wifi-native")
        );
        assert_eq!(choose(off, Some(false)).line(), None, "nothing was on");
        let chip = Asked {
            chip: true,
            ..Asked::default()
        };
        assert_eq!(choose(chip, Some(false)).stage, Some(Stage::Chip));
        assert_eq!(choose(chip, None).stage, Some(Stage::Chip));
        let port = Asked {
            port: true,
            ..Asked::default()
        };
        assert_eq!(choose(port, Some(true)).stage, Some(Stage::Port));
        let both = Asked {
            chip: true,
            port: true,
            off: false,
        };
        assert_eq!(choose(both, Some(true)).stage, Some(Stage::Chip));
    }

    #[test]
    fn wifi_chips_start_scanning_only_for_a_guest_with_no_network_set() {
        assert!(scan_only(false, true, false, false));
        assert!(!scan_only(true, true, false, false), "turned off");
        assert!(!scan_only(false, false, false, false), "no guest network");
        assert!(!scan_only(false, true, true, false), "an install's client");
        assert!(!scan_only(false, true, false, true), "a network is set");
    }
}
