//! What the chip asks of the host's own Wi-Fi station, and how the
//! station's answers reach the guest. The boot's network service gives the
//! chip a [`HostView`] each turn (the station's address, link, association
//! and latest scan list) and carries out the [`HostCommand`]s it returns
//! (`stela-boot` `engine/network.rs`), so everything here runs, and is
//! tested, without the host's hardware.
//!
//! Scans: the guest's `escan` is answered with every BSS the station's
//! latest scan heard, at once when the station has a list, and the station
//! is asked for a new scan at most once per [`HOST_SCAN_MS`]. With no list
//! yet the answer waits for the station's next scan, up to
//! [`SCAN_WAIT_MS`], as the firmware's own scan would take its time. A
//! station that holds an association keeps its latest list, which then
//! goes on answering: the BSS joined is always in it.
use super::{Bcm4387, Bss, Request, Scanned};
use alloc::{format, string::String, vec::Vec};
use stela_drivers::net::Join;

/// The longest a guest's scan waits for the station's first list.
pub const SCAN_WAIT_MS: u64 = 8_000;
/// The shortest gap between two scans the chip asks of the station.
pub const HOST_SCAN_MS: u64 = 10_000;

/// The host station as one service turn sees it.
pub struct HostView<'a> {
    /// A millisecond clock that never goes back.
    pub now_ms: u64,
    /// The station's address, which the guest's frames leave with.
    pub station: [u8; 6],
    /// Whether the station's link is up.
    pub carrier: bool,
    /// The BSS the station is associated with, its port open.
    pub association: Option<&'a Scanned>,
    /// The station's scan count ([`stela_drivers::net::Link::scan_generation`])
    /// and its latest list.
    pub scan_generation: u64,
    pub scan: &'a [Scanned],
    /// What a join the station ran came to, since the last turn.
    pub join: Option<&'a Join>,
    /// Whether macOS has its USB Ethernet interface up: its network stack
    /// runs.
    pub guest_alive: bool,
}

/// What the station is asked to do for the guest.
#[derive(Debug)]
pub enum HostCommand {
    /// Scan soon ([`stela_drivers::net::Link::request_scan`]).
    Scan,
}

/// A guest scan waiting for the station's list.
#[derive(Debug, Clone, Copy)]
struct PendingScan {
    sync_id: u16,
    asked_ms: u64,
    generation: u64,
}

/// What the guest asked of the station and waits for.
#[derive(Default)]
pub struct Guest {
    scans: Vec<PendingScan>,
    /// When the chip last asked the station for a scan.
    host_scan_ms: Option<u64>,
}

impl Guest {
    /// One turn: the guest's new requests, then whatever the view answers.
    pub(super) fn serve(&mut self, chip: &mut Bcm4387, view: &HostView<'_>) -> Vec<HostCommand> {
        let mut commands = Vec::new();
        while let Some(request) = chip.take_request() {
            match request {
                Request::Scan { sync_id } => {
                    if view.scan.is_empty() {
                        self.scans.push(PendingScan {
                            sync_id,
                            asked_ms: view.now_ms,
                            generation: view.scan_generation,
                        });
                    } else {
                        answer_scan(chip, sync_id, view);
                    }
                    if self
                        .host_scan_ms
                        .is_none_or(|last| view.now_ms >= last.saturating_add(HOST_SCAN_MS))
                    {
                        self.host_scan_ms = Some(view.now_ms);
                        commands.push(HostCommand::Scan);
                    }
                }
                Request::Join { ssid, .. } => {
                    // The station's own association, while its link is up.
                    match view
                        .association
                        .filter(|joined| view.carrier && joined.ssid == ssid)
                    {
                        Some(joined) => chip.joined(Some(&Bss::from(joined))),
                        None => {
                            chip.note(format!(
                                "WLAN join refused: the host station is {}\n",
                                if view.association.is_some() {
                                    "on another network"
                                } else {
                                    "not joined"
                                }
                            ));
                            chip.joined(None);
                        }
                    }
                }
                Request::Disconnect => chip.note(String::from("WLAN guest left the network\n")),
            }
        }
        let now = view.now_ms;
        let (ready, waiting): (Vec<PendingScan>, Vec<PendingScan>) =
            self.scans.iter().partition(|scan| {
                view.scan_generation > scan.generation
                    || now >= scan.asked_ms.saturating_add(SCAN_WAIT_MS)
            });
        self.scans = waiting;
        for scan in ready {
            answer_scan(chip, scan.sync_id, view);
        }
        // The station left the network the guest joined.
        let joined = chip
            .dongle
            .as_ref()
            .and_then(|dongle| dongle.joined_network())
            .map(|(ssid, _)| ssid.to_vec());
        if let Some(ssid) = joined
            && !(view.carrier && view.association.is_some_and(|bss| bss.ssid == ssid))
        {
            chip.disconnected(0);
        }
        commands
    }
}

/// Answer scan `sync_id` with the station's list, the BSS it is joined to
/// among them.
fn answer_scan(chip: &mut Bcm4387, sync_id: u16, view: &HostView<'_>) {
    for heard in view.scan {
        chip.scan_result(sync_id, &Bss::from(heard));
    }
    if let Some(joined) = view.association
        && !view.scan.iter().any(|heard| heard.bssid == joined.bssid)
    {
        chip.scan_result(sync_id, &Bss::from(joined));
    }
    chip.scan_done(sync_id);
}
