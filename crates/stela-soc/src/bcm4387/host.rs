//! What the chip asks of the host's own Wi-Fi station, and how the
//! station's answers reach the guest. The boot's network service gives the
//! chip a [`HostView`] each turn (the station's address, link, association,
//! latest scan list and join outcome) and carries out the [`HostCommand`]s
//! it returns (`stela-boot` `engine/network.rs`), so everything here runs,
//! and is tested, without the host's hardware.
//!
//! Scans: the guest's `escan` is answered with every BSS the station's
//! latest scan heard, at once when the station has a list, and the station
//! is asked for a new scan at most once per [`HOST_SCAN_MS`]. With no list
//! yet the answer waits for the station's next scan, up to
//! [`SCAN_WAIT_MS`], as the firmware's own scan would take its time. A
//! station that holds an association keeps its latest list, which then
//! goes on answering: the BSS joined is always in it.
//!
//! Joins: on a Mac the driver hands the chip's own supplicant the key, and
//! the chip joins. Here the key the guest gave ([`Credential`]: a PMK or a
//! passphrase through `WLC_SET_WSEC_PMK`, an SAE password through
//! `sae_password` or `wsec_info`, none for an open network) goes to the
//! host station's join ([`stela_drivers::net::Link::join_network`]), whose
//! supplicant runs the handshake, and its outcome comes back as the
//! firmware's events: joined, a wrong key, a network not found, a refusal,
//! or no outcome within [`JOIN_WAIT_MS`]. Once joined, the station's link
//! loss is the guest's, a move to another BSS of the network is a roam,
//! and the BSS's signal follows the station's scans.
use super::msgbuf::JoinFailure;
use super::{Bcm4387, Bss, Request, Scanned};
use alloc::{format, string::String, vec::Vec};
use core::fmt;
use stela_drivers::net::Join;
use stela_drivers::net::wifi::network::Secret;
use zeroize::Zeroizing;

/// The longest a guest's scan waits for the station's first list.
pub const SCAN_WAIT_MS: u64 = 8_000;
/// The shortest gap between two scans the chip asks of the station.
pub const HOST_SCAN_MS: u64 = 10_000;
/// The longest a guest's join waits for the station's outcome: a scan, an
/// SAE exchange, the association and the 4-way handshake each within the
/// keeper's own bounds, with room.
pub const JOIN_WAIT_MS: u64 = 60_000;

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
    /// Join `ssid` with `secret` ([`stela_drivers::net::Link::join_network`]).
    Join { ssid: Vec<u8>, secret: Secret },
}

/// The key the guest gave for a join.
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// An open network: `wsec` and `wpa_auth` both 0.
    Open,
    /// A WPA passphrase or SAE password, or 64 hex digits of a PSK.
    Passphrase(Zeroizing<Vec<u8>>),
    /// The 32-byte PMK.
    Pmk(Zeroizing<[u8; 32]>),
    /// A protected network with no key given.
    Missing,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind())
    }
}

/// `BRCMF_WSEC_PASSPHRASE`: the key of `brcmf_wsec_pmk_le` is a passphrase.
const WSEC_PASSPHRASE: u16 = 1;
/// `wl_wsec_info_t`'s version and the type of its passphrase TLV
/// (`WL_WSEC_INFO_BSS_PMK_PASSPHRASE`, 0x100 + 8 in Broadcom's
/// `wlioctl.h`). [Inference: Apple's `setAssocWsecInfoPMKPassword` sets
/// it; the first hardware join's `WLAN join requested` line names the key
/// the chip took.]
const WSEC_INFO_VERSION: u8 = 1;
const WSEC_INFO_PASSPHRASE: u16 = 0x108;

impl Credential {
    /// `WLC_SET_WSEC_PMK`'s `brcmf_wsec_pmk_le`: the key's length, its
    /// flags, then the key: a passphrase when flagged so, else a 32-byte
    /// PMK or 64 hex digits of one.
    pub fn from_wsec_pmk(input: &[u8]) -> Option<Self> {
        let length = usize::from(u16::from_le_bytes([*input.first()?, *input.get(1)?]));
        let flags = u16::from_le_bytes([*input.get(2)?, *input.get(3)?]);
        let key = input.get(4..4 + length)?;
        if flags & WSEC_PASSPHRASE != 0 || length == 64 {
            Some(Self::Passphrase(Zeroizing::new(key.to_vec())))
        } else {
            Some(Self::Pmk(Zeroizing::new(key.try_into().ok()?)))
        }
    }

    /// `wsec_info`'s `wl_wsec_info_t`: version, two pad bytes, the TLV
    /// count, then TLVs of a 16-bit type and length; its passphrase TLV.
    pub fn from_wsec_info(value: &[u8]) -> Option<Self> {
        if *value.first()? != WSEC_INFO_VERSION {
            return None;
        }
        let mut rest = value.get(4..)?;
        for _ in 0..*value.get(3)? {
            let kind = u16::from_le_bytes([*rest.first()?, *rest.get(1)?]);
            let length = usize::from(u16::from_le_bytes([*rest.get(2)?, *rest.get(3)?]));
            let data = rest.get(4..4 + length)?;
            if kind == WSEC_INFO_PASSPHRASE {
                return Some(Self::Passphrase(Zeroizing::new(data.to_vec())));
            }
            rest = &rest[4 + length..];
        }
        None
    }

    /// What kind of key it is, for the log: never the key.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Passphrase(_) => "passphrase",
            Self::Pmk(_) => "PMK",
            Self::Missing => "no key",
        }
    }

    /// The host station's secret; none for a key it cannot use.
    pub fn secret(&self) -> Option<Secret> {
        match self {
            Self::Open => Some(Secret::Open),
            Self::Passphrase(text) => Secret::parse(text).ok(),
            Self::Pmk(pmk) => Some(Secret::Psk(pmk.clone())),
            Self::Missing => None,
        }
    }
}

/// A guest scan waiting for the station's list.
#[derive(Debug, Clone, Copy)]
struct PendingScan {
    sync_id: u16,
    asked_ms: u64,
    generation: u64,
}

/// A guest join the station runs.
#[derive(Debug, Clone)]
struct PendingJoin {
    ssid: Vec<u8>,
    asked_ms: u64,
    /// The station said it joined; the chip waits for its association.
    joined: bool,
}

/// What the guest asked of the station and waits for.
#[derive(Default)]
pub struct Guest {
    scans: Vec<PendingScan>,
    /// When the chip last asked the station for a scan.
    host_scan_ms: Option<u64>,
    join: Option<PendingJoin>,
}

impl Guest {
    /// One turn: the guest's new requests, then whatever the view answers.
    pub(super) fn serve(&mut self, chip: &mut Bcm4387, view: &HostView<'_>) -> Vec<HostCommand> {
        let mut commands = Vec::new();
        let now = view.now_ms;
        while let Some(request) = chip.take_request() {
            match request {
                Request::Scan { sync_id } => {
                    if view.scan.is_empty() {
                        self.scans.push(PendingScan {
                            sync_id,
                            asked_ms: now,
                            generation: view.scan_generation,
                        });
                    } else {
                        answer_scan(chip, sync_id, view);
                    }
                    if self
                        .host_scan_ms
                        .is_none_or(|last| now >= last.saturating_add(HOST_SCAN_MS))
                    {
                        self.host_scan_ms = Some(now);
                        commands.push(HostCommand::Scan);
                    }
                }
                Request::Join {
                    ssid, credential, ..
                } => match credential.secret() {
                    Some(secret) if !ssid.is_empty() => {
                        chip.note(format!(
                            "WLAN join asked of the host station with a {} key\n",
                            credential.kind()
                        ));
                        self.join = Some(PendingJoin {
                            ssid: ssid.clone(),
                            asked_ms: now,
                            joined: false,
                        });
                        commands.push(HostCommand::Join { ssid, secret });
                    }
                    _ => {
                        chip.note(format!(
                            "WLAN join refused: the guest gave {} for {} bytes of SSID\n",
                            if credential == Credential::Missing {
                                "no key"
                            } else {
                                "a key the station cannot use"
                            },
                            ssid.len()
                        ));
                        self.join = None;
                        chip.join_failed(JoinFailure::Refused);
                    }
                },
                Request::Disconnect => {
                    self.join = None;
                    chip.note(String::from("WLAN guest left the network\n"));
                }
            }
        }
        let (ready, waiting): (Vec<PendingScan>, Vec<PendingScan>) =
            self.scans.iter().partition(|scan| {
                view.scan_generation > scan.generation
                    || now >= scan.asked_ms.saturating_add(SCAN_WAIT_MS)
            });
        self.scans = waiting;
        for scan in ready {
            answer_scan(chip, scan.sync_id, view);
        }
        self.follow_join(chip, view);
        if self.join.is_none() {
            follow_link(chip, view);
        }
        commands
    }

    /// The station's outcome of the guest's join, or its timeout.
    fn follow_join(&mut self, chip: &mut Bcm4387, view: &HostView<'_>) {
        let Some(pending) = &mut self.join else {
            return;
        };
        let failure = match view.join.filter(|outcome| outcome.ssid() == pending.ssid) {
            Some(Join::Joined { .. }) => {
                pending.joined = true;
                None
            }
            Some(Join::WrongPassword { .. }) => Some(JoinFailure::Key),
            Some(Join::NotInRange { .. }) => Some(JoinFailure::NotFound),
            Some(Join::Failed { .. }) => Some(JoinFailure::Refused),
            None => None,
        };
        let associated = view
            .association
            .filter(|bss| view.carrier && bss.ssid == pending.ssid);
        if let Some(failure) = failure {
            chip.join_failed(failure);
            self.join = None;
        } else if let Some(bss) = associated.filter(|_| pending.joined) {
            chip.joined(Some(&Bss::from(bss)));
            self.join = None;
        } else if view.now_ms >= pending.asked_ms.saturating_add(JOIN_WAIT_MS) {
            chip.join_failed(JoinFailure::Timeout);
            self.join = None;
        }
    }
}

/// While the guest is joined: the station's link loss, or its move to
/// another network, is the guest's; its move to another BSS of the network
/// a roam; and the BSS's signal follows the station's scans.
fn follow_link(chip: &mut Bcm4387, view: &HostView<'_>) {
    let Some((ssid, bssid)) = chip
        .dongle
        .as_ref()
        .and_then(|dongle| dongle.joined_network())
        .map(|(ssid, bssid)| (ssid.to_vec(), bssid))
    else {
        return;
    };
    match view
        .association
        .filter(|bss| view.carrier && bss.ssid == ssid)
    {
        None => chip.disconnected(0),
        Some(bss) if bss.bssid.0 != bssid => chip.roamed(&Bss::from(bss)),
        Some(bss) => chip.set_signal(i16::from(bss.signal_dbm)),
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
