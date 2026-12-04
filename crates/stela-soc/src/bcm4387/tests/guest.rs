//! The guest's Wi-Fi menu through the chip to the host station: scripted
//! driver exchanges (escan, joins) against a [`HostView`] the test plays.
use super::*;
use crate::bcm4387::host::{HOST_SCAN_MS, HostCommand, HostView, SCAN_WAIT_MS};
use stela_drivers::net::Mac;

/// Event buffers the test host posts: enough for a long scan list.
const EVENT_BUFFERS: u32 = 48;

/// One event the chip posted: type, status, reason, address and data.
#[derive(Debug, Clone)]
struct Event {
    kind: u32,
    status: u32,
    reason: u32,
    address: [u8; 6],
    data: Vec<u8>,
}

/// A booted chip with its rings up and event buffers posted.
fn started() -> Host {
    let mut host = Host::new();
    host.memory
        .0
        .resize(0x80000 + EVENT_BUFFERS as usize * 0x800, 0);
    let shared = host.boot();
    host.rings(shared);
    for index in 0..EVENT_BUFFERS {
        host.post(
            0x0d,
            0x7000 + index,
            0x8_0000 + HOST + u64::from(index) * 0x800,
            0x800,
        );
    }
    host.doorbell();
    host
}

impl Host {
    /// The events the chip posted since the last call, each buffer posted
    /// again once read.
    fn events(&mut self) -> Vec<Event> {
        if self.chip.pending() {
            self.chip.service(&mut self.memory).unwrap();
        }
        let mut out = Vec::new();
        for item in self.completions(0) {
            if item[0] != 0x0e {
                continue;
            }
            let id = u32::from_le_bytes(item[4..8].try_into().unwrap());
            let length = usize::from(u16::from_le_bytes([item[12], item[13]]));
            let address = 0x8_0000 + HOST + u64::from(id - 0x7000) * 0x800;
            let mut packet = vec![0u8; length];
            self.memory.read(address, &mut packet).unwrap();
            let be = |at: usize| u32::from_be_bytes(packet[at..at + 4].try_into().unwrap());
            let data_length = be(44) as usize;
            out.push(Event {
                kind: be(28),
                status: be(32),
                reason: be(36),
                address: packet[48..54].try_into().unwrap(),
                data: packet[72..72 + data_length].to_vec(),
            });
            self.post(0x0d, id, address, 0x800);
        }
        if !out.is_empty() {
            self.doorbell();
        }
        out
    }

    /// The guest's `escan` with `sync_id`.
    fn escan(&mut self, sync_id: u16) {
        let mut escan = vec![0u8; 64];
        escan[..6].copy_from_slice(b"escan\0");
        escan[6 + 6..6 + 8].copy_from_slice(&sync_id.to_le_bytes());
        assert_eq!(self.ioctl(263, &escan, 0).0, 0);
    }

    fn serve(&mut self, view: &HostView<'_>) -> Vec<HostCommand> {
        let commands = self.chip.serve(view);
        if self.chip.pending() {
            self.chip.service(&mut self.memory).unwrap();
        }
        commands
    }
}

/// The networks around: a 2.4 GHz, a 5 GHz and a 6 GHz BSS.
fn around() -> Vec<Scanned> {
    let rsn = vec![
        48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0,
    ];
    let bss = |last: u8, ssid: &[u8], band: Band, channel: u16, signal: i8| Scanned {
        bssid: Mac([0xa0, 0, 0, 0, 0, last]),
        ssid: ssid.to_vec(),
        band,
        channel,
        signal_dbm: signal,
        capabilities: 0x0411,
        beacon_interval: 100,
        elements: [&[0, ssid.len() as u8][..], ssid, &rsn].concat(),
    };
    vec![
        bss(1, b"Home", Band::Ghz2, 6, -48),
        bss(2, b"Home", Band::Ghz5, 44, -61),
        bss(3, b"Cafe", Band::Ghz6, 37, -72),
    ]
}

fn view<'a>(now_ms: u64, scan: &'a [Scanned], generation: u64) -> HostView<'a> {
    HostView {
        now_ms,
        station: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
        carrier: false,
        association: None,
        scan_generation: generation,
        scan,
        join: None,
        guest_alive: true,
    }
}

/// A scan result's BSSID, SSID, chanspec and RSSI.
fn listed(event: &Event) -> ([u8; 6], Vec<u8>, u16, i16) {
    let info = &event.data[12..];
    (
        info[8..14].try_into().unwrap(),
        info[19..19 + usize::from(info[18])].to_vec(),
        u16::from_le_bytes([info[72], info[73]]),
        i16::from_le_bytes([info[78], info[79]]),
    )
}

/// macOS's escan is answered with every BSS the station heard (real
/// BSSIDs, bands and signals) and the scan's end, at once, and the station
/// is asked to scan again, at most once per its interval.
#[test]
fn an_escan_lists_every_network_the_station_heard() {
    let mut host = started();
    let networks = around();
    let _ = host.serve(&view(1_000, &networks, 3));
    host.escan(0x42);
    let commands = host.serve(&view(1_000, &networks, 3));
    assert!(matches!(commands[..], [HostCommand::Scan]));
    let events = host.events();
    let results: Vec<&Event> = events.iter().filter(|event| event.kind == 69).collect();
    assert_eq!(results.len(), 4, "three BSSes and the end");
    let listed: Vec<_> = results[..3].iter().map(|event| listed(event)).collect();
    assert_eq!(
        listed,
        [
            ([0xa0, 0, 0, 0, 0, 1], b"Home".to_vec(), 0x1006, -48),
            ([0xa0, 0, 0, 0, 0, 2], b"Home".to_vec(), 0xd02c, -61),
            ([0xa0, 0, 0, 0, 0, 3], b"Cafe".to_vec(), 0x5025, -72),
        ]
    );
    assert!(results[..3].iter().all(|event| event.status == 8));
    assert_eq!(results[3].status, 0, "the scan's end");
    assert_eq!(
        u16::from_le_bytes([results[3].data[8], results[3].data[9]]),
        0x42
    );
    // The IEs ride along: the RSN element tells macOS the security.
    let info = &results[0].data[12..];
    let ies = &info[128..];
    assert!(ies.windows(2).any(|pair| pair == [48, 20]));
    // A second scan soon after is answered from the list, the station left alone.
    host.escan(0x43);
    let commands = host.serve(&view(1_000 + HOST_SCAN_MS - 1, &networks, 3));
    assert!(commands.is_empty());
    assert_eq!(host.events().iter().filter(|e| e.kind == 69).count(), 4);
    host.escan(0x44);
    let commands = host.serve(&view(1_000 + HOST_SCAN_MS, &networks, 3));
    assert!(matches!(commands[..], [HostCommand::Scan]));
}

/// With no list yet, a scan waits for the station's next one; with none
/// coming, it ends empty after its wait, as a firmware scan that heard
/// nothing does.
#[test]
fn a_first_scan_waits_for_the_stations_list() {
    let mut host = started();
    let networks = around();
    let _ = host.serve(&view(0, &[], 0));
    host.escan(7);
    assert!(matches!(
        host.serve(&view(10, &[], 0))[..],
        [HostCommand::Scan]
    ));
    assert!(host.events().is_empty(), "nothing yet");
    let _ = host.serve(&view(500, &networks, 1));
    let events = host.events();
    assert_eq!(events.iter().filter(|e| e.kind == 69).count(), 4);
    host.escan(8);
    let _ = host.serve(&view(20_000, &[], 1));
    assert!(host.events().is_empty());
    let _ = host.serve(&view(20_000 + SCAN_WAIT_MS, &[], 1));
    let events = host.events();
    assert_eq!(events.len(), 1);
    assert_eq!((events[0].kind, events[0].status), (69, 0));
}

/// The joined BSS is in every list, even one taken before the join; a join
/// of the station's own network reports its real BSS, and the station's
/// link loss reaches the guest as a deauthentication and link down.
#[test]
fn the_stations_network_is_joined_with_its_real_bss_and_lost_with_it() {
    let mut host = started();
    let networks = around();
    let joined = networks[1].clone();
    let mut up = view(0, &networks[..1], 1);
    up.carrier = true;
    up.association = Some(&joined);
    let _ = host.serve(&up);
    host.escan(1);
    let _ = host.serve(&up);
    let events = host.events();
    let found: Vec<_> = events
        .iter()
        .filter(|event| event.kind == 69 && event.status == 8)
        .map(|event| listed(event).0)
        .collect();
    assert_eq!(found, [[0xa0, 0, 0, 0, 0, 1], [0xa0, 0, 0, 0, 0, 2]]);
    let mut ssid = vec![0u8; 36];
    ssid[..4].copy_from_slice(&4u32.to_le_bytes());
    ssid[4..8].copy_from_slice(b"Home");
    assert_eq!(host.ioctl(26, &ssid, 0).0, 0);
    let _ = host.serve(&up);
    let events = host.events();
    let set_ssid = events.iter().find(|event| event.kind == 0).unwrap();
    assert_eq!((set_ssid.status, set_ssid.address), (0, joined.bssid.0));
    assert!(host.chip.linked());
    // BSS info is the real one: its channel and signal.
    let (status, info) = host.ioctl(136, &[0; 4], 2048);
    assert_eq!(status, 0);
    assert_eq!(u16::from_le_bytes([info[4 + 72], info[4 + 73]]), 0xd02c);
    assert_eq!(i16::from_le_bytes([info[4 + 78], info[4 + 79]]), -61);
    // The station's link goes.
    let mut down = view(100, &networks, 1);
    down.carrier = false;
    let _ = host.serve(&down);
    let events = host.events();
    let kinds: Vec<(u32, u32)> = events.iter().map(|e| (e.kind, e.reason)).collect();
    assert_eq!(kinds, [(6, 0), (16, 0)]);
    assert!(!host.chip.linked());
}

/// A join of a network the station is not on fails at once, its link
/// left alone (the first stage; the station's own join replaces it).
#[test]
fn a_join_of_another_network_fails_while_the_station_is_elsewhere() {
    let mut host = started();
    let networks = around();
    let joined = networks[0].clone();
    let mut up = view(0, &networks, 1);
    up.carrier = true;
    up.association = Some(&joined);
    let _ = host.serve(&up);
    let mut ssid = vec![0u8; 36];
    ssid[..4].copy_from_slice(&4u32.to_le_bytes());
    ssid[4..8].copy_from_slice(b"Cafe");
    assert_eq!(host.ioctl(26, &ssid, 0).0, 0);
    let _ = host.serve(&up);
    let events = host.events();
    let set_ssid = events.iter().find(|event| event.kind == 0).unwrap();
    assert_eq!(set_ssid.status, 1);
    assert!(!host.chip.linked());
}

/// A BSS's IEs are cut at the last whole element within the limit, so its
/// event fits a buffer; a 6 GHz channel takes Broadcom's 6 GHz band bits.
#[test]
fn long_ies_end_at_a_whole_element_and_each_band_has_its_chanspec() {
    use super::super::msgbuf::{chanspec, trim_ies};
    let ies = [0, 2, b'a', b'b', 48, 3, 1, 2, 3, 221, 1];
    assert_eq!(trim_ies(&ies, 100), &ies[..9], "the torn last element goes");
    assert_eq!(trim_ies(&ies, 8), &ies[..4]);
    assert_eq!(trim_ies(&[], 8), &[] as &[u8]);
    assert_eq!(chanspec(Band::Ghz2, 1), 0x1001);
    assert_eq!(chanspec(Band::Ghz5, 149), 0xd095);
    assert_eq!(chanspec(Band::Ghz6, 233), 0x50e9);
}
