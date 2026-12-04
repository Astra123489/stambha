//! The chip's bridge to the host's own Wi-Fi station, which the boot's
//! network service keeps joined to the network the startup menu chose
//! (`stela_driver_net::wifi`).
//!
//! First stage (M2/M3): the host station is one association and its driver
//! gives the boot the joined network's name, not a scan list or its BSSID.
//! So a guest scan answers that one network, a guest join of it succeeds
//! while the host's link is up, and a join of any other fails. The guest's
//! passphrase is not checked against the network's: the host station holds
//! the real association. The BSSID the guest sees is a locally
//! administered address made from the name; the guest's frames go out as
//! the host station's.
//!
//! The guest may give its interface another address (macOS's private Wi-Fi
//! address): frames from that address leave with the host station's, and
//! frames to the host station's arrive with the guest's, ARP's hardware
//! addresses included, and a guest DHCP request asks for a broadcast reply,
//! which is how a network answers a client whose address the access point
//! does not know.
use super::Bss;
use alloc::vec::Vec;

/// The joined network as the guest's scans see it.
pub fn host_bss(ssid: &[u8]) -> Bss {
    let mut bssid = [0x02, 0, 0, 0, 0, 0];
    // FNV-1a of the name for the other five bytes.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in ssid {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    }
    bssid[1..].copy_from_slice(&hash.to_le_bytes()[..5]);
    let channel = 6;
    let mut ies = Vec::new();
    ies.push(0);
    ies.push(ssid.len().min(32) as u8);
    ies.extend_from_slice(&ssid[..ssid.len().min(32)]);
    // Supported rates: 1, 2, 5.5, 11 (basic), 6, 9, 12, 18 Mb/s.
    ies.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
    ies.extend_from_slice(&[3, 1, channel]);
    // RSN: version 1, CCMP group and pairwise, PSK.
    ies.extend_from_slice(&[
        48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0,
        0,
    ]);
    Bss {
        bssid,
        ssid: ssid.to_vec(),
        channel,
        rssi: -45,
        // ESS, privacy, short slot time.
        capability: 0x0411,
        beacon_period: 100,
        ies,
    }
}

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV4: u16 = 0x0800;

fn ethertype(frame: &[u8]) -> Option<u16> {
    frame
        .get(12..14)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// A frame the guest sent, as the host station sends it.
pub fn outgoing(frame: &mut [u8], guest: [u8; 6], host: [u8; 6]) {
    if guest == host || frame.len() < 14 || frame[6..12] != guest {
        return;
    }
    frame[6..12].copy_from_slice(&host);
    match ethertype(frame) {
        // ARP's sender hardware address.
        Some(ETHERTYPE_ARP) if frame.len() >= 28 && frame[22..28] == guest => {
            frame[22..28].copy_from_slice(&host);
        }
        Some(ETHERTYPE_IPV4) => dhcp_broadcast(frame),
        _ => {}
    }
}

/// A frame for the host station, as the guest receives it.
pub fn incoming(frame: &mut [u8], guest: [u8; 6], host: [u8; 6]) {
    if guest == host || frame.len() < 14 {
        return;
    }
    if frame[..6] == host {
        frame[..6].copy_from_slice(&guest);
    }
    // ARP's target hardware address.
    if ethertype(frame) == Some(ETHERTYPE_ARP) && frame.len() >= 38 && frame[32..38] == host {
        frame[32..38].copy_from_slice(&guest);
    }
}

/// Set a DHCP request's broadcast flag (RFC 2131 §4.1) and drop its UDP
/// checksum, which IPv4 allows (RFC 768).
fn dhcp_broadcast(frame: &mut [u8]) {
    let Some(&version) = frame.get(14) else {
        return;
    };
    let header = usize::from(version & 0xf) * 4;
    let udp = 14 + header;
    if version >> 4 != 4 || frame.get(23) != Some(&17) || frame.len() < udp + 8 + 12 {
        return;
    }
    let ports = (
        u16::from_be_bytes([frame[udp], frame[udp + 1]]),
        u16::from_be_bytes([frame[udp + 2], frame[udp + 3]]),
    );
    if ports != (68, 67) {
        return;
    }
    // BOOTP flags at 10 bytes into the message.
    frame[udp + 8 + 10] |= 0x80;
    frame[udp + 6] = 0;
    frame[udp + 7] = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const GUEST: [u8; 6] = [0x5a, 1, 2, 3, 4, 5];
    const HOST: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

    #[test]
    fn the_guests_private_address_leaves_and_arrives_as_the_hosts() {
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&GUEST);
        arp.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&GUEST);
        arp.extend_from_slice(&[0; 14]);
        outgoing(&mut arp, GUEST, HOST);
        assert_eq!(&arp[6..12], &HOST);
        assert_eq!(&arp[22..28], &HOST);
        let mut reply = HOST.to_vec();
        reply.extend_from_slice(&[0xa0; 6]);
        reply.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 2]);
        reply.extend_from_slice(&[0xa0; 10]);
        reply.extend_from_slice(&HOST);
        reply.extend_from_slice(&[0; 4]);
        incoming(&mut reply, GUEST, HOST);
        assert_eq!(&reply[..6], &GUEST);
        assert_eq!(&reply[32..38], &GUEST);
    }

    #[test]
    fn a_dhcp_request_asks_for_a_broadcast_reply() {
        let mut frame = vec![0xff; 6];
        frame.extend_from_slice(&GUEST);
        frame.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255,
        ];
        ip.extend_from_slice(&[0, 68, 0, 67, 0, 0, 0x12, 0x34]);
        ip.extend_from_slice(&[1, 1, 6, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        frame.extend_from_slice(&ip);
        outgoing(&mut frame, GUEST, HOST);
        let udp = 14 + 20;
        assert_eq!(frame[udp + 8 + 10], 0x80);
        assert_eq!(&frame[udp + 6..udp + 8], &[0, 0]);
    }

    #[test]
    fn the_host_network_is_one_wpa2_bss_with_a_stable_local_bssid() {
        let bss = host_bss(b"Home");
        assert_eq!(bss.bssid[0], 0x02);
        assert_eq!(host_bss(b"Home").bssid, bss.bssid);
        assert_ne!(host_bss(b"Other").bssid, bss.bssid);
        assert_eq!(&bss.ies[..6], &[0, 4, b'H', b'o', b'm', b'e']);
        assert!(bss.ies.windows(2).any(|w| w == [48, 20]));
    }
}
