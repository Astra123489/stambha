//! The guest's frames on the host's own Wi-Fi station, which the boot's
//! network service keeps joined to the network the guest chose
//! (`stela_driver_net::wifi`, [`super::host`]).
//!
//! The guest may give its interface another address (macOS's private Wi-Fi
//! address): frames from that address leave with the host station's, and
//! frames to the host station's arrive with the guest's, ARP's hardware
//! addresses included, and a guest DHCP request asks for a broadcast reply,
//! which is how a network answers a client whose address the access point
//! does not know.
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
}
