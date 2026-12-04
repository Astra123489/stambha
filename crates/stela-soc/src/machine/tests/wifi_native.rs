//! The guest's network beside the native Wi-Fi chip: the chip owns it while
//! it runs, its USB Ethernet adapter unplugged, and its fallback plugs the
//! adapter's cable in again and gives it the frames.
use super::trackpad::cabled;
use super::*;
use stela_soc_data::board::{EndpointKind, PcieController, PcieEndpoint, PciePort};

/// J473AP's root complex with the BCM4387 on port 0 (`apcie` tests' map).
fn controller() -> PcieController {
    const COMMON: u64 = 0x6_8000_0000;
    const PHY: u64 = 0x6_8008_0000;
    const PORT0: u64 = 0x6_8100_0000;
    PcieController {
        config: (0x6_9000_0000, 0x1000_0000),
        common: COMMON,
        phy: PHY,
        windows: vec![(COMMON, 0x4000), (PHY, 0x9_0000), (PORT0, 0x8000)],
        memory: vec![
            (0x6_a000_0000, 0x6_a000_0000, 0x2000_0000),
            (0xc000_0000, 0x6_c000_0000, 0x4000_0000),
        ],
        msi_offset: 0x319,
        msi_vectors: 32,
        ports: vec![PciePort {
            index: 0,
            registers: PORT0,
            phy_glue: 0x6_8008_4000,
            irq: 0x30d,
            msi_base: 0,
            msi_vectors: 8,
            max_speed: 2,
            endpoint: Some(PcieEndpoint {
                kind: EndpointKind::Bcm4387,
                iommu: 0,
            }),
        }],
    }
}

fn with_network() -> AppleDevices {
    cabled(UsbCables {
        network: Some(Mac([2, 0, 0, 0, 0, 1])),
        ..UsbCables::default()
    })
}

fn with_chip() -> AppleDevices {
    let mut d = with_network();
    let dart = d
        .add_dart(
            Range {
                physical: 0x6_8200_0000,
                bytes: 0x4000,
            },
            16,
            None,
            None,
        )
        .unwrap();
    d.add_pcie(&controller(), &[(0, dart)]).unwrap();
    d
}

/// A frame for the guest from the host network.
fn frame() -> Vec<u8> {
    let mut frame = vec![0xff; 6];
    frame.extend_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x08, 0x00]);
    frame.resize(60, 0);
    frame
}

/// Without the chip the USB Ethernet adapter carries the guest's network
/// as it always did: its cable follows the host link.
#[test]
fn without_the_chip_the_usb_adapter_carries_the_network() {
    let mut d = with_network();
    assert!(!d.wlan_present());
    d.network_carrier(true);
    assert!(d.usb_network().unwrap().carrier());
    d.network_carrier(false);
    assert!(!d.usb_network().unwrap().carrier());
}

/// With the chip the adapter stays unplugged and the host's frames are the
/// chip's (none taken while the guest has joined nothing); once the chip
/// falls back, the adapter's cable follows the host link again, the frames
/// are its, and the boot log says why.
#[test]
fn the_chips_fallback_plugs_the_usb_adapter_in_again() {
    let mut d = with_chip();
    assert!(d.wlan_present() && d.wlan_active().is_some());
    d.network_carrier(true);
    assert!(!d.usb_network().unwrap().carrier(), "unplugged");
    assert!(!d.network_room(), "the chip has joined nothing");
    assert!(d.network_take().is_none());
    d.wlan_mut(0)
        .unwrap()
        .fail(String::from("macOS's Wi-Fi driver never started"));
    assert!(d.wlan_active().is_none());
    assert!(d.wlan_present(), "the chip stays in the guest's tree");
    d.network_carrier(true);
    assert!(d.usb_network().unwrap().carrier(), "plugged in again");
    assert_eq!(d.network_room(), d.usb_network().unwrap().has_room());
    d.network_deliver_owned(frame()).unwrap();
    let log = d.take_pcie_log().concat();
    assert!(
        log.contains(
            "WIFI NATIVE fallback: macOS's Wi-Fi driver never started; macOS's network goes \
             back to the USB Ethernet bridge"
        ),
        "{log}"
    );
}
