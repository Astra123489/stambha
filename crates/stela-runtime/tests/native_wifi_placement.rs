//! The native Wi-Fi path on the Mac mini M2's own DeviceTree
//! (`STELA_TEST_M2_DT_DIR/j473ap.adt`, 26B123): the root complex and port
//! that `stela_loader::devices::admit_native_wifi` presents must place
//! among the board's other devices, or the boot turns the path off.
#![cfg(feature = "std")]

use stela_loader::apple_device_tree::DeviceTree;
use stela_loader::devices::{
    NativeWifi, admit_native_wifi, admit_native_wifi_checked, board_accepts_placing, hide_agx,
    hide_unmodeled,
};
use stela_runtime::machine::mount;
use stela_soc_data::board;

/// The admission a bundle's preparation runs on the IPSW tree, after the
/// `/chosen` facts iBoot adds (as `stela-loader`'s own oracle tests do).
fn admitted(tree: &mut DeviceTree) -> Vec<String> {
    let chip: u32 = 0x8112;
    for (name, value) in [
        ("chip-id", chip.to_le_bytes().to_vec()),
        ("board-id", 0x24u32.to_le_bytes().to_vec()),
        ("dram-base", 0x8_0000_0000u64.to_le_bytes().to_vec()),
        ("dram-size", (16u64 << 30).to_le_bytes().to_vec()),
    ] {
        tree.set_property("/chosen", name, value).unwrap();
    }
    stela_loader::aic::publish(tree, chip).unwrap();
    stela_loader::nvram::publish(tree).unwrap();
    if let Some(controller) = stela_loader::lock_regs::table(chip, None) {
        stela_loader::lock_regs::publish(tree, controller).unwrap();
    }
    if let Some(controller) = stela_loader::lock_regs::ioa_table(chip, None) {
        stela_loader::lock_regs::publish_ioa(tree, controller).unwrap();
    }
    stela_loader::darts::publish(tree).unwrap();
    stela_loader::dvfs::publish(tree, chip).unwrap();
    let mut hidden = hide_unmodeled(tree);
    stela_loader::gpu_dvfs::publish(tree, chip).unwrap();
    hidden.extend(hide_agx(tree));
    hidden
}

fn j473() -> DeviceTree {
    let directory = std::env::var("STELA_TEST_M2_DT_DIR").unwrap();
    DeviceTree::parse(&std::fs::read(format!("{directory}/j473ap.adt")).unwrap()).unwrap()
}

/// The boot's check: the board, its PMGR admission and the root complex's
/// placement.
fn boot_accepts(tree: &DeviceTree, hidden: &[String]) -> Result<(), String> {
    board_accepts_placing(tree, hidden, |board| {
        mount::pcie_placement(board).map_err(|error| error.to_string())
    })
}

/// The tree without the Wi-Fi path places; the boot's check runs.
#[test]
#[ignore = "oracle: STELA_TEST_M2_DT_DIR"]
fn mac_mini_m2_places_without_its_own_wifi_hardware() {
    let mut tree = j473();
    let hidden = admitted(&mut tree);
    let parsed = board::board(&tree.serialize()).unwrap();
    assert!(parsed.pcie.is_none());
    boot_accepts(&tree, &hidden).unwrap();
}

/// Test 5's stop: with the Wi-Fi path the root complex's last window and
/// the PMGR's fabric bridge for the root complex claimed the same bytes
/// ("bridge placement: Overlap"), which stopped every native Wi-Fi boot at
/// "Setting up the Mac's hardware". The boot's check sees it and leaves the
/// tree and hidden-device ledger as `--no-wifi-native` has them.
#[test]
#[ignore = "oracle: STELA_TEST_M2_DT_DIR"]
fn mac_mini_m2_wifi_path_that_does_not_place_falls_back() {
    for stage in [NativeWifi::Chip, NativeWifi::Port] {
        let mut tree = j473();
        let mut hidden = admitted(&mut tree);
        let mut edited = tree.clone();
        let mut edited_hidden = hidden.clone();
        admit_native_wifi(&mut edited, stage, &mut edited_hidden).unwrap();
        let error = boot_accepts(&edited, &edited_hidden).unwrap_err();
        assert!(error.contains("bridge placement"), "{stage:?}: {error}");
        let before = (tree.clone(), hidden.clone());
        let reason =
            admit_native_wifi_checked(&mut tree, stage, &mut hidden, boot_accepts).unwrap_err();
        assert!(reason.contains("bridge placement"), "{stage:?}: {reason}");
        assert_eq!((tree.clone(), hidden.clone()), before);
        boot_accepts(&tree, &hidden).unwrap();
    }
}
