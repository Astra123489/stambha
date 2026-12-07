//! The last lent Bluetooth controller's address, on the machine-state
//! partition.
//!
//! bluetoothd names the machine by its controller's address and the board's
//! system identifier, and keeps that name in the keychain. When it starts
//! with another it deletes its keychain items, the pairings' keys among
//! them, and exits ("New machine detected, need to clear our keychain and
//! restart", macOS 27.2). So a boot that lends no controller gives the model
//! the address of the last one lent, not one of its own.
//!
//! The region starts at [`OFFSET`] of the partition, after the RTC anchor,
//! and holds two [`SLOT_BYTES`] slots written in turn, so a torn write
//! leaves the other slot's address. Each slot begins with a record,
//! little-endian; the rest of the slot is zero:
//!
//! | Offset | Bytes | Field |
//! | --- | --- | --- |
//! | 0 | 8 | magic `STELABTA` |
//! | 8 | 8 | sequence, one more than the other slot's at the write |
//! | 16 | 6 | the address, in HCI order |
//! | 24 | 32 | SHA-256 of bytes 0..24 |
//!
//! A blank, foreign or torn slot holds no address.
use alloc::{vec, vec::Vec};
use stela_contracts::bytes::le64;
use stela_crypto::Sha256;
use stela_crypto::digest::Digest;
use stela_drivers::block::{BlockDevice, BlockError, Request};

/// Where the region starts in the machine-state partition.
pub const OFFSET: u64 = super::rtc_anchor::PARTITION_BYTES;
/// One slot: one block on 4096-byte devices, eight on 512-byte ones.
pub const SLOT_BYTES: usize = 4096;
/// The region's bytes: two slots.
pub const BYTES: u64 = 2 * SLOT_BYTES as u64;
/// The smallest machine-state partition that holds the region.
pub const PARTITION_BYTES: u64 = OFFSET + BYTES;
const MAGIC: &[u8; 8] = b"STELABTA";
const FIELDS: usize = 24;
const HASH: usize = 32;

/// The address the region holds, and where the next one goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saved {
    address: Option<[u8; 6]>,
    slot: usize,
    sequence: u64,
}

fn decode(slot: &[u8]) -> Option<(u64, [u8; 6])> {
    if &slot[..8] != MAGIC || Sha256::digest(&slot[..FIELDS])[..] != slot[FIELDS..FIELDS + HASH] {
        return None;
    }
    Some((le64(slot, 8), slot[16..22].try_into().ok()?))
}

fn encode(sequence: u64, address: [u8; 6]) -> Vec<u8> {
    let mut slot = vec![0; SLOT_BYTES];
    slot[..8].copy_from_slice(MAGIC);
    slot[8..16].copy_from_slice(&sequence.to_le_bytes());
    slot[16..22].copy_from_slice(&address);
    let digest = Sha256::digest(&slot[..FIELDS]);
    slot[FIELDS..FIELDS + HASH].copy_from_slice(&digest);
    slot
}

impl Saved {
    /// What `device`, the region alone, holds.
    pub fn read(device: &mut dyn BlockDevice) -> Result<Self, BlockError> {
        let block = device.identity().block_size as usize;
        if block == 0 || !SLOT_BYTES.is_multiple_of(block) {
            return Err(BlockError::Protocol(
                "the device's blocks do not divide a Bluetooth address slot",
            ));
        }
        let mut bytes = vec![0; BYTES as usize];
        device.read(0, &mut bytes)?;
        let newest = bytes
            .chunks(SLOT_BYTES)
            .enumerate()
            .filter_map(|(slot, bytes)| Some((slot, decode(bytes)?)))
            .max_by_key(|(_, (sequence, _))| *sequence);
        Ok(match newest {
            Some((slot, (sequence, address))) => Self {
                address: Some(address),
                slot: 1 - slot,
                sequence: sequence.wrapping_add(1),
            },
            None => Self {
                address: None,
                slot: 0,
                sequence: 1,
            },
        })
    }

    pub fn address(&self) -> Option<[u8; 6]> {
        self.address
    }

    /// Keep `address` on `device`, durably, unless it is the one held.
    /// Whether it was written.
    pub fn keep(
        &mut self,
        device: &mut dyn BlockDevice,
        address: [u8; 6],
    ) -> Result<bool, BlockError> {
        if self.address == Some(address) {
            return Ok(false);
        }
        let block = u64::from(device.identity().block_size.max(1));
        Request::Write {
            lba: (self.slot * SLOT_BYTES) as u64 / block,
            data: encode(self.sequence, address),
            durable: true,
        }
        .run(device)?;
        *self = Self {
            address: Some(address),
            slot: 1 - self.slot,
            sequence: self.sequence.wrapping_add(1),
        };
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stela_drivers::block::RamDisk;

    const FIRST: [u8; 6] = [1, 2, 3, 4, 5, 6];
    const SECOND: [u8; 6] = [6, 5, 4, 3, 2, 1];

    #[test]
    fn the_last_lent_address_survives_and_is_written_once() {
        for block in [512, 4096] {
            let mut disk = RamDisk::new("state", BYTES / u64::from(block), block);
            let mut saved = Saved::read(&mut disk).unwrap();
            assert_eq!(saved.address(), None);
            assert_eq!(saved.keep(&mut disk, FIRST), Ok(true));
            let written = disk.bytes.clone();
            let mut saved = Saved::read(&mut disk).unwrap();
            assert_eq!(saved.address(), Some(FIRST));
            assert_eq!(saved.keep(&mut disk, FIRST), Ok(false));
            assert!(disk.bytes == written);
            assert_eq!(saved.keep(&mut disk, SECOND), Ok(true));
            assert_eq!(Saved::read(&mut disk), Ok(saved));
            assert_eq!(saved.address(), Some(SECOND));
            // The newest torn: the one before it reads.
            disk.bytes[SLOT_BYTES + 16] ^= 1;
            assert_eq!(Saved::read(&mut disk).unwrap().address(), Some(FIRST));
            disk.bytes[0] ^= 1;
            assert_eq!(Saved::read(&mut disk).unwrap().address(), None);
        }
    }

    #[test]
    fn the_region_follows_the_rtc_anchor_inside_the_machine_state() {
        assert_eq!(OFFSET, 0xe1_2000);
        const { assert!(PARTITION_BYTES <= super::super::machine_state::MACHINE_STATE_BYTES) };
    }
}
