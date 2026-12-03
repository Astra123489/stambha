// SPDX-License-Identifier: GPL-2.0-only
//! Contained, copy-on-write writes to an APFS container.
//!
//! The write paths are ported from linux-apfs-rw (commit e9bd164b,
//! <https://github.com/linux-apfs/linux-apfs-rw>), Copyright (C) 2018-2019
//! Ernesto A. Fernández <ernesto.mnd.fernandez@gmail.com>, GPL-2.0-only:
//! transactions and checkpoints (`transaction.c`), object copy-on-write
//! (`object.c`), B-tree insert, replace and remove with node splits
//! (`btree.c`, `node.c`), object maps, the space manager's chunk bitmaps,
//! internal pool and free queues (`spaceman.c`), and directory records and
//! inodes (`dir.c`, `inode.c`, `xfield.c`, `key.c`).
//!
//! Every change happens in memory first: modified nodes and objects are
//! copied to newly allocated blocks under a new transaction identifier, the
//! object maps, volume superblock and space manager follow, and only
//! [`Writer::commit`] writes anything. It writes the new blocks, the
//! ephemeral objects and checkpoint map into the free part of the checkpoint
//! rings, flushes, writes the new checkpoint's container superblock, flushes,
//! and finally copies it to block zero, as linux-apfs-rw does on unmount. No
//! block the previous checkpoint uses is written in place, so an interrupted
//! commit leaves that checkpoint intact.
//!
//! What is outside this writer's scope is refused before anything is
//! written: Fusion containers, encrypted or sealed volumes, snapshots,
//! containers not cleanly unmounted, unknown incompatible features and
//! structures it does not implement ([`WriteError::Refused`]).
use super::{ApfsError, Container, Volume, u16_at, u32_at, u64_at};
use crate::payload::WriteAt;
use alloc::string::String;
use core::fmt;

mod btree;
mod fs;
mod hash;
mod node;
mod spaceman;
mod txn;

pub use hash::name_hash;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The container could not be read or is malformed.
    Apfs(ApfsError),
    /// The device failed a write or a flush. The checkpoint that was
    /// current before the commit is intact.
    Io(String),
    /// The container, volume or request is outside what this writer
    /// implements, or its state makes writing unsafe. Nothing was written.
    Refused(String),
    /// A path or entry the request names does not exist.
    NotFound(String),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Apfs(error) => write!(f, "{error}"),
            Self::Io(what) => write!(f, "write failed: {what}"),
            Self::Refused(why) => write!(f, "APFS write refused: {why}"),
            Self::NotFound(what) => write!(f, "{what} not found"),
        }
    }
}

impl core::error::Error for WriteError {}

impl From<ApfsError> for WriteError {
    fn from(error: ApfsError) -> Self {
        Self::Apfs(error)
    }
}

pub type Result<T> = core::result::Result<T, WriteError>;

fn refused<T>(why: impl Into<String>) -> Result<T> {
    Err(WriteError::Refused(why.into()))
}

/// The on-disk structure contradicts what the writer expects of it.
fn malformed<T>(what: &'static str) -> Result<T> {
    Err(WriteError::Apfs(ApfsError::Malformed(what)))
}

fn le16(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16_at(bytes, at)?)
}

fn le32(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32_at(bytes, at)?)
}

fn le64(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64_at(bytes, at)?)
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// One transaction on one volume of a container. Changes stay in memory
/// until [`Writer::commit`]; dropping the writer discards them. After any
/// failed operation the writer refuses to commit.
pub struct Writer<D> {
    txn: txn::Txn<D>,
    failed: bool,
}

impl<D: WriteAt> Writer<D> {
    /// Start a transaction on `volume` of the container that starts
    /// `offset` bytes into `device`. `volume` comes from the reader
    /// ([`Container::volumes`]) on the same, unchanged device.
    pub fn open(device: D, offset: u64, volume: &Volume) -> Result<Self> {
        Ok(Self {
            txn: txn::Txn::open(device, offset, volume)?,
            failed: false,
        })
    }

    fn guard<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn check(&self) -> Result<()> {
        if self.failed {
            return refused("an earlier operation of this transaction failed");
        }
        Ok(())
    }

    /// Exchange the entries `name_a` and `name_b` of the directory at
    /// `dir_path`, as `renamex_np(a, b, RENAME_SWAP)` does within one
    /// directory: each directory record takes the other's inode and type,
    /// each inode's name field takes its new name, and the inodes' change
    /// time and the directory's change and modification times become
    /// `now_ns` (nanoseconds since 1970). Symbolic links in `dir_path` are
    /// refused rather than followed.
    pub fn swap_entries(
        &mut self,
        dir_path: &str,
        name_a: &str,
        name_b: &str,
        now_ns: u64,
    ) -> Result<()> {
        self.check()?;
        let result = fs::swap_entries(&mut self.txn, dir_path, name_a, name_b, now_ns);
        self.guard(result)
    }

    /// Create the directory `name` in the directory at `parent_path`;
    /// returns its inode number. For building test images.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_dir(&mut self, parent_path: &str, name: &str, now_ns: u64) -> Result<u64> {
        self.check()?;
        let result = fs::create(
            &mut self.txn,
            parent_path,
            name,
            fs::NewKind::Directory,
            now_ns,
        );
        self.guard(result)
    }

    /// Create the regular file `name` holding `data` in the directory at
    /// `parent_path`; returns its inode number. For building test images.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_file(
        &mut self,
        parent_path: &str,
        name: &str,
        data: &[u8],
        now_ns: u64,
    ) -> Result<u64> {
        self.check()?;
        let result = fs::create(
            &mut self.txn,
            parent_path,
            name,
            fs::NewKind::File(data),
            now_ns,
        );
        self.guard(result)
    }

    /// Commit the transaction: record this writer in the volume's
    /// modification history at `now_ns`, then write the new checkpoint.
    /// Returns the device.
    pub fn commit(self, now_ns: u64) -> Result<D> {
        self.check()?;
        self.txn.commit(now_ns)
    }
}

/// [`Writer::swap_entries`] in a transaction of its own, committed at once.
pub fn swap_entries<D: WriteAt>(
    device: D,
    offset: u64,
    volume: &Volume,
    dir_path: &str,
    name_a: &str,
    name_b: &str,
    now_ns: u64,
) -> Result<()> {
    let mut writer = Writer::open(device, offset, volume)?;
    writer.swap_entries(dir_path, name_a, name_b, now_ns)?;
    writer.commit(now_ns)?;
    Ok(())
}

/// The volume with role `role` of the container at `offset`, read fresh
/// for a [`Writer`].
pub fn volume_with_role<D: WriteAt>(device: &mut D, offset: u64, role: u16) -> Result<Volume> {
    Ok(Container::open(&mut *device, offset)?.volume_with_role(role)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apfs::{tests::fixture, volume::APFS_VOL_ROLE_PREBOOT};
    use crate::payload::ReadAt;
    use btree::TreeId;
    use core::cmp::Ordering;
    use node::{APFS_TYPE_DIR_REC, Node, j_id_type};

    /// The reader's in-memory fixture, writable.
    struct Memory(crate::apfs::tests::Memory);

    impl ReadAt for Memory {
        type Error = &'static str;
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn read_at(
            &mut self,
            offset: u64,
            buffer: &mut [u8],
        ) -> core::result::Result<(), Self::Error> {
            self.0.read_at(offset, buffer)
        }
    }

    impl WriteAt for Memory {
        fn write_at(&mut self, offset: u64, bytes: &[u8]) -> core::result::Result<(), Self::Error> {
            let start = offset as usize;
            let target = self
                .0
                .0
                .get_mut(start..start + bytes.len())
                .ok_or("past end")?;
            target.copy_from_slice(bytes);
            Ok(())
        }
        fn flush(&mut self) -> core::result::Result<(), Self::Error> {
            Ok(())
        }
    }

    fn fixture_txn(device: &mut Memory) -> txn::Txn<&mut Memory> {
        let volume = Container::open(&mut *device, 0)
            .unwrap()
            .volume_with_role(APFS_VOL_ROLE_PREBOOT)
            .unwrap();
        txn::Txn::open(device, 0, &volume).unwrap()
    }

    #[test]
    fn name_hashes_match_the_ones_apple_stored() {
        let mut device = Memory(fixture());
        let mut txn = fixture_txn(&mut device);
        let mut checked = 0;
        let all = |_: &[u8]| -> Result<Ordering> { Ok(Ordering::Greater) };
        txn.tree_scan(TreeId::Fs, &all, &mut |key, _| {
            if j_id_type(key)?.1 == APFS_TYPE_DIR_REC {
                let stored = le32(key, 8)?;
                let length = (stored & 0x3ff) as usize;
                let name = core::str::from_utf8(&key[12..12 + length - 1]).unwrap();
                assert_eq!(name_hash(name, true), Some(stored >> 10), "{name}");
                checked += 1;
            }
            Ok(true)
        })
        .unwrap();
        assert!(checked > 10, "{checked} names");
    }

    #[test]
    fn nodes_keep_their_records_through_the_compact_layout() {
        let mut device = Memory(fixture());
        let mut txn = fixture_txn(&mut device);
        let mut nodes = 0;
        for tree in [
            TreeId::NxOmap,
            TreeId::VolOmap,
            TreeId::Fs,
            TreeId::ExtentRef,
            TreeId::FreeQueue(1),
        ] {
            let kind = txn.kind(tree);
            let mut pending = alloc::vec![txn.root(tree).unwrap()];
            while let Some(id) = pending.pop() {
                let node = txn.read_node(tree, id).unwrap();
                let block = node.encode(txn.block_size, kind, id, 7).unwrap();
                let again = Node::parse(&block, kind).unwrap();
                assert_eq!(again.records, node.records);
                assert_eq!(
                    (again.flags, again.level, again.info),
                    (node.flags, node.level, node.info)
                );
                if !node.is_leaf() {
                    for index in 0..node.records.len() {
                        pending.push(node.child(index).unwrap());
                    }
                }
                nodes += 1;
            }
        }
        assert!(nodes >= 7, "{nodes} nodes");
    }
}
