//! Which file in the translation store's directory a boot may take as its
//! own when its translator has none.
//!
//! A pack is named after its translator, so a rebuild that changes what the
//! compiler emits renames the store's pack out from under it: the new
//! translator finds no file, and without a `spare.bin` it saves nothing all
//! boot. The file itself is worth more than its records — it is the
//! preallocated clusters a store needs, and the boot never grows a file —
//! so another translator's pack is taken by rename. Its records are no use
//! to the new translator, which the refill reads what it can of before the
//! file is taken.

use alloc::{format, string::String};

/// The extension every pack file carries.
pub const EXTENSION: &str = "pak";

/// The name of the pack to take for `ours` out of `entries`, each with its
/// size, or `None` when the directory holds nothing worth taking.
///
/// A candidate is a pack file that is not `ours` and is at least `least`
/// bytes. The size matters: a boot writes a pack only when the file is at
/// the store's bound, so a smaller one would leave the boot saving nothing
/// again, and the largest candidate wins so that the store's one big
/// preallocated file is taken whatever order the directory lists in.
pub fn adoptable(entries: &[(String, u64)], ours: &str, least: u64) -> Option<String> {
    let suffix = format!(".{EXTENSION}");
    entries
        .iter()
        .filter(|(name, size)| {
            *size >= least
                && name.len() > suffix.len()
                && name.to_ascii_lowercase().ends_with(&suffix)
                && !name.eq_ignore_ascii_case(ours)
        })
        .max_by_key(|(_, size)| *size)
        .map(|(name, _)| name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec, vec::Vec};

    fn entries(pairs: &[(&str, u64)]) -> Vec<(String, u64)> {
        pairs
            .iter()
            .map(|(name, size)| (name.to_string(), *size))
            .collect()
    }

    const GIB: u64 = 1 << 30;

    #[test]
    fn another_translators_pack_is_taken_by_its_size() {
        // The store as this machine had it: the old translator's 3 GiB pack
        // beside the files that are not packs at all.
        let store = entries(&[
            ("83b0ad34.pak", 3 * GIB),
            ("pipeline.bin", 64 << 20),
            ("store.cfg", 16),
            ("translations-previous", 4096),
        ]);
        assert_eq!(
            adoptable(&store, "9b60e04c.pak", 3 * GIB),
            Some("83b0ad34.pak".to_string())
        );
    }

    #[test]
    fn our_own_pack_is_never_taken() {
        let store = entries(&[("9b60e04c.pak", 3 * GIB)]);
        assert_eq!(adoptable(&store, "9b60e04c.pak", 3 * GIB), None);
    }

    #[test]
    fn a_pack_smaller_than_the_bound_is_not_taken() {
        // A boot writes only a file at the store's bound, so taking this one
        // would leave it saving nothing -- the very thing being fixed.
        let store = entries(&[("83b0ad34.pak", GIB)]);
        assert_eq!(adoptable(&store, "9b60e04c.pak", 3 * GIB), None);
    }

    #[test]
    fn the_largest_of_several_packs_wins_whatever_the_order() {
        for order in [
            [("aaaa0001.pak", GIB), ("bbbb0002.pak", 3 * GIB)],
            [("bbbb0002.pak", 3 * GIB), ("aaaa0001.pak", GIB)],
        ] {
            assert_eq!(
                adoptable(&entries(&order), "9b60e04c.pak", GIB),
                Some("bbbb0002.pak".to_string())
            );
        }
    }

    #[test]
    fn the_extension_is_matched_whatever_its_case() {
        let store = entries(&[("83b0ad34.PAK", 3 * GIB)]);
        assert_eq!(
            adoptable(&store, "9b60e04c.pak", 3 * GIB),
            Some("83b0ad34.PAK".to_string())
        );
        // A name that only ends in those letters is not a pack.
        let store = entries(&[("notapak", 3 * GIB)]);
        assert_eq!(adoptable(&store, "9b60e04c.pak", 3 * GIB), None);
    }

    #[test]
    fn an_empty_or_foreign_directory_offers_nothing() {
        assert_eq!(adoptable(&vec![], "9b60e04c.pak", 3 * GIB), None);
        let store = entries(&[("pipeline.bin", 64 << 20), ("store.cfg", 16)]);
        assert_eq!(adoptable(&store, "9b60e04c.pak", 3 * GIB), None);
    }
}
