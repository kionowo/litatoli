//! Merkle checkpoints — transparency-log-style anchoring of the journal head.
//!
//! The chained log already detects tampering, deletion and reordering *given
//! the signer's key*. But if that key is later compromised, an attacker could
//! re-sign a whole fabricated log that is internally consistent. A
//! **checkpoint** defends against that: it commits a Merkle root over all
//! entries so far into a signed `checkpoint` evidence entry, which can then be
//! RFC 3161-timestamped. To pass off a fabricated history the attacker would
//! have to reproduce every past checkpoint's root at its already-timestamped
//! time — which a trusted timestamp makes impossible to backdate.
//!
//! The tree is BLAKE3 with domain separation (leaves prefixed `0x00`, internal
//! nodes `0x01`) to bar second-preimage attacks, and odd levels duplicate the
//! last node (a standard, unambiguous convention here because the leaf count
//! is fixed and recorded in the checkpoint).

use serde::{Deserialize, Serialize};

/// Payload of a `checkpoint` evidence entry (`evidence_type == "checkpoint"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckpointPayload {
    /// `blake3:<hex>` Merkle root over the covered entries' `blake3_signature`
    /// values, in seq order.
    pub merkle_root: String,
    /// Seq of the last covered entry (the entry immediately before this
    /// checkpoint).
    pub through_seq: u64,
    /// Number of covered entries.
    pub entry_count: u64,
}

/// Hash one leaf (domain-separated).
fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x00]);
    h.update(data);
    *h.finalize().as_bytes()
}

/// Hash an internal node from two children (domain-separated).
fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Compute the Merkle root over `leaves` as `blake3:<hex>`.
///
/// An empty input yields the domain-separated hash of nothing (`0x00` only),
/// so "zero entries" still has a well-defined, distinct root.
pub fn merkle_root(leaves: &[Vec<u8>]) -> String {
    if leaves.is_empty() {
        let empty = hash_leaf(&[]);
        return format!("blake3:{}", hex(&empty));
    }
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| hash_leaf(l)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            // Duplicate the last node when the level is odd.
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                level[i]
            };
            next.push(hash_node(&left, &right));
            i += 2;
        }
        level = next;
    }
    format!("blake3:{}", hex(&level[0]))
}

fn hex(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("sig-{i}").into_bytes()).collect()
    }

    #[test]
    fn deterministic_and_order_sensitive() {
        let a = merkle_root(&leaves(5));
        let b = merkle_root(&leaves(5));
        assert_eq!(a, b);

        let mut swapped = leaves(5);
        swapped.swap(1, 2);
        assert_ne!(merkle_root(&swapped), a, "root must depend on order");
    }

    #[test]
    fn count_sensitive() {
        assert_ne!(merkle_root(&leaves(4)), merkle_root(&leaves(5)));
        // The first 4 of a 5-leaf set yield the same root as a 4-leaf set
        // (prefix stability), but 5 differs from 4 (no extension collision).
        let five = leaves(5);
        assert_eq!(merkle_root(&leaves(4)), merkle_root(&five[..4]));
        assert_ne!(merkle_root(&five), merkle_root(&five[..4]));
    }

    #[test]
    fn empty_has_distinct_root() {
        let empty = merkle_root(&[]);
        assert!(empty.starts_with("blake3:"));
        assert_ne!(empty, merkle_root(&leaves(1)));
    }

    #[test]
    fn leaf_node_domain_separation() {
        // A single leaf's root must not equal a raw two-leaf duplication that
        // could otherwise collide without domain tags. Sanity: 1 leaf != 2
        // identical leaves.
        let one = merkle_root(&[b"x".to_vec()]);
        let two = merkle_root(&[b"x".to_vec(), b"x".to_vec()]);
        assert_ne!(one, two);
    }
}
