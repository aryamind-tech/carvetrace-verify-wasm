// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! SHA-256 Merkle tree primitives — the Rust port of
//! `io.carvetrace.verify.MerkleTree` (Java) and the §5.2 algorithm in
//! `OWP_SPECIFICATION.md`.
//!
//! Two operations:
//!
//! * [`compute_root`] — bottom-up build with the duplicate-last-on-odd rule.
//! * [`reconstruct_from_path`] — walk a wire-format sibling path
//!   (sequence of 33-byte `pos || sibling` pairs) starting from a seed leaf
//!   and return the root the path implies.
//!
//! Output is always 32 bytes. Both functions are deterministic and run in
//! constant memory plus O(N) hashing for `compute_root`.

use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest in bytes.
pub const HASH_LENGTH: usize = 32;

/// Length of a single sibling-path step on the wire (1 byte position + 32
/// bytes sibling hash).
pub const WIRE_STEP_BYTES: usize = 33;

/// Position byte for a LEFT sibling: hash as `SHA-256(sibling || current)`.
pub const POS_LEFT: u8 = 0x00;

/// Position byte for a RIGHT sibling: hash as `SHA-256(current || sibling)`.
pub const POS_RIGHT: u8 = 0x01;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MerkleError {
    #[error("leaf hashes must be exactly {expected} bytes, got {got} at index {index}")]
    BadLeafLength { expected: usize, got: usize, index: usize },

    #[error("leaf list must not be empty")]
    EmptyLeaves,

    #[error("sibling path length {got} is not a multiple of {step} bytes")]
    BadPathLength { got: usize, step: usize },

    #[error("sibling-path position byte must be 0x00 or 0x01, got 0x{0:02x}")]
    BadPositionByte(u8),
}

/// Compute the Merkle root over `leaves` per OWP §5.2.
///
/// * Single-leaf input returns a copy of the leaf (root of a one-node tree
///   is the node itself).
/// * Odd-length levels duplicate the last node before pairing.
/// * SHA-256(left || right) at every internal node.
///
/// `Err(MerkleError::EmptyLeaves)` if `leaves` is empty;
/// `Err(MerkleError::BadLeafLength)` if any entry is not 32 bytes.
pub fn compute_root(leaves: &[Vec<u8>]) -> Result<[u8; HASH_LENGTH], MerkleError> {
    if leaves.is_empty() {
        return Err(MerkleError::EmptyLeaves);
    }
    let mut level: Vec<[u8; HASH_LENGTH]> = Vec::with_capacity(leaves.len());
    for (i, leaf) in leaves.iter().enumerate() {
        if leaf.len() != HASH_LENGTH {
            return Err(MerkleError::BadLeafLength {
                expected: HASH_LENGTH,
                got: leaf.len(),
                index: i,
            });
        }
        let mut buf = [0u8; HASH_LENGTH];
        buf.copy_from_slice(leaf);
        level.push(buf);
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() { &level[i + 1] } else { &level[i] };
            next.push(hash_pair(left, right));
            i += 2;
        }
        level = next;
    }
    Ok(level[0])
}

/// Walk a wire-format sibling path from `seed_leaf` and return the
/// reconstructed root. Each step in `path` is exactly 33 bytes
/// (`pos || sibling`). The verifier compares the result against the
/// declared anchor; equality means the leaf is included in the tree.
pub fn reconstruct_from_path(
    seed_leaf: &[u8],
    path: &[u8],
) -> Result<[u8; HASH_LENGTH], MerkleError> {
    if seed_leaf.len() != HASH_LENGTH {
        return Err(MerkleError::BadLeafLength {
            expected: HASH_LENGTH,
            got: seed_leaf.len(),
            index: 0,
        });
    }
    if path.len() % WIRE_STEP_BYTES != 0 {
        return Err(MerkleError::BadPathLength {
            got: path.len(),
            step: WIRE_STEP_BYTES,
        });
    }
    let mut current = [0u8; HASH_LENGTH];
    current.copy_from_slice(seed_leaf);
    let mut offset = 0;
    while offset < path.len() {
        let pos = path[offset];
        let sibling = &path[offset + 1..offset + WIRE_STEP_BYTES];
        current = match pos {
            POS_LEFT => hash_pair(sibling, &current),
            POS_RIGHT => hash_pair(&current, sibling),
            other => return Err(MerkleError::BadPositionByte(other)),
        };
        offset += WIRE_STEP_BYTES;
    }
    Ok(current)
}

fn hash_pair(left: &[u8], right: &[u8]) -> [u8; HASH_LENGTH] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let digest = hasher.finalize();
    let mut out = [0u8; HASH_LENGTH];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(seed: u8) -> Vec<u8> {
        vec![seed; HASH_LENGTH]
    }

    #[test]
    fn single_leaf_root_equals_leaf() {
        let l = leaf(0x01);
        let root = compute_root(&[l.clone()]).unwrap();
        assert_eq!(&root[..], &l[..]);
    }

    #[test]
    fn two_leaves_hash_concat() {
        let l0 = leaf(0x01);
        let l1 = leaf(0x02);
        let root = compute_root(&[l0.clone(), l1.clone()]).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(&l0);
        hasher.update(&l1);
        let expected = hasher.finalize();
        assert_eq!(&root[..], &expected[..]);
    }

    #[test]
    fn odd_count_duplicates_last() {
        // Level 0: [L0, L1, L2] — odd → duplicate L2.
        // Level 1: [SHA(L0||L1), SHA(L2||L2)].
        // Root: SHA(P0||P1).
        let l0 = leaf(0x01);
        let l1 = leaf(0x02);
        let l2 = leaf(0x03);
        let p0 = hash_pair(&l0, &l1);
        let p1 = hash_pair(&l2, &l2);
        let expected = hash_pair(&p0, &p1);
        let root = compute_root(&[l0, l1, l2]).unwrap();
        assert_eq!(root, expected);
    }

    #[test]
    fn empty_leaf_list_rejected() {
        assert!(matches!(compute_root(&[]), Err(MerkleError::EmptyLeaves)));
    }

    #[test]
    fn wrong_length_leaf_rejected() {
        let bad = vec![0u8; 16];
        assert!(matches!(
            compute_root(&[bad]),
            Err(MerkleError::BadLeafLength { .. })
        ));
    }

    #[test]
    fn empty_path_returns_seed() {
        let seed = leaf(0x42);
        let result = reconstruct_from_path(&seed, &[]).unwrap();
        assert_eq!(&result[..], &seed[..]);
    }

    #[test]
    fn malformed_path_step_count_rejected() {
        let seed = leaf(0x01);
        let bad_path = vec![0u8; 32]; // not a multiple of 33
        assert!(matches!(
            reconstruct_from_path(&seed, &bad_path),
            Err(MerkleError::BadPathLength { .. })
        ));
    }

    #[test]
    fn bad_position_byte_rejected() {
        let seed = leaf(0x01);
        let mut step = vec![0u8; WIRE_STEP_BYTES];
        step[0] = 0x42; // not 0x00 or 0x01
        assert!(matches!(
            reconstruct_from_path(&seed, &step),
            Err(MerkleError::BadPositionByte(0x42))
        ));
    }

    #[test]
    fn wire_path_round_trip_two_leaf_tree() {
        // Build a two-leaf tree, manually construct the wire-format path that
        // proves leaf 0, and assert reconstruction lands at the root.
        let l0 = leaf(0x01);
        let l1 = leaf(0x02);
        let root = compute_root(&[l0.clone(), l1.clone()]).unwrap();
        // For leaf at index 0, the sibling sits to the right → POS_RIGHT.
        let mut path = vec![POS_RIGHT];
        path.extend_from_slice(&l1);
        let reconstructed = reconstruct_from_path(&l0, &path).unwrap();
        assert_eq!(reconstructed, root);
    }
}
