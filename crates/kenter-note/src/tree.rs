//! The contract's tree, rebuilt from its leaves.
//!
//! A tree of fixed depth filled from the left. A position with no leaf
//! holds zero, and an empty subtree holds the hash of two empty subtrees
//! one level down. The wallet downloads every leaf and works out its own
//! note's path, so that no server learns which note is being spent.

use crate::{hash2, Field};

/// The deepest tree the contract allows.
pub const MAX_DEPTH: usize = 32;

/// The value of an empty subtree at each height: `[0]` is an empty leaf.
pub fn empty_subtrees(depth: usize) -> Vec<Field> {
    let mut out = vec![Field::ZERO];
    for i in 0..depth {
        out.push(hash2(&out[i], &out[i]));
    }
    out
}

/// The root over `leaves`, and the siblings of the leaf at `position` from
/// the bottom up when one is asked for.
///
/// `None` if the depth is out of range, the leaves do not fit, or the
/// position has no leaf.
pub fn root_and_path(depth: usize, leaves: &[Field], position: Option<usize>) -> Option<(Field, Vec<Field>)> {
    if depth == 0 || depth > MAX_DEPTH || (leaves.len() as u128) > (1u128 << depth) {
        return None;
    }
    if position.is_some_and(|p| p >= leaves.len()) {
        return None;
    }
    let empty = empty_subtrees(depth);
    let mut level = leaves.to_vec();
    let mut index = position.unwrap_or(0);
    let mut path = Vec::with_capacity(depth);
    for height in 0..depth {
        path.push(level.get(index ^ 1).copied().unwrap_or(empty[height]));
        let mut above = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            above.push(hash2(&pair[0], pair.get(1).unwrap_or(&empty[height])));
        }
        level = above;
        index >>= 1;
    }
    let root = level.first().copied().unwrap_or(empty[depth]);
    Some((root, if position.is_some() { path } else { Vec::new() }))
}

/// The root over `leaves`.
pub fn root(depth: usize, leaves: &[Field]) -> Option<Field> {
    root_and_path(depth, leaves, None).map(|(r, _)| r)
}

/// The root that a leaf, its position and its path lead to. What the
/// circuit computes; a path is right when this equals a root the contract
/// knows.
pub fn root_from_path(leaf: &Field, position: usize, path: &[Field]) -> Field {
    let mut node = *leaf;
    for (height, sibling) in path.iter().enumerate() {
        node = if (position >> height) & 1 == 1 { hash2(sibling, &node) } else { hash2(&node, sibling) };
    }
    node
}
