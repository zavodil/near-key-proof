//! Lookup of one key in a nearcore state trie, from a state root and the nodes a node recorded
//! while reading that key (`PartialState::TrieValues`). A node or value is found by the sha256 of
//! its bytes, so nothing in `nodes` is trusted: only what hashes to a reference on the path from
//! the root is ever read.

use crate::crypto::sha256;
use crate::types::CryptoHash;
use std::collections::BTreeMap;

/// The root of an empty trie.
const EMPTY_ROOT: CryptoHash = [0; 32];

const LEAF: u8 = 0;
const BRANCH_NO_VALUE: u8 = 1;
const BRANCH_WITH_VALUE: u8 = 2;
const EXTENSION: u8 = 3;

struct ValueRef {
    length: u32,
    hash: CryptoHash,
}

#[allow(clippy::large_enum_variant)]
enum Node {
    Leaf { key: Vec<u8>, value: ValueRef },
    Branch { value: Option<ValueRef>, children: [Option<CryptoHash>; 16] },
    Extension { key: Vec<u8>, child: CryptoHash },
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        if self.bytes.len() < len {
            return Err("trie node is truncated");
        }
        let (head, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn hash(&mut self) -> Result<CryptoHash, &'static str> {
        Ok(self.take(32)?.try_into().unwrap())
    }

    fn value_ref(&mut self) -> Result<ValueRef, &'static str> {
        Ok(ValueRef { length: self.u32()?, hash: self.hash()? })
    }

    fn vec(&mut self) -> Result<Vec<u8>, &'static str> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn children(&mut self) -> Result<[Option<CryptoHash>; 16], &'static str> {
        let mut bitmap = self.u16()?;
        let mut children = [None; 16];
        while bitmap != 0 {
            let index = bitmap.trailing_zeros() as usize;
            bitmap &= bitmap - 1;
            children[index] = Some(self.hash()?);
        }
        Ok(children)
    }
}

/// Decodes `RawTrieNodeWithSize`: the node, then its subtree's memory usage as `u64`.
fn decode_node(bytes: &[u8]) -> Result<Node, &'static str> {
    let mut reader = Reader { bytes };
    let node = match reader.take(1)?[0] {
        LEAF => Node::Leaf { key: reader.vec()?, value: reader.value_ref()? },
        BRANCH_NO_VALUE => Node::Branch { value: None, children: reader.children()? },
        BRANCH_WITH_VALUE => {
            let value = reader.value_ref()?;
            Node::Branch { value: Some(value), children: reader.children()? }
        }
        EXTENSION => Node::Extension { key: reader.vec()?, child: reader.hash()? },
        _ => return Err("unknown trie node type"),
    };
    reader.take(8)?;
    if !reader.bytes.is_empty() {
        return Err("trie node has trailing bytes");
    }
    Ok(node)
}

/// Nibbles of a key part stored in a leaf or an extension: the high nibble of the first byte
/// holds flags (0x1 odd length, 0x2 leaf), its low nibble is the first nibble when odd.
fn decode_nibbles(encoded: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (&first, rest) = encoded.split_first().ok_or("empty trie key part")?;
    let mut nibbles = Vec::with_capacity(1 + rest.len() * 2);
    if first & 0x10 != 0 {
        nibbles.push(first & 0x0f);
    }
    for byte in rest {
        nibbles.push(byte >> 4);
        nibbles.push(byte & 0x0f);
    }
    Ok(nibbles)
}

/// The value under `key` in the trie with root `root`, or `None` when the trie proves there is
/// none. Fails when `nodes` lack a node or value on the path.
pub fn lookup(
    root: &CryptoHash,
    key: &[u8],
    nodes: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, &'static str> {
    let by_hash: BTreeMap<CryptoHash, &[u8]> =
        nodes.iter().map(|bytes| (sha256(bytes), bytes.as_slice())).collect();
    let fetch = |hash: &CryptoHash| -> Result<&[u8], &'static str> {
        by_hash.get(hash).copied().ok_or("proof lacks a trie node on the path to the key")
    };
    let value = |value_ref: ValueRef| -> Result<Option<Vec<u8>>, &'static str> {
        let bytes = by_hash
            .get(&value_ref.hash)
            .copied()
            .ok_or("proof lacks the value of the key")?;
        if bytes.len() != value_ref.length as usize {
            return Err("value length differs from its reference");
        }
        Ok(Some(bytes.to_vec()))
    };

    let key: Vec<u8> = key.iter().flat_map(|byte| [byte >> 4, byte & 0x0f]).collect();
    let mut rest = key.as_slice();
    if *root == EMPTY_ROOT {
        return Ok(None);
    }
    let mut hash = *root;
    loop {
        match decode_node(fetch(&hash)?)? {
            Node::Leaf { key, value: value_ref } => {
                return if decode_nibbles(&key)? == rest { value(value_ref) } else { Ok(None) };
            }
            Node::Extension { key, child } => {
                let key = decode_nibbles(&key)?;
                if !rest.starts_with(&key) {
                    return Ok(None);
                }
                rest = &rest[key.len()..];
                hash = child;
            }
            Node::Branch { value: value_ref, children } => {
                let Some((&nibble, tail)) = rest.split_first() else {
                    return match value_ref {
                        Some(value_ref) => value(value_ref),
                        None => Ok(None),
                    };
                };
                match children[nibble as usize] {
                    Some(child) => {
                        rest = tail;
                        hash = child;
                    }
                    None => return Ok(None),
                }
            }
        }
    }
}
