//! EIP-8288 mempool wrapper `[transactions, mode, content]` and the dependency digest.
//!
//! A wrapper carries frame transactions together with the evidence for their
//! dependencies: either one direct proof per dependency (mode 0, for
//! leanSPHINCS the signature itself) or a single recursive STARK over all of
//! them (mode 1). This module encodes and decodes wrappers and checks every
//! rule that does not need a cryptographic verifier; proof verification is left
//! to the caller.

use super::frame::{Dependency, TxFrame, dep};
use alloy_eips::{Decodable2718, Encodable2718};
use alloy_primitives::{B256, Bytes, keccak256};
use alloy_rlp::{BufMut, Decodable, Header};

/// `get_deps_hash(deps)`: the digest a dependency proof commits to.
///
/// TODO(EIP-8288): `DEPS_HASH` is still TBD upstream (the aggregation circuit
/// currently uses BLAKE2s, with BLAKE3 the leading replacement). Until it is
/// fixed this is Keccak-256 over `concat(data_hash || verification_key_hash)`.
pub fn deps_hash(deps: &[Dependency]) -> B256 {
    let mut buf = Vec::with_capacity(deps.len() * 64);
    for dep in deps {
        buf.extend_from_slice(dep.data_hash.as_slice());
        buf.extend_from_slice(dep.verification_key_hash.as_slice());
    }
    keccak256(buf)
}

/// EIP-8288 `deduplicate_and_sort`.
pub fn deduplicate_and_sort(mut deps: Vec<Dependency>) -> Vec<Dependency> {
    deps.sort_unstable();
    deps.dedup();
    deps
}

/// One wrapper entry: a full transaction, or the hash of one already broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrapperTransaction {
    /// The transaction itself.
    Full(TxFrame),
    /// A transaction sent in an earlier wrapper.
    Hash(B256),
}

impl WrapperTransaction {
    /// The transaction hash.
    pub fn hash(&self) -> B256 {
        match self {
            Self::Full(tx) => tx.trie_hash(),
            Self::Hash(hash) => *hash,
        }
    }
}

/// Wrapper evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrapperContent {
    /// Mode 0: `deps` with one proof each, in the same order.
    Direct {
        /// Sorted, deduplicated union of the transactions' dependencies.
        deps: Vec<Dependency>,
        /// `proofs[i]` proves `deps[i]`.
        proofs: Vec<Bytes>,
    },
    /// Mode 1: one recursive STARK whose public input is `get_deps_hash(deps)`.
    Recursive {
        /// Sorted, deduplicated union of the transactions' dependencies.
        deps: Vec<Dependency>,
        /// The dependency proof.
        proof: Bytes,
    },
}

/// Why a wrapper is malformed or inconsistent with its transactions.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WrapperError {
    /// The bytes are not a canonical wrapper encoding.
    #[error("malformed dependency wrapper: {0}")]
    Malformed(String),
    /// A hash entry names a transaction the receiver does not know.
    #[error("dependency wrapper names unknown transaction {0}")]
    UnknownTransaction(B256),
    /// `deps` is not the sorted, deduplicated union of the transactions' dependencies.
    #[error("dependency wrapper deps do not match its transactions")]
    DepsMismatch,
    /// Too many leanSPHINCS dependencies (`MAX_LEANSIG_DEPS_PER_WRAPPER`).
    #[error("{0} leanSPHINCS dependencies exceed MAX_LEANSIG_DEPS_PER_WRAPPER")]
    TooManySignatures(usize),
    /// A dependency uses a scheme other than leanSPHINCS.
    #[error("dependency scheme {0:#x} is not supported")]
    UnsupportedScheme(u8),
    /// Mode 0 needs exactly one proof per dependency.
    #[error("{proofs} proofs for {deps} dependencies")]
    ProofCount {
        /// Number of dependencies.
        deps: usize,
        /// Number of proofs.
        proofs: usize,
    },
    /// The recursive proof is larger than `MAX_DEPENDENCY_PROOF_BYTES`.
    #[error("dependency proof of {0} bytes exceeds MAX_DEPENDENCY_PROOF_BYTES")]
    ProofTooLarge(usize),
    /// A wrapper must carry at least one transaction.
    #[error("dependency wrapper carries no transaction")]
    Empty,
}

/// An EIP-8288 mempool wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyWrapper {
    /// The wrapped transactions.
    pub transactions: Vec<WrapperTransaction>,
    /// Their dependency evidence.
    pub content: WrapperContent,
}

impl DependencyWrapper {
    /// A mode-0 wrapper for `transactions`, with `proofs` keyed by dependency.
    /// Each dependency of the union must have a proof in `proofs`.
    pub fn direct(transactions: Vec<TxFrame>, proof_of: impl Fn(&Dependency) -> Bytes) -> Self {
        let deps = union_of(transactions.iter());
        let proofs = deps.iter().map(proof_of).collect();
        Self {
            transactions: transactions.into_iter().map(WrapperTransaction::Full).collect(),
            content: WrapperContent::Direct { deps, proofs },
        }
    }

    /// A mode-1 wrapper for `transactions` carrying one recursive `proof`.
    pub fn recursive(transactions: Vec<TxFrame>, proof: Bytes) -> Self {
        let deps = union_of(transactions.iter());
        Self {
            transactions: transactions.into_iter().map(WrapperTransaction::Full).collect(),
            content: WrapperContent::Recursive { deps, proof },
        }
    }

    /// The wrapper's declared dependency list.
    pub fn deps(&self) -> &[Dependency] {
        match &self.content {
            WrapperContent::Direct { deps, .. } | WrapperContent::Recursive { deps, .. } => deps,
        }
    }

    /// Checks every rule except proof verification. `resolve` returns the
    /// transaction behind a hash entry.
    pub fn check<'a>(
        &'a self,
        resolve: impl Fn(B256) -> Option<&'a TxFrame>,
    ) -> Result<(), WrapperError> {
        if self.transactions.is_empty() {
            return Err(WrapperError::Empty);
        }
        let mut txs = Vec::with_capacity(self.transactions.len());
        for entry in &self.transactions {
            match entry {
                WrapperTransaction::Full(tx) => txs.push(tx),
                WrapperTransaction::Hash(hash) => {
                    txs.push(resolve(*hash).ok_or(WrapperError::UnknownTransaction(*hash))?)
                }
            }
        }
        let deps = self.deps();
        if union_of(txs.into_iter()) != deps {
            return Err(WrapperError::DepsMismatch);
        }
        if let Some(bad) = deps.iter().find(|d| d.scheme != dep::LEANSPHINCS_SCHEME) {
            return Err(WrapperError::UnsupportedScheme(bad.scheme));
        }
        if deps.len() > dep::MAX_LEANSIG_DEPS_PER_WRAPPER {
            return Err(WrapperError::TooManySignatures(deps.len()));
        }
        match &self.content {
            WrapperContent::Direct { deps, proofs } if deps.len() != proofs.len() => {
                Err(WrapperError::ProofCount { deps: deps.len(), proofs: proofs.len() })
            }
            WrapperContent::Recursive { proof, .. }
                if proof.len() > dep::MAX_DEPENDENCY_PROOF_BYTES =>
            {
                Err(WrapperError::ProofTooLarge(proof.len()))
            }
            _ => Ok(()),
        }
    }

    /// RLP `[transactions, mode, content]`. A transaction entry is the 32-byte
    /// hash or the transaction's EIP-2718 encoding, as an RLP string.
    pub fn encode(&self) -> Vec<u8> {
        let txs: Vec<Bytes> = self
            .transactions
            .iter()
            .map(|entry| match entry {
                WrapperTransaction::Full(tx) => tx.encoded_2718().into(),
                WrapperTransaction::Hash(hash) => Bytes::copy_from_slice(hash.as_slice()),
            })
            .collect();
        let (mode, content) = match &self.content {
            WrapperContent::Direct { deps, proofs } => {
                (0u8, rlp_list(&[&deps_rlp(deps), &list_of(proofs)]))
            }
            WrapperContent::Recursive { deps, proof } => {
                (1u8, rlp_list(&[&deps_rlp(deps), &alloy_rlp::encode(proof)]))
            }
        };
        rlp_list(&[&list_of(&txs), &alloy_rlp::encode(mode), &content])
    }

    /// Decodes [`Self::encode`]'s output, rejecting trailing bytes.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, WrapperError> {
        let malformed = |e: alloy_rlp::Error| WrapperError::Malformed(e.to_string());
        let buf = &mut bytes;
        let mut outer = list_payload(buf).map_err(malformed)?;
        if !buf.is_empty() {
            return Err(WrapperError::Malformed("trailing bytes".into()));
        }
        let raw_txs: Vec<Bytes> = Decodable::decode(&mut outer).map_err(malformed)?;
        let mode = u8::decode(&mut outer).map_err(malformed)?;
        let mut content = list_payload(&mut outer).map_err(malformed)?;
        if !outer.is_empty() {
            return Err(WrapperError::Malformed("trailing wrapper fields".into()));
        }
        let mut transactions = Vec::with_capacity(raw_txs.len());
        for raw in raw_txs {
            transactions.push(if raw.len() == 32 {
                WrapperTransaction::Hash(B256::from_slice(&raw))
            } else {
                let mut slice = raw.as_ref();
                let tx = TxFrame::decode_2718(&mut slice)
                    .map_err(|e| WrapperError::Malformed(e.to_string()))?;
                if !slice.is_empty() {
                    return Err(WrapperError::Malformed("trailing transaction bytes".into()));
                }
                WrapperTransaction::Full(tx)
            });
        }
        let deps = decode_deps(&mut content).map_err(malformed)?;
        let wrapped = match mode {
            0 => WrapperContent::Direct {
                deps,
                proofs: Decodable::decode(&mut content).map_err(malformed)?,
            },
            1 => WrapperContent::Recursive {
                deps,
                proof: Decodable::decode(&mut content).map_err(malformed)?,
            },
            other => return Err(WrapperError::Malformed(format!("unknown mode {other}"))),
        };
        if !content.is_empty() {
            return Err(WrapperError::Malformed("trailing content fields".into()));
        }
        Ok(Self { transactions, content: wrapped })
    }
}

/// Sorted, deduplicated union of the dependencies of `txs`.
fn union_of<'a>(txs: impl Iterator<Item = &'a TxFrame>) -> Vec<Dependency> {
    deduplicate_and_sort(txs.flat_map(TxFrame::dependencies).collect())
}

fn rlp_list(items: &[&[u8]]) -> Vec<u8> {
    let payload_length = items.iter().map(|item| item.len()).sum();
    let mut out = Vec::with_capacity(payload_length + 9);
    Header { list: true, payload_length }.encode(&mut out);
    for item in items {
        out.put_slice(item);
    }
    out
}

fn list_of(items: &[Bytes]) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = items.iter().map(alloy_rlp::encode).collect();
    rlp_list(&encoded.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

/// `[scheme, data_hash, verification_key_hash]` per dependency.
fn deps_rlp(deps: &[Dependency]) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = deps
        .iter()
        .map(|d| {
            rlp_list(&[
                &alloy_rlp::encode(d.scheme),
                &alloy_rlp::encode(d.data_hash),
                &alloy_rlp::encode(d.verification_key_hash),
            ])
        })
        .collect();
    rlp_list(&encoded.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

fn list_payload<'a>(buf: &mut &'a [u8]) -> alloy_rlp::Result<&'a [u8]> {
    let header = Header::decode(buf)?;
    if !header.list {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    let (payload, rest) =
        buf.split_at_checked(header.payload_length).ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    Ok(payload)
}

fn decode_deps(buf: &mut &[u8]) -> alloy_rlp::Result<Vec<Dependency>> {
    let mut list = list_payload(buf)?;
    let mut deps = Vec::new();
    while !list.is_empty() {
        let mut item = list_payload(&mut list)?;
        let dep = Dependency {
            scheme: u8::decode(&mut item)?,
            data_hash: B256::decode(&mut item)?,
            verification_key_hash: B256::decode(&mut item)?,
        };
        if !item.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        deps.push(dep);
    }
    Ok(deps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::frame::tests::{triple, with_dependencies};

    fn leansig(data: u8, vk: u8) -> Vec<u8> {
        triple(dep::LEANSPHINCS_SCHEME, B256::repeat_byte(data), vk)
    }

    fn proof(dep: &Dependency) -> Bytes {
        Bytes::copy_from_slice(dep.verification_key_hash.as_slice())
    }

    fn two_txs() -> (TxFrame, TxFrame) {
        // Both share (0x01, 1); each also has its own.
        let mut b = with_dependencies(&[leansig(0x01, 1), leansig(0x03, 3)]);
        b.nonce += 1;
        (with_dependencies(&[leansig(0x01, 1), leansig(0x02, 2)]), b)
    }

    #[test]
    fn direct_and_recursive_wrappers_round_trip() {
        let (a, b) = two_txs();
        for wrapper in [
            DependencyWrapper::direct(vec![a.clone(), b.clone()], proof),
            DependencyWrapper::recursive(vec![a.clone(), b.clone()], Bytes::from_static(b"stark")),
        ] {
            // The shared dependency is listed once.
            assert_eq!(wrapper.deps().len(), 3);
            assert!(wrapper.deps().windows(2).all(|p| p[0] < p[1]));
            wrapper.check(|_| None).unwrap();
            assert_eq!(DependencyWrapper::decode(&wrapper.encode()).unwrap(), wrapper);
        }
    }

    #[test]
    fn hash_entries_resolve_against_known_transactions() {
        let (a, b) = two_txs();
        let mut wrapper = DependencyWrapper::direct(vec![a.clone(), b.clone()], proof);
        let hash = a.trie_hash();
        wrapper.transactions[0] = WrapperTransaction::Hash(hash);
        assert_eq!(wrapper.check(|_| None), Err(WrapperError::UnknownTransaction(hash)));
        wrapper.check(|h| (h == hash).then_some(&a)).unwrap();
        assert_eq!(DependencyWrapper::decode(&wrapper.encode()).unwrap(), wrapper);
    }

    #[test]
    fn inconsistent_wrappers_are_rejected() {
        let (a, b) = two_txs();
        let mut extra = DependencyWrapper::recursive(vec![a.clone(), b.clone()], Bytes::new());
        let WrapperContent::Recursive { deps, .. } = &mut extra.content else { unreachable!() };
        deps.pop();
        assert_eq!(extra.check(|_| None), Err(WrapperError::DepsMismatch));

        let mut short = DependencyWrapper::direct(vec![a.clone()], proof);
        let WrapperContent::Direct { proofs, .. } = &mut short.content else { unreachable!() };
        proofs.pop();
        assert_eq!(short.check(|_| None), Err(WrapperError::ProofCount { deps: 2, proofs: 1 }));

        let big = Bytes::from(vec![0; dep::MAX_DEPENDENCY_PROOF_BYTES + 1]);
        assert_eq!(
            DependencyWrapper::recursive(vec![a.clone()], big).check(|_| None),
            Err(WrapperError::ProofTooLarge(dep::MAX_DEPENDENCY_PROOF_BYTES + 1))
        );

        let many: Vec<_> = (0..=dep::MAX_LEANSIG_DEPS_PER_WRAPPER as u8)
            .map(|i| {
                let mut tx = with_dependencies(&[leansig(i + 1, 1)]);
                tx.nonce += i as u64;
                tx
            })
            .collect();
        assert_eq!(
            DependencyWrapper::direct(many, proof).check(|_| None),
            Err(WrapperError::TooManySignatures(dep::MAX_LEANSIG_DEPS_PER_WRAPPER + 1))
        );

        let empty = DependencyWrapper { transactions: vec![], ..short };
        assert_eq!(empty.check(|_| None), Err(WrapperError::Empty));
    }

    #[test]
    fn malformed_encodings_are_rejected() {
        let (a, _) = two_txs();
        let mut bytes = DependencyWrapper::direct(vec![a], proof).encode();
        bytes.push(0);
        assert!(DependencyWrapper::decode(&bytes).is_err());
        assert!(DependencyWrapper::decode(&[0xc0]).is_err());
    }

    #[test]
    fn deps_hash_binds_order_and_content() {
        let (a, b) = two_txs();
        let deps = DependencyWrapper::direct(vec![a, b], proof).deps().to_vec();
        let mut reversed = deps.clone();
        reversed.reverse();
        assert_ne!(deps_hash(&deps), deps_hash(&reversed));
        assert_eq!(deps_hash(&[]), keccak256([]));
    }
}
