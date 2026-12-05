//! EIP-8288 dependency evidence: wrapper verification and per-block proofs.
//!
//! Anvil runs in one of two modes. With no [`DependencyBackend`] installed it
//! trusts every dependency, as it always has. With one installed it behaves
//! like an EIP-8288 node: a transaction with dependencies is only accepted
//! through a mempool wrapper whose evidence verifies, and every mined block
//! carries one recursive proof of the block's deduplicated dependency list,
//! aggregated from that evidence and checked before the block commits.

use alloy_primitives::{B256, Bytes, keccak256};
use foundry_primitives::{
    Dependency, DependencyWrapper, TxFrame, WrapperContent, WrapperTransaction,
    deduplicate_and_sort, deps_hash,
};
use parking_lot::RwLock;
use serde::Serialize;
use std::{collections::HashMap, fmt::Debug, sync::Arc};

/// The proof system behind EIP-8288 dependencies (leanSPHINCS and leanVM).
pub trait DependencyBackend: Send + Sync + Debug {
    /// Whether `proof` (for leanSPHINCS, the signature) proves `dep`.
    fn verify_direct(&self, dep: &Dependency, proof: &[u8]) -> bool;

    /// Whether `proof` is a recursive proof of exactly `deps`, which are sorted
    /// and deduplicated: its public input is `get_deps_hash(deps)`.
    fn verify_recursive(&self, deps: &[Dependency], proof: &[u8]) -> bool;

    /// Builds one recursive proof of exactly `deps` from direct proofs and
    /// child recursive proofs. Together they cover every element of `deps`; a
    /// child may also cover dependencies outside `deps`, which the result must
    /// leave out.
    fn aggregate(
        &self,
        deps: &[Dependency],
        direct: &[(Dependency, Bytes)],
        children: &[(Vec<Dependency>, Bytes)],
    ) -> Result<Bytes, String>;
}

/// A block's EIP-8288 dependency proof and the header values derived from it.
///
/// TODO(EIP-8288): the header fields `dependency_proof_hash` and
/// `block_deps_hash` are not part of Anvil's block hash yet; they are only
/// served by `anvil_getDependencyProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockDependencyProof {
    /// Sorted, deduplicated dependencies of the block's transactions.
    pub deps: Vec<Dependency>,
    /// Recursive proof of `deps`; empty when `deps` is.
    pub proof: Bytes,
    /// `dependency_proof_hash = keccak256(proof)`.
    pub proof_hash: B256,
    /// `block_deps_hash = get_deps_hash(deps)`.
    pub deps_hash: B256,
}

/// Evidence a transaction was accepted with.
#[derive(Clone, Debug)]
struct Evidence {
    tx: TxFrame,
    content: Arc<WrapperContent>,
}

/// Dependency state shared by every clone of the node backend.
#[derive(Debug, Default)]
pub struct DependencyStore {
    backend: Option<Arc<dyn DependencyBackend>>,
    // ponytail: never pruned, like the rest of Anvil's in-memory history.
    evidence: RwLock<HashMap<B256, Evidence>>,
    blocks: RwLock<HashMap<B256, BlockDependencyProof>>,
}

impl DependencyStore {
    /// A store verifying with `backend`, or trusting every dependency without one.
    pub fn new(backend: Option<Arc<dyn DependencyBackend>>) -> Self {
        Self { backend, ..Default::default() }
    }

    /// Whether a backend is installed.
    pub const fn is_enforcing(&self) -> bool {
        self.backend.is_some()
    }

    /// Whether `tx` may enter the pool: it has no dependencies, no backend is
    /// installed, or it arrived in a verified wrapper.
    pub fn admits(&self, hash: B256, tx: &TxFrame) -> bool {
        !self.is_enforcing()
            || tx.dependencies().is_empty()
            || self.evidence.read().contains_key(&hash)
    }

    /// Checks `wrapper` and verifies its evidence, then records the evidence
    /// for each of its transactions. Returns the full transactions to submit.
    pub fn accept(&self, wrapper: &DependencyWrapper) -> Result<Vec<TxFrame>, String> {
        let backend = self.backend.as_ref().ok_or(
            "no dependency backend is installed; dependencies are trusted without a wrapper",
        )?;
        let known = self.evidence.read().clone();
        wrapper.check(|hash| known.get(&hash).map(|e| &e.tx)).map_err(|e| e.to_string())?;
        let verified = match &wrapper.content {
            WrapperContent::Direct { deps, proofs } => {
                deps.iter().zip(proofs).all(|(dep, proof)| backend.verify_direct(dep, proof))
            }
            WrapperContent::Recursive { deps, proof } => backend.verify_recursive(deps, proof),
        };
        if !verified {
            return Err("dependency wrapper evidence does not verify".into());
        }
        let content = Arc::new(wrapper.content.clone());
        let mut evidence = self.evidence.write();
        let mut full = Vec::new();
        for entry in &wrapper.transactions {
            let hash = entry.hash();
            let tx = match entry {
                WrapperTransaction::Full(tx) => {
                    full.push(tx.clone());
                    tx.clone()
                }
                WrapperTransaction::Hash(_) => known[&hash].tx.clone(),
            };
            evidence.insert(hash, Evidence { tx, content: content.clone() });
        }
        Ok(full)
    }

    /// Aggregates and verifies the proof for a block holding `txs`, or `None`
    /// without a backend. Fails when evidence is missing or does not aggregate,
    /// in which case the block must not be committed.
    pub fn prove_block<'a>(
        &self,
        txs: impl IntoIterator<Item = (B256, &'a TxFrame)>,
    ) -> Result<Option<BlockDependencyProof>, String> {
        let Some(backend) = &self.backend else { return Ok(None) };
        let evidence = self.evidence.read();
        let mut all = Vec::new();
        let mut contents = Vec::<Arc<WrapperContent>>::new();
        for (hash, tx) in txs {
            let deps = tx.dependencies();
            if deps.is_empty() {
                continue;
            }
            let found = evidence.get(&hash).ok_or_else(|| format!("no evidence for {hash}"))?;
            if !contents.iter().any(|c| Arc::ptr_eq(c, &found.content)) {
                contents.push(found.content.clone());
            }
            all.extend(deps);
        }
        let deps = deduplicate_and_sort(all);
        let proof = if deps.is_empty() {
            Bytes::new()
        } else {
            let mut direct = Vec::new();
            let mut children = Vec::new();
            for content in contents {
                match content.as_ref() {
                    WrapperContent::Direct { deps: wrapped, proofs } => {
                        for (dep, proof) in wrapped.iter().zip(proofs) {
                            if deps.binary_search(dep).is_ok()
                                && !direct.iter().any(|(d, _)| d == dep)
                            {
                                direct.push((*dep, proof.clone()));
                            }
                        }
                    }
                    WrapperContent::Recursive { deps: wrapped, proof } => {
                        children.push((wrapped.clone(), proof.clone()));
                    }
                }
            }
            let proof = backend.aggregate(&deps, &direct, &children)?;
            if !backend.verify_recursive(&deps, &proof) {
                return Err("aggregated block dependency proof does not verify".into());
            }
            proof
        };
        Ok(Some(BlockDependencyProof {
            proof_hash: keccak256(&proof),
            deps_hash: deps_hash(&deps),
            deps,
            proof,
        }))
    }

    /// Records the proof of the block `hash`.
    pub fn insert_block(&self, hash: B256, proof: BlockDependencyProof) {
        self.blocks.write().insert(hash, proof);
    }

    /// The proof of the block `hash`, if one was built.
    pub fn block(&self, hash: B256) -> Option<BlockDependencyProof> {
        self.blocks.read().get(&hash).cloned()
    }
}
