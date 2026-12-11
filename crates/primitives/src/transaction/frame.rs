//! EIP-8141 frame transaction (type `0x06`).
//!
//! A frame transaction decomposes a transaction into frames that validate it,
//! approve gas payment and execute user operations. It carries an explicit
//! `sender` and no outer ECDSA signature; authentication happens inside the
//! frames via the signature entries.
//!
//! Ported from the go-ethereum reference implementation (`core/types/tx_frame.go`
//! on `leekt/go-ethereum@fix/eip8141-frame-tx`), which the RLP field order, the
//! canonical signature hash and the gas rules below follow exactly.
//!
//! Author: taek <leekt216@gmail.com>

use alloy_consensus::{Transaction, Typed2718};
use alloy_eips::{
    Encodable2718,
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result},
    eip4844::{DATA_GAS_PER_BLOB, VERSIONED_HASH_VERSION_KZG},
    eip7702::SignedAuthorization,
};
use alloy_primitives::{
    Address, B256, Bytes, ChainId, Sealable, TxKind, U256, keccak256, private::alloy_rlp::Buf,
};
use alloy_rlp::{BufMut, Decodable, Encodable, Header, length_of_length};
use serde::{Deserialize, Serialize};

/// Transaction type id of an EIP-8141 frame transaction.
pub const FRAME_TX_TYPE_ID: u8 = 0x06;

/// Frame modes.
pub mod mode {
    /// Execute the frame as `ENTRY_POINT`.
    pub const DEFAULT: u8 = 0;
    /// Frame identifies as transaction validation; runs static.
    pub const VERIFY: u8 = 1;
    /// Execute the frame as `tx.sender`.
    pub const SENDER: u8 = 2;
    /// EIP-8288 dependency verification frame. Never executed: its data
    /// declares `(scheme, data_hash, verification_key_hash)` triples that the
    /// block's recursive STARK must prove.
    pub const DEP_VERIFY: u8 = 4;
}

/// EIP-8288 dependency schemes and limits.
pub mod dep {
    /// leanSPHINCS signature dependency.
    pub const LEANSPHINCS_SCHEME: u8 = 0x10;
    /// leanSTARK proof dependency. Reserved: a frame that uses it is invalid
    /// until EIP-8288 defines `get_deps_hash` for it.
    pub const LEANSTARK_SCHEME: u8 = 0x11;
    /// Byte length of one encoded triple.
    pub const TRIPLE_LENGTH: usize = 96;
    /// `MAX_DEPENDENCIES_PER_FRAME`.
    pub const MAX_DEPENDENCIES_PER_FRAME: usize = 256;
    /// `LEANSPHINCS_VERIFICATION_GAS`: the frame's `limits.execution` per triple.
    pub const LEANSPHINCS_VERIFICATION_GAS: u64 = 3000;
    /// `LEANSTARK_VERIFICATION_GAS`: also the per-triple `dependency_proof_gas`.
    pub const LEANSTARK_VERIFICATION_GAS: u64 = 30000;
    /// `MAX_SIGS_PER_TX`: mempool limit on deduplicated leanSPHINCS dependencies.
    pub const MAX_SIGS_PER_TX: usize = 16;
    /// `MAX_LEANSIG_DEPS_PER_WRAPPER`: leanSPHINCS dependencies one mempool wrapper may carry.
    pub const MAX_LEANSIG_DEPS_PER_WRAPPER: usize = 16;
    /// Size cap on a mode-1 wrapper's recursive proof.
    ///
    /// TODO(EIP-8288): no value is fixed upstream; 1 MiB is a placeholder that
    /// fits current leanVM proofs.
    pub const MAX_DEPENDENCY_PROOF_BYTES: usize = 1 << 20;
}

/// One EIP-8288 dependency `(scheme, data_hash, verification_key_hash)`.
///
/// Field order gives the triple ordering `deduplicate_and_sort` uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dependency {
    /// Verification scheme, the last byte of the 32-byte scheme word.
    pub scheme: u8,
    /// Message hash (leanSPHINCS) or public-inputs hash (leanSTARK).
    pub data_hash: B256,
    /// leanSPHINCS public key `PK.seed || PK.root`, or the STARK vk hash.
    pub verification_key_hash: B256,
}

/// Frame flags.
pub mod flags {
    /// The frame may approve payment.
    pub const APPROVE_PAYMENT: u8 = 0x1;
    /// The frame may approve execution.
    pub const APPROVE_EXECUTION: u8 = 0x2;
    /// Mask of both approval scopes.
    pub const APPROVE_EXECUTION_PAYMENT: u8 = 0x3;
    /// The frame is part of an atomic batch with the frame that follows it.
    pub const ATOMIC_BATCH: u8 = 0x4;
}

/// Signature schemes.
pub mod scheme {
    /// Not validated by the protocol; the frame code interprets the bytes.
    pub const ARBITRARY: u8 = 0x0;
    /// secp256k1, encoded `v || r || s` with `v` the recovery id.
    pub const SECP256K1: u8 = 0x1;
    /// P256, encoded `r || s || qx || qy`.
    pub const P256: u8 = 0x2;
}

/// Gas constants, following the EIP-8141 parameter tables.
pub mod gas {
    /// Base intrinsic cost of a frame transaction (EIP-2780 `TX_BASE_COST`).
    pub const INTRINSIC_COST: u64 = 12000;
    /// Cost per value-bearing frame with an explicit non-sender target
    /// (EIP-2780 `TX_VALUE_COST`).
    pub const VALUE_COST: u64 = 6000;
    /// Fixed per-frame cost (CALL overhead + receipt log entry).
    pub const PER_FRAME_COST: u64 = 475;
    /// Maximum number of frames in a frame transaction.
    pub const MAX_FRAMES: usize = 64;
    /// Exact calldata length of an expiry verifier frame.
    pub const EXPIRY_DATA_LENGTH: usize = 8;
    /// Cost of verifying a secp256k1 signature entry.
    pub const SIGNATURE_SECP256K1: u64 = 2800;
    /// Cost of verifying a P256 signature entry.
    pub const SIGNATURE_P256: u64 = 6700;
    /// Cost of a structurally-checked arbitrary signature entry.
    pub const SIGNATURE_ARBITRARY: u64 = 100;
    /// Token cost per non-zero byte (EIP-7623/7976).
    pub const TOKEN_PER_NON_ZERO_BYTE: u64 = 4;
    /// `STANDARD_TOKEN_COST` (EIP-7976), which params spells as the
    /// per-zero-byte cost.
    pub const STANDARD_TOKEN_COST: u64 = 4;
    /// `TOTAL_COST_FLOOR_PER_TOKEN` (EIP-7976).
    pub const COST_FLOOR_PER_TOKEN: u64 = 16;
    /// `TX_MAX_GAS_LIMIT` (EIP-7825): cap on the transaction's execution budget.
    pub const TX_MAX_GAS_LIMIT: u64 = 16_777_216;
    /// `CPSB` (EIP-8037): cost per state byte.
    pub const CPSB: u64 = 1530;
    /// `STATE_BYTES_PER_NEW_ACCOUNT` (EIP-8037).
    pub const STATE_BYTES_PER_NEW_ACCOUNT: u64 = 120;
    /// State gas charged when a value-bearing frame or `APPROVE` creates an
    /// account: `STATE_BYTES_PER_NEW_ACCOUNT * CPSB`.
    pub const NEW_ACCOUNT_STATE_GAS: u64 = STATE_BYTES_PER_NEW_ACCOUNT * CPSB;
    /// `MAX_VERIFY_GAS`: execution-gas budget of a public-mempool validation
    /// prefix, including signature verification.
    pub const MAX_VERIFY_GAS: u64 = 100_000;
    /// `MAX_VERIFY_STATE_GAS`: state-gas budget of a public-mempool validation
    /// prefix.
    pub const MAX_VERIFY_STATE_GAS: u64 = 500_000;

    // EIP-8250 keyed nonces.

    /// `KEYED_NONCE_FIRST_USE_STATE_GAS`: charged to the approving frame for every
    /// selected non-zero key whose slot is still absent.
    pub const KEYED_NONCE_FIRST_USE_STATE_GAS: u64 = 64 * 1530;
    /// `KEYED_NONCE_ACCESS_COST = COLD_STORAGE_ACCESS + STORAGE_WRITE`
    /// (EIP-8038): intrinsic and floor cost per selected key.
    pub const KEYED_NONCE_ACCESS_COST: u64 = 2100 + 10_000;
    /// `MAX_NONCE_KEYS`: most keys one envelope may select.
    pub const MAX_NONCE_KEYS: usize = 16;
    /// `MAX_NONCE_SEQ`: the exhausted sequence; a key at this value cannot advance.
    pub const MAX_NONCE_SEQ: u64 = u64::MAX;

    // EIP-8272 recent roots.

    /// `MAX_RECENT_ROOT_REFERENCES`.
    pub const MAX_RECENT_ROOT_REFERENCES: usize = 16;
    /// `RECENT_ROOT_LENGTH`: ring size per root source.
    pub const RECENT_ROOT_LENGTH: u64 = 8192;
    /// `RECENT_ROOT_USABLE_WINDOW`: `current_slot - slot` must be within `1..=8191`.
    pub const RECENT_ROOT_USABLE_WINDOW: u64 = 8191;
}

/// `ENTRY_POINT`: the caller of `DEFAULT` and `VERIFY` frames.
pub const ENTRY_POINT_ADDRESS: Address =
    Address::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa]);

/// `EXPIRY_VERIFIER`: where the canonical keyless deployment transaction
/// (synthetic sender `0xE514C70E18d981A9A72E83C30db9c13e05a50b97`, nonce 0)
/// creates the expiry verifier.
/// It is an ordinary contract, not a protocol predeploy.
pub const EXPIRY_VERIFIER_ADDRESS: Address =
    alloy_primitives::address!("0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf");

/// Canonical EIP-8141 expiry verifier runtime deployed at [`EXPIRY_VERIFIER_ADDRESS`].
pub const EXPIRY_VERIFIER_RUNTIME_CODE: &[u8] =
    &alloy_primitives::hex!("60083614600a575f5ffd5b5f3560c01c4211601657005b5f5ffd");

/// `NONCE_MANAGER` (EIP-8250): protocol-managed keyed-nonce storage.
pub const NONCE_MANAGER_ADDRESS: Address =
    alloy_primitives::address!("0x8250968C12e01A19d6F667b9B2F3b3A4d0e51cB7");

/// `NONCE_MANAGER_CODE` (EIP-8250): `revert(0, 0)`, so ordinary calls fail.
pub const NONCE_MANAGER_CODE: &[u8] = &alloy_primitives::hex!("60006000fd");

/// `RECENT_ROOT_ADDRESS` (EIP-8272): recent-root commitments and verification.
/// Upstream deploys it with a keyless transaction; the toolkit does not install
/// it, since its commitments need consensus slot numbers anvil does not track.
pub const RECENT_ROOT_ADDRESS: Address =
    alloy_primitives::address!("0x8272D9679689Ea2f307140CdF9002D27dC00Ffff");

/// EIP-8250 `slot(sender, nonce_key) = keccak256(left_pad_32(sender) || key)`.
pub fn keyed_nonce_slot(sender: Address, nonce_key: U256) -> B256 {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(sender.as_slice());
    preimage[32..].copy_from_slice(&nonce_key.to_be_bytes::<32>());
    keccak256(preimage)
}

/// EIP-8250 `nonce_keys_hash`: `keccak256(be32(len) || be32(k) for k in keys)`.
pub fn nonce_keys_hash(nonce_keys: &[U256]) -> B256 {
    let mut preimage = Vec::with_capacity(32 * (nonce_keys.len() + 1));
    preimage.extend_from_slice(&U256::from(nonce_keys.len() as u64).to_be_bytes::<32>());
    for key in nonce_keys {
        preimage.extend_from_slice(&key.to_be_bytes::<32>());
    }
    keccak256(preimage)
}

/// Which wire layout a frame transaction was decoded from, and therefore
/// re-encodes and hashes in.
///
/// The two layouts are distinguished on decode by the second payload item: a
/// scalar `nonce` (baseline) or the `nonce_keys` list (keyed-nonce). Each
/// transaction keeps the form it arrived in so its hash and canonical signature
/// hash never move.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FrameEnvelope {
    /// Pinned EIP-8141 master: `[chain_id, nonce, sender, frames, signatures,
    /// fees, blob_versioned_hashes]` with `fees` a sublist.
    #[default]
    Baseline,
    /// Current EIP-8250: `[chain_id, nonce_keys, nonce_seq, sender, frames,
    /// signatures, fees, blob_versioned_hashes]`, with nested `fees`.
    Keyed,
}

/// An EIP-8272 recent-root reference `[source_id, slot, root]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentRootReference {
    /// `keccak256(source_address || salt)`.
    pub source_id: B256,
    /// Consensus slot the root was written in.
    #[serde(with = "alloy_serde::quantity")]
    pub slot: u64,
    /// Opaque root committed by the source.
    pub root: B256,
}

impl RecentRootReference {
    /// `source_id = keccak256(source_address || salt)` (20 + 32 bytes).
    pub fn source_id(source_address: Address, salt: B256) -> B256 {
        let mut preimage = [0u8; 52];
        preimage[..20].copy_from_slice(source_address.as_slice());
        preimage[20..].copy_from_slice(salt.as_slice());
        keccak256(preimage)
    }

    /// `keccak256(RECENT_ROOT_ENTRY_DOMAIN || source_id || uint64_be(slot) || root)`.
    pub fn entry_hash(&self) -> B256 {
        Self::entry_hash_for(self.source_id, self.slot, self.root)
    }

    /// [`Self::entry_hash`] for explicit fields.
    pub fn entry_hash_for(source_id: B256, slot: u64, root: B256) -> B256 {
        let mut preimage = [0u8; 32 + 32 + 8 + 32];
        preimage[..32].copy_from_slice(keccak256(b"RECENT_ROOT_ENTRY").as_slice());
        preimage[32..64].copy_from_slice(source_id.as_slice());
        preimage[64..72].copy_from_slice(&slot.to_be_bytes());
        preimage[72..].copy_from_slice(root.as_slice());
        keccak256(preimage)
    }

    /// `keccak256(RECENT_ROOT_STORAGE_DOMAIN || source_id || uint64_be(slot mod
    /// RECENT_ROOT_LENGTH))`: the ring cell this reference names.
    pub fn storage_key(&self) -> B256 {
        Self::storage_key_for(self.source_id, self.slot)
    }

    /// [`Self::storage_key`] for explicit fields.
    pub fn storage_key_for(source_id: B256, slot: u64) -> B256 {
        let mut preimage = [0u8; 32 + 32 + 8];
        preimage[..32].copy_from_slice(keccak256(b"RECENT_ROOT_STORAGE").as_slice());
        preimage[32..64].copy_from_slice(source_id.as_slice());
        preimage[64..].copy_from_slice(&(slot % gas::RECENT_ROOT_LENGTH).to_be_bytes());
        keccak256(preimage)
    }

    /// Encodes one verifier-frame tuple (source id, big-endian slot, root).
    pub fn encode_calldata(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.source_id.as_slice());
        out.extend_from_slice(&self.slot.to_be_bytes());
        out.extend_from_slice(self.root.as_slice());
    }
}

/// A single frame within a frame transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Frame {
    /// Frame mode: 0 `DEFAULT`, 1 `VERIFY`, 2 `SENDER`, 3 `POST_TX`. Mode 3 is
    /// available to synthetic opcode contexts, but [`TxFrame::validate`] rejects
    /// it on the real wire path until POST_TX integration exists.
    pub mode: u8,
    /// Frame flags.
    pub flags: u8,
    /// Call target; `None` means `tx.sender`.
    pub target: Option<Address>,
    /// Execution gas limit allotted to this frame (`limits.execution`).
    pub gas_limit: u64,
    /// State gas limit allotted to this frame (`limits.state`, EIP-8037).
    #[serde(default)]
    pub state_gas_limit: u64,
    /// Value transferred by the frame. Only a `SENDER` frame may be non-zero.
    pub value: U256,
    /// Calldata supplied to the frame.
    pub data: Bytes,
}

impl Frame {
    /// Builds the current EIP-8272 verifier frame. Execution requires a canonical
    /// verifier deployment; upstream still leaves RECENT_ROOT_CODE TBD.
    pub fn recent_root_verifier(
        references: &[RecentRootReference],
        gas_limit: u64,
    ) -> Result<Self, FrameTxError> {
        if references.is_empty() || references.len() > gas::MAX_RECENT_ROOT_REFERENCES {
            return Err(FrameTxError::RecentRootTupleCount(references.len()));
        }
        let mut data = Vec::with_capacity(72 * references.len());
        for reference in references {
            reference.encode_calldata(&mut data);
        }
        Ok(Self {
            mode: mode::VERIFY,
            target: Some(RECENT_ROOT_ADDRESS),
            gas_limit,
            data: data.into(),
            ..Default::default()
        })
    }

    /// Returns the target after resolving a null target to `sender`.
    pub fn resolved_target(&self, sender: Address) -> Address {
        self.target.unwrap_or(sender)
    }

    /// Returns whether this is an EIP-8288 dependency verification frame.
    pub const fn is_dep_verify(&self) -> bool {
        self.mode == mode::DEP_VERIFY
    }

    /// The `(scheme, data_hash, verification_key_hash)` triples in `data`
    /// (EIP-8288 `frame.data_triples`). Trailing bytes short of a full triple
    /// are ignored; [`TxFrame::validate`] rejects such a frame.
    pub fn data_triples(&self) -> impl Iterator<Item = Dependency> + '_ {
        self.data.chunks_exact(dep::TRIPLE_LENGTH).map(|chunk| Dependency {
            scheme: chunk[31],
            data_hash: B256::from_slice(&chunk[32..64]),
            verification_key_hash: B256::from_slice(&chunk[64..96]),
        })
    }

    /// Returns whether this is an expiry verifier frame: a `VERIFY` frame
    /// targeting `EXPIRY_VERIFIER`. Frames in other modes that happen to target
    /// that address are ordinary calls into the contract.
    pub fn is_expiry_verifier(&self) -> bool {
        self.mode == mode::VERIFY && self.target == Some(EXPIRY_VERIFIER_ADDRESS)
    }

    /// Payload length of the nested `limits = [execution, state]` list.
    fn limits_payload_length(&self) -> usize {
        self.gas_limit.length() + self.state_gas_limit.length()
    }

    fn rlp_payload_length(&self) -> usize {
        let limits = self.limits_payload_length();
        self.mode.length()
            + self.flags.length()
            + target_rlp_length(self.target)
            + limits
            + length_of_length(limits)
            + self.value.length()
            + self.data.length()
    }
}

/// Encodes an optional target the way geth's `rlp:"nil"` pointer does: an
/// absent target is the empty string, a present one a 20-byte string.
fn encode_target(target: Option<Address>, out: &mut dyn BufMut) {
    match target {
        Some(address) => address.encode(out),
        None => out.put_u8(alloy_rlp::EMPTY_STRING_CODE),
    }
}

fn target_rlp_length(target: Option<Address>) -> usize {
    target.map_or(1, |address| address.length())
}

fn decode_target(buf: &mut &[u8]) -> alloy_rlp::Result<Option<Address>> {
    match buf.first() {
        None => Err(alloy_rlp::Error::InputTooShort),
        Some(&alloy_rlp::EMPTY_STRING_CODE) => {
            buf.advance(1);
            Ok(None)
        }
        _ => Address::decode(buf).map(Some),
    }
}

impl Encodable for Frame {
    fn encode(&self, out: &mut dyn BufMut) {
        Header { list: true, payload_length: self.rlp_payload_length() }.encode(out);
        self.mode.encode(out);
        self.flags.encode(out);
        encode_target(self.target, out);
        Header { list: true, payload_length: self.limits_payload_length() }.encode(out);
        self.gas_limit.encode(out);
        self.state_gas_limit.encode(out);
        self.value.encode(out);
        self.data.encode(out);
    }

    fn length(&self) -> usize {
        let payload_length = self.rlp_payload_length();
        payload_length + length_of_length(payload_length)
    }
}

impl Decodable for Frame {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = Header::decode_bytes(buf, true)?;
        let mode = u8::decode(&mut payload)?;
        let flags = u8::decode(&mut payload)?;
        let target = decode_target(&mut payload)?;
        let mut limits = Header::decode_bytes(&mut payload, true)?;
        let gas_limit = u64::decode(&mut limits)?;
        let state_gas_limit = u64::decode(&mut limits)?;
        if !limits.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        let this = Self {
            mode,
            flags,
            target,
            gas_limit,
            state_gas_limit,
            value: U256::decode(&mut payload)?,
            data: Bytes::decode(&mut payload)?,
        };
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(this)
    }
}

/// A signature entry within a frame transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameSignature {
    /// Signature scheme: 0 `ARBITRARY`, 1 `SECP256K1`, or 2 `P256`.
    pub scheme: u8,
    /// Empty (meaning `tx.sender`) or a 20-byte address.
    pub signer: Bytes,
    /// Empty (meaning the canonical signature hash) or a 32-byte digest.
    pub msg: Bytes,
    /// Raw signature bytes.
    pub signature: Bytes,
}

impl FrameSignature {
    /// Returns the signer address, defaulting to the transaction sender when no
    /// explicit signer is provided. Returns `None` for a malformed signer.
    pub fn resolved_signer(&self, sender: Address) -> Option<Address> {
        match self.signer.len() {
            0 => Some(sender),
            20 => Some(Address::from_slice(&self.signer)),
            _ => None,
        }
    }

    /// Gas cost of verifying this entry, or `None` for an unknown scheme.
    pub const fn verification_cost(&self) -> Option<u64> {
        match self.scheme {
            scheme::SECP256K1 => Some(gas::SIGNATURE_SECP256K1),
            scheme::P256 => Some(gas::SIGNATURE_P256),
            scheme::ARBITRARY => Some(gas::SIGNATURE_ARBITRARY),
            _ => None,
        }
    }

    fn rlp_payload_length(&self) -> usize {
        self.scheme.length() + self.signer.length() + self.msg.length() + self.signature.length()
    }
}

impl Encodable for FrameSignature {
    fn encode(&self, out: &mut dyn BufMut) {
        Header { list: true, payload_length: self.rlp_payload_length() }.encode(out);
        self.scheme.encode(out);
        self.signer.encode(out);
        self.msg.encode(out);
        self.signature.encode(out);
    }

    fn length(&self) -> usize {
        let payload_length = self.rlp_payload_length();
        payload_length + length_of_length(payload_length)
    }
}

impl Decodable for FrameSignature {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = Header::decode_bytes(buf, true)?;
        let this = Self {
            scheme: u8::decode(&mut payload)?,
            signer: Bytes::decode(&mut payload)?,
            msg: Bytes::decode(&mut payload)?,
            signature: Bytes::decode(&mut payload)?,
        };
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(this)
    }
}

/// An EIP-8141 frame transaction.
///
/// Field order matches the reference RLP payload exactly; changing it changes
/// both the transaction hash and the canonical signature hash. Two layouts are
/// supported, selected by [`Self::envelope`]; see [`FrameEnvelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxFrame {
    /// EIP-155 chain id.
    pub chain_id: U256,
    /// Replay-protection sequence: the sender nonce of a baseline envelope, or
    /// EIP-8250 `nonce_seq` of a keyed-nonce envelope.
    #[serde(with = "alloy_serde::quantity")]
    pub nonce: u64,
    /// EIP-8250 `nonce_keys`. Empty selects the sender's legacy account nonce;
    /// key 0 is an ordinary key. Only a keyed-nonce envelope may carry keys.
    #[serde(default)]
    pub nonce_keys: Vec<U256>,
    /// The declared sender. A frame transaction carries no outer signature, so
    /// this is authoritative and must never be recovered from one.
    pub sender: Address,
    /// The frames, executed in order.
    pub frames: Vec<Frame>,
    /// The signature entries.
    pub signatures: Vec<FrameSignature>,
    /// `fees.max_fee`: the total fee budget, in wei, for all execution,
    /// state and blob gas.
    ///
    /// The wire field is 256 bits, but local Alloy/REVM fee APIs use `u128`;
    /// [`Self::validate`] rejects values that cannot be represented locally.
    pub max_fee: U256,
    /// `fees.max_priority_fee_per_gas`.
    pub max_priority_fee_per_gas: U256,
    /// EIP-4844 blob versioned hashes.
    pub blob_versioned_hashes: Vec<B256>,
    /// The wire layout this transaction encodes and hashes in.
    #[serde(default)]
    pub envelope: FrameEnvelope,
}

/// The EIP-8141 fee budget of a transaction at one block's base fees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameFeeBudget {
    /// `base_fee_per_gas` of the including block.
    pub base_fee_per_gas: U256,
    /// `blob_gas * blob_base_fee`.
    pub blob_fee: U256,
    /// `max_gas * base_fee_per_gas + blob_fee`: the worst-case base-fee charge.
    pub required_max_fee: U256,
    /// `min(max_priority_fee_per_gas * max_gas, max_fee - required_max_fee)`.
    pub max_priority_fee: U256,
    /// `required_max_fee + max_priority_fee`: collected from the payer on approval.
    pub max_cost: U256,
    /// `base_fee_per_gas + max_priority_fee // max_gas`, what `GASPRICE` returns.
    pub gas_price: U256,
    max_priority_fee_per_gas: U256,
}

/// Final fee split of a settled frame transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameFeeSettlement {
    /// `gas_used * base_fee_per_gas + blob_fee`, burned.
    pub base_fee_paid: U256,
    /// Tip credited to the coinbase.
    pub priority_fee_paid: U256,
    /// Returned to the payer.
    pub payer_refund: U256,
}

impl FrameFeeBudget {
    /// Splits `max_cost` for the final `gas_used` (EIP-8141 settlement).
    ///
    /// With `gas_used <= max_gas`, `base_fee_paid <= required_max_fee <=
    /// max_cost`, so no part is negative and the payer never pays more than
    /// `max_fee`.
    pub fn settle(&self, gas_used: u64) -> FrameFeeSettlement {
        let gas_used = U256::from(gas_used);
        let base_fee_paid = gas_used * self.base_fee_per_gas + self.blob_fee;
        let priority_fee_paid = (self.max_priority_fee_per_gas * gas_used)
            .min(self.max_cost.saturating_sub(base_fee_paid));
        FrameFeeSettlement {
            base_fee_paid,
            priority_fee_paid,
            payer_refund: self.max_cost.saturating_sub(base_fee_paid + priority_fee_paid),
        }
    }
}

/// EIP-8250 key-set rules: at most `MAX_NONCE_KEYS`, strictly increasing.
/// `[]` selects the legacy account nonce; key `0` is an ordinary key.
fn validate_nonce_keys(keys: &[U256]) -> Result<(), FrameTxError> {
    if keys.len() > gas::MAX_NONCE_KEYS {
        return Err(FrameTxError::NonceKeyCount(keys.len()));
    }
    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(FrameTxError::NonceKeysNotIncreasing);
    }
    Ok(())
}

impl TxFrame {
    /// Whether this transaction uses the keyed-nonce (EIP-8250) layout.
    pub const fn is_keyed(&self) -> bool {
        matches!(self.envelope, FrameEnvelope::Keyed)
    }

    /// Whether replay protection runs on `NONCE_MANAGER` keys rather than the
    /// sender's account nonce (`nonce_keys != []`).
    pub fn uses_keyed_nonces(&self) -> bool {
        !self.nonce_keys.is_empty()
    }

    /// EIP-8250 `nonce_keys_hash(tx)`.
    pub fn nonce_keys_hash(&self) -> B256 {
        nonce_keys_hash(&self.nonce_keys)
    }

    /// Whether this is EIP-8250's single-use form: non-empty keys with
    /// `nonce_seq == MAX_NONCE_SEQ`.
    pub fn is_single_use(&self) -> bool {
        self.uses_keyed_nonces() && self.nonce == gas::MAX_NONCE_SEQ
    }

    fn encode_fees(&self, out: &mut dyn BufMut) {
        let payload_length = self.max_fee.length() + self.max_priority_fee_per_gas.length();
        Header { list: true, payload_length }.encode(out);
        self.max_fee.encode(out);
        self.max_priority_fee_per_gas.encode(out);
    }

    /// The RLP payload items in [`Self::envelope`] form, without the list
    /// header. With `elide`, every empty-`msg` signature's raw bytes are
    /// replaced by their length, as the canonical signature hash requires.
    fn payload_body(&self, elide: bool) -> Vec<u8> {
        let mut body = Vec::new();
        self.chain_id.encode(&mut body);
        if self.is_keyed() {
            self.nonce_keys.encode(&mut body);
        }
        self.nonce.encode(&mut body);
        self.sender.encode(&mut body);
        self.frames.encode(&mut body);
        if elide {
            let mut signatures = Vec::new();
            for sig in &self.signatures {
                if sig.msg.is_empty() {
                    let length = sig.signature.len() as u64;
                    let payload_length = sig.scheme.length()
                        + sig.signer.length()
                        + sig.msg.length()
                        + length.length();
                    Header { list: true, payload_length }.encode(&mut signatures);
                    sig.scheme.encode(&mut signatures);
                    sig.signer.encode(&mut signatures);
                    sig.msg.encode(&mut signatures);
                    length.encode(&mut signatures);
                } else {
                    sig.encode(&mut signatures);
                }
            }
            Header { list: true, payload_length: signatures.len() }.encode(&mut body);
            body.extend_from_slice(&signatures);
        } else {
            self.signatures.encode(&mut body);
        }
        self.encode_fees(&mut body);
        self.blob_versioned_hashes.encode(&mut body);
        body
    }

    fn rlp_payload_length(&self) -> usize {
        // ponytail: encodes once to measure; frame transactions are small.
        self.payload_body(false).len()
    }

    /// Encodes the RLP payload (without the type byte) in [`Self::envelope`] form.
    pub fn encode_payload(&self, out: &mut dyn BufMut) {
        let body = self.payload_body(false);
        Header { list: true, payload_length: body.len() }.encode(out);
        out.put_slice(&body);
    }

    fn payload_length_with_header(&self) -> usize {
        let payload_length = self.rlp_payload_length();
        payload_length + length_of_length(payload_length)
    }

    /// Decodes the RLP payload (without the type byte), accepting either layout.
    ///
    /// The second item decides: a scalar is the baseline `nonce`, a list is
    /// EIP-8250 `nonce_keys` and the remaining fields follow the keyed-nonce layout.
    pub fn decode_payload(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = Header::decode_bytes(buf, true)?;
        let chain_id = U256::decode(&mut payload)?;
        let keyed = match payload.first() {
            None => return Err(alloy_rlp::Error::InputTooShort),
            Some(&first) => first >= alloy_rlp::EMPTY_LIST_CODE,
        };
        let nonce_keys = if keyed {
            let nonce_keys = Vec::<U256>::decode(&mut payload)?;
            validate_nonce_keys(&nonce_keys)
                .map_err(|_| alloy_rlp::Error::Custom("invalid nonce_keys"))?;
            nonce_keys
        } else {
            Vec::new()
        };
        let nonce = u64::decode(&mut payload)?;
        let sender = Address::decode(&mut payload)?;
        let frames = Vec::<Frame>::decode(&mut payload)?;
        let signatures = Vec::<FrameSignature>::decode(&mut payload)?;
        let mut fees = Header::decode_bytes(&mut payload, true)?;
        let max_fee = U256::decode(&mut fees)?;
        let max_priority_fee_per_gas = U256::decode(&mut fees)?;
        if !fees.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        let this = Self {
            chain_id,
            nonce,
            nonce_keys,
            sender,
            frames,
            signatures,
            max_fee,
            max_priority_fee_per_gas,
            blob_versioned_hashes: Vec::<B256>::decode(&mut payload)?,
            envelope: if keyed { FrameEnvelope::Keyed } else { FrameEnvelope::Baseline },
        };
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        Ok(this)
    }

    /// EIP-8250 `nonce_calldata = rlp(nonce_keys) || priced_nonce_seq`, where
    /// the single-use `MAX_NONCE_SEQ` is exempt. Empty for a baseline
    /// envelope, whose scalar nonce is not data.
    fn envelope_calldata(&self) -> Vec<u8> {
        if !self.is_keyed() {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.nonce_keys.encode(&mut out);
        if !self.is_single_use() {
            self.nonce.encode(&mut out);
        }
        out
    }

    /// EIP-8250 `keyed_nonce_access_cost`, added to the intrinsic gas and the
    /// calldata floor.
    fn keyed_nonce_access_cost(&self) -> Option<u64> {
        (self.nonce_keys.len() as u64).checked_mul(gas::KEYED_NONCE_ACCESS_COST)
    }

    /// Computes the canonical signature hash.
    ///
    /// The raw signature bytes of every entry with an empty `msg` are replaced
    /// by their byte length, RLP-encoded as an unsigned integer: an entry
    /// signing the canonical hash does not commit to itself, but its length,
    /// and with it the intrinsic gas, is still committed.
    pub fn signature_hash(&self) -> B256 {
        let body = self.payload_body(true);
        let mut buf = Vec::with_capacity(body.len() + 10);
        buf.put_u8(FRAME_TX_TYPE_ID);
        Header { list: true, payload_length: body.len() }.encode(&mut buf);
        buf.extend_from_slice(&body);
        keccak256(&buf)
    }

    /// Every EIP-8288 dependency triple, duplicates included, in frame order
    /// (`dependency_triples(tx)`).
    pub fn dependency_triples(&self) -> impl Iterator<Item = Dependency> + '_ {
        self.frames.iter().filter(|frame| frame.is_dep_verify()).flat_map(Frame::data_triples)
    }

    /// EIP-8288 `dependencies(tx)`: every declared triple, with a zero
    /// `data_hash` standing for the canonical signature hash, deduplicated and
    /// sorted.
    pub fn dependencies(&self) -> Vec<Dependency> {
        let mut sig_hash = None;
        let mut deps = self
            .dependency_triples()
            .map(|mut dep| {
                if dep.data_hash.is_zero() {
                    dep.data_hash = *sig_hash.get_or_insert_with(|| self.signature_hash());
                }
                dep
            })
            .collect::<Vec<_>>();
        deps.sort_unstable();
        deps.dedup();
        deps
    }

    /// EIP-8288 `dependency_proof_gas(tx)`: `LEANSTARK_VERIFICATION_GAS` per
    /// declared triple, added to both the intrinsic gas and the calldata floor.
    pub fn dependency_proof_gas(&self) -> Option<u64> {
        (self.dependency_triples().count() as u64).checked_mul(dep::LEANSTARK_VERIFICATION_GAS)
    }

    /// Sum of all frame execution gas limits, or `None` on overflow.
    pub fn sum_frame_execution_gas(&self) -> Option<u64> {
        self.frames.iter().try_fold(0u64, |total, frame| total.checked_add(frame.gas_limit))
    }

    /// Sum of all frame state gas limits, or `None` on overflow.
    pub fn sum_frame_state_gas(&self) -> Option<u64> {
        self.frames.iter().try_fold(0u64, |total, frame| total.checked_add(frame.state_gas_limit))
    }

    /// Sum of all frame gas limits across both dimensions, or `None` on
    /// overflow.
    pub fn sum_frame_gas(&self) -> Option<u64> {
        self.sum_frame_execution_gas()?.checked_add(self.sum_frame_state_gas()?)
    }

    /// `TX_VALUE_COST` for every value-bearing frame whose explicitly named
    /// target is not the sender (EIP-2780): the recipient balance write and
    /// transfer log are priced statically.
    pub fn value_transfer_cost(&self) -> Option<u64> {
        let valued = self
            .frames
            .iter()
            .filter(|frame| {
                !frame.value.is_zero()
                    && frame.target.is_some()
                    && frame.target != Some(self.sender)
            })
            .count() as u64;
        valued.checked_mul(gas::VALUE_COST)
    }

    /// Total gas cost of verifying all signature entries, or `None` on overflow
    /// or an unknown scheme.
    pub fn signature_verification_cost(&self) -> Option<u64> {
        self.signatures
            .iter()
            .try_fold(0u64, |total, sig| total.checked_add(sig.verification_cost()?))
    }

    /// Weighted calldata-token count used by the standard intrinsic: one token
    /// per zero byte and `TOKEN_PER_NON_ZERO_BYTE` per non-zero byte.
    pub fn calldata_tokens(&self) -> Option<u64> {
        fn tokens_in(bytes: &[u8]) -> u64 {
            #[allow(clippy::naive_bytecount)] // not worth a dependency for calldata-sized inputs
            let zero = bytes.iter().filter(|b| **b == 0).count() as u64;
            zero + (bytes.len() as u64 - zero) * gas::TOKEN_PER_NON_ZERO_BYTE
        }

        let mut total = 0u64;
        for frame in &self.frames {
            total = total.checked_add(tokens_in(&frame.data))?;
        }
        for sig in &self.signatures {
            total = total.checked_add(tokens_in(&sig.signer))?.checked_add(tokens_in(&sig.msg))?;
            // Bytes elided from the canonical signature hash are priced as if
            // all non-zero, so their cost depends only on the committed length.
            let signature_tokens = if sig.msg.is_empty() {
                (sig.signature.len() as u64).checked_mul(gas::TOKEN_PER_NON_ZERO_BYTE)?
            } else {
                tokens_in(&sig.signature)
            };
            total = total.checked_add(signature_tokens)?;
        }
        total = total.checked_add(tokens_in(&self.envelope_calldata()))?;
        Some(total)
    }

    /// Uniform calldata-token count used by the EIP-7976 floor: every charged
    /// byte contributes `TOKEN_PER_NON_ZERO_BYTE` tokens, regardless of value.
    pub fn calldata_floor_tokens(&self) -> Option<u64> {
        let bytes = self
            .frames
            .iter()
            .try_fold(0u64, |total, frame| total.checked_add(frame.data.len() as u64))?;
        let bytes = self.signatures.iter().try_fold(bytes, |total, sig| {
            [&sig.signer, &sig.msg, &sig.signature]
                .into_iter()
                .try_fold(total, |total, field| total.checked_add(field.len() as u64))
        })?;
        let bytes = bytes.checked_add(self.envelope_calldata().len() as u64)?;
        bytes.checked_mul(gas::TOKEN_PER_NON_ZERO_BYTE)
    }

    /// `frame_tx_intrinsic_gas` in the EIP-2780 sense: derivable from the
    /// transaction fields alone, charged entirely in the execution dimension.
    pub fn intrinsic_gas(&self) -> Option<u64> {
        let base = self.intrinsic_base()?;
        base.checked_add(self.calldata_tokens()?.checked_mul(gas::STANDARD_TOKEN_COST)?)
    }

    /// The data-independent intrinsic base shared by the standard limit and the
    /// calldata floor: per-frame and base costs, signature verification, value
    /// transfers.
    fn intrinsic_base(&self) -> Option<u64> {
        (self.frames.len() as u64)
            .checked_mul(gas::PER_FRAME_COST)?
            .checked_add(gas::INTRINSIC_COST)?
            .checked_add(self.signature_verification_cost()?)?
            .checked_add(self.value_transfer_cost()?)?
            .checked_add(self.dependency_proof_gas()?)?
            .checked_add(self.keyed_nonce_access_cost()?)
    }

    /// Computes `(standard_gas_limit, calldata_floor_gas, max_gas)`.
    ///
    /// The standard limit is the intrinsic gas plus the sum of every frame's
    /// execution and state gas limits. The floor shares the intrinsic base but
    /// charges `COST_FLOOR_PER_TOKEN` against a uniform four-token count for
    /// every charged byte, and excludes frame gas. `max_gas` compares the floor
    /// with the declared state budgets added, since state gas never absorbs into
    /// the data floor.
    pub fn gas_limits(&self) -> Option<(u64, u64, u64)> {
        let base = self.intrinsic_base()?;
        let standard_tokens = self.calldata_tokens()?;
        let floor_tokens = self.calldata_floor_tokens()?;

        let standard = base
            .checked_add(standard_tokens.checked_mul(gas::STANDARD_TOKEN_COST)?)?
            .checked_add(self.sum_frame_gas()?)?;
        let floor = base.checked_add(floor_tokens.checked_mul(gas::COST_FLOOR_PER_TOKEN)?)?;
        let max_gas = standard.max(floor.checked_add(self.sum_frame_state_gas()?)?);
        Some((standard, floor, max_gas))
    }

    /// Maximum gas the transaction may consume, saturating to `u64::MAX` when
    /// the figures overflow. Overflow makes the transaction invalid, which
    /// validation reports separately; saturating here keeps the value monotonic
    /// so a block gas check rejects it either way.
    pub fn max_gas(&self) -> u64 {
        self.gas_limits().map_or(u64::MAX, |(_, _, max_gas)| max_gas)
    }

    /// Total blob gas the transaction consumes.
    pub const fn blob_gas(&self) -> u64 {
        DATA_GAS_PER_BLOB * self.blob_versioned_hashes.len() as u64
    }

    /// The fee budget at the given base fees, or `None` when the transaction
    /// is invalid for them (`max_fee < required_max_fee`) or its gas figures
    /// overflow.
    pub fn fee_budget(&self, base_fee_per_gas: u64, blob_base_fee: u128) -> Option<FrameFeeBudget> {
        let max_gas = U256::from(self.gas_limits()?.2);
        let base_fee_per_gas = U256::from(base_fee_per_gas);
        let blob_fee = U256::from(self.blob_gas()).checked_mul(U256::from(blob_base_fee))?;
        let required_max_fee = max_gas.checked_mul(base_fee_per_gas)?.checked_add(blob_fee)?;
        let headroom = self.max_fee.checked_sub(required_max_fee)?;
        let max_priority_fee = self.max_priority_fee_per_gas.saturating_mul(max_gas).min(headroom);
        Some(FrameFeeBudget {
            base_fee_per_gas,
            blob_fee,
            required_max_fee,
            max_priority_fee,
            max_cost: required_max_fee + max_priority_fee,
            // max_gas includes FRAME_TX_INTRINSIC_COST, so it is never zero.
            gas_price: base_fee_per_gas + max_priority_fee / max_gas,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
        })
    }

    /// Performs the static validity checks on the envelope (EIP-8141
    /// `validate_frame_tx`).
    ///
    /// This is everything that can be decided without touching state, so a
    /// malformed envelope can be rejected at the RPC boundary before it ever
    /// reaches the pool.
    pub fn validate(&self) -> Result<(), FrameTxError> {
        if self.frames.is_empty() || self.frames.len() > gas::MAX_FRAMES {
            return Err(FrameTxError::FrameCount(self.frames.len()));
        }
        let max_u128 = U256::from(u128::MAX);
        if self.max_priority_fee_per_gas > max_u128 {
            return Err(FrameTxError::MaxPriorityFeePerGasOverflow);
        }
        if self.max_fee > max_u128 {
            return Err(FrameTxError::MaxFeeOverflow);
        }
        // EIP-4844 blob constraints. The frame path does not run the ordinary
        // pre-check, so the versioned hashes have to be validated here.
        for (i, hash) in self.blob_versioned_hashes.iter().enumerate() {
            if hash[0] != VERSIONED_HASH_VERSION_KZG {
                return Err(FrameTxError::BlobHashVersion(i));
            }
        }

        match self.envelope {
            FrameEnvelope::Baseline => {
                // The scalar EIP-8141 layout has no nonce-key field.
                if self.uses_keyed_nonces() {
                    return Err(FrameTxError::KeyedNoncesOnBaselineEnvelope);
                }
                // EIP-8141: `tx.nonce < 2**64 - 1`, so the nonce can advance.
                if self.nonce == u64::MAX {
                    return Err(FrameTxError::NonceOverflow);
                }
            }
            FrameEnvelope::Keyed => {
                // EIP-8250 static rules.
                validate_nonce_keys(&self.nonce_keys)?;
                // `nonce_seq == MAX_NONCE_SEQ` is the single-use form, which
                // needs keys; the legacy domain cannot advance past it.
                if self.nonce_keys.is_empty() && self.nonce == gas::MAX_NONCE_SEQ {
                    return Err(FrameTxError::NonceSeqExhausted);
                }
            }
        }

        for sig in &self.signatures {
            match sig.scheme {
                scheme::SECP256K1 | scheme::P256 => {
                    if !sig.signer.is_empty() && sig.signer.len() != 20 {
                        return Err(FrameTxError::SignerLength(sig.signer.len()));
                    }
                }
                scheme::ARBITRARY => {
                    if !sig.signer.is_empty() {
                        return Err(FrameTxError::ArbitrarySignerNotEmpty);
                    }
                }
                other => return Err(FrameTxError::SignatureScheme(other)),
            }
            if !sig.msg.is_empty() && sig.msg.len() != 32 {
                return Err(FrameTxError::MsgLength(sig.msg.len()));
            }
        }

        let mut total_frame_gas = 0u64;
        let mut expiry_frames = 0;
        for (i, frame) in self.frames.iter().enumerate() {
            // ponytail: EIP-8288's DEP_VERIFY mode is accepted whenever frame
            // transactions are; add a separate activation bit if a profile ever
            // needs EIP-8141 without EIP-8288.
            if !matches!(frame.mode, mode::DEFAULT | mode::VERIFY | mode::SENDER | mode::DEP_VERIFY)
                || frame.flags >= 8
            {
                return Err(FrameTxError::ModeOrFlags { index: i });
            }
            if frame.mode != mode::SENDER && !frame.value.is_zero() {
                return Err(FrameTxError::ValueOnNonSenderFrame { index: i });
            }
            total_frame_gas = total_frame_gas
                .checked_add(frame.gas_limit)
                .and_then(|total| total.checked_add(frame.state_gas_limit))
                .ok_or(FrameTxError::GasOverflow)?;

            // Approval of execution is only allowed when the target is null or
            // the sender: nothing else may authorise the sender's execution.
            if frame.flags & flags::APPROVE_EXECUTION != 0
                && frame.target.is_some_and(|target| target != self.sender)
            {
                return Err(FrameTxError::ApproveExecutionTarget { index: i });
            }

            // An atomic batch flag requires a subsequent non-VERIFY frame.
            if frame.flags & flags::ATOMIC_BATCH != 0 {
                if frame.mode == mode::VERIFY {
                    return Err(FrameTxError::AtomicBatchOnVerify { index: i });
                }
                if self.frames.get(i + 1).is_none_or(|next| next.mode == mode::VERIFY) {
                    return Err(FrameTxError::AtomicBatchTerminator { index: i });
                }
            }

            if frame.is_dep_verify() && !self.dep_verify_frame_is_valid(i) {
                return Err(FrameTxError::MalformedDependencyFrame { index: i });
            }

            // A frame belongs to a batch when it or its predecessor carries the
            // flag; batch frames may not carry approval scope, which keeps the
            // approval context constant across a batch unroll.
            let in_batch = frame.flags & flags::ATOMIC_BATCH != 0
                || (i > 0 && self.frames[i - 1].flags & flags::ATOMIC_BATCH != 0);
            if in_batch && frame.flags & flags::APPROVE_EXECUTION_PAYMENT != 0 {
                return Err(FrameTxError::ApproveScopeInBatch { index: i });
            }

            // An expiry verifier frame must carry exactly an 8-byte deadline,
            // no flags and no state budget, and at most one may appear per
            // transaction.
            if frame.is_expiry_verifier() {
                expiry_frames += 1;
                if expiry_frames > 1 {
                    return Err(FrameTxError::MultipleExpiryFrames);
                }
                if frame.flags != 0
                    || frame.state_gas_limit != 0
                    || frame.data.len() != gas::EXPIRY_DATA_LENGTH
                {
                    return Err(FrameTxError::MalformedExpiryFrame { index: i });
                }
            }
        }

        // Overflowing gas figures make the transaction invalid.
        let (_, floor, _) = self.gas_limits().ok_or(FrameTxError::GasOverflow)?;

        // EIP-7825: the execution budget must fit the transaction gas cap.
        // State gas is excluded; it is bounded by block state-gas capacity.
        let execution_budget = self
            .intrinsic_gas()
            .and_then(|intrinsic| intrinsic.checked_add(self.sum_frame_execution_gas()?))
            .ok_or(FrameTxError::GasOverflow)?;
        if execution_budget.max(floor) > gas::TX_MAX_GAS_LIMIT {
            return Err(FrameTxError::GasCapExceeded);
        }
        Ok(())
    }

    /// EIP-8288 static constraints on the dependency verification frame at
    /// `index`.
    fn dep_verify_frame_is_valid(&self, index: usize) -> bool {
        let frame = &self.frames[index];
        let count = frame.data.len() / dep::TRIPLE_LENGTH;
        frame.data.len() % dep::TRIPLE_LENGTH == 0
            && (1..=dep::MAX_DEPENDENCIES_PER_FRAME).contains(&count)
            // leanSPHINCS is the only scheme currently valid; leanSTARK is reserved.
            && frame.data.chunks_exact(dep::TRIPLE_LENGTH).all(|chunk| {
                chunk[..31].iter().all(|b| *b == 0) && chunk[31] == dep::LEANSPHINCS_SCHEME
            })
            && frame.target.is_none()
            && frame.value.is_zero()
            && frame.flags == 0
            // Not an atomic batch terminator either.
            && (index == 0 || self.frames[index - 1].flags & flags::ATOMIC_BATCH == 0)
            && frame.gas_limit == count as u64 * dep::LEANSPHINCS_VERIFICATION_GAS
            && frame.state_gas_limit == 0
    }

    /// Validates every signature entry against the canonical signature hash.
    ///
    /// Call after [`TxFrame::validate`], which establishes the structural
    /// invariants this relies on.
    pub fn validate_signatures(&self) -> Result<(), FrameTxError> {
        let sig_hash = self.signature_hash();
        for (i, sig) in self.signatures.iter().enumerate() {
            if !self.validate_signature(sig, sig_hash) {
                return Err(FrameTxError::InvalidSignature { index: i });
            }
        }
        Ok(())
    }

    /// Validates a single signature entry against `sig_hash` (EIP-8141
    /// `validate_signature`). Reports whether the entry is structurally valid
    /// and, for protocol-validated schemes, cryptographically valid.
    pub fn validate_signature(&self, sig: &FrameSignature, sig_hash: B256) -> bool {
        // An empty msg signs the canonical hash; an explicit one must be a
        // non-zero 32-byte digest.
        let msg = match sig.msg.len() {
            0 => sig_hash,
            32 if sig.msg.iter().any(|b| *b != 0) => B256::from_slice(&sig.msg),
            _ => return false,
        };
        let Some(resolved) = sig.resolved_signer(self.sender) else { return false };

        match sig.scheme {
            scheme::SECP256K1 => verify_secp256k1(&sig.signature, msg, resolved),
            scheme::P256 => verify_p256(&sig.signature, msg, resolved),
            // An ARBITRARY entry is interpreted by the frame code, not the
            // protocol; it is only required to name no signer.
            scheme::ARBITRARY => sig.signer.is_empty(),
            _ => false,
        }
    }
}

/// secp256k1 group order, and its halved value for the low-s check.
const SECP256K1_N: U256 = U256::from_be_bytes(alloy_primitives::hex!(
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
));
/// P256 (secp256r1) group order.
const SECP256R1_N: U256 = U256::from_be_bytes(alloy_primitives::hex!(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
));

/// Verifies a secp256k1 entry, whose 65 bytes are encoded `v || r || s` with
/// `v` the recovery id (0 or 1) -- note this is *not* the usual `r || s || v`.
fn verify_secp256k1(signature: &[u8], msg: B256, resolved: Address) -> bool {
    if signature.len() != 65 {
        return false;
    }
    let v = signature[0];
    let r = U256::from_be_slice(&signature[1..33]);
    let s = U256::from_be_slice(&signature[33..65]);

    // r and s must be canonical, and s low. the recovery primitive silently
    // normalises a high s, so rejecting it here is what keeps malleable
    // signatures out rather than merely re-encoding them.
    if v > 1 || r.is_zero() || s.is_zero() || r >= SECP256K1_N || s > SECP256K1_N / U256::from(2u8)
    {
        return false;
    }

    // ecrecover expects `r || s`, with the recovery id passed separately.
    let mut rs = [0u8; 64];
    rs.copy_from_slice(&signature[1..65]);
    match evm2::precompiles::crypto().secp256k1_ecrecover(&rs, v, &msg.0) {
        // The returned word is keccak256(pubkey) whose low 20 bytes are the address.
        Ok(word) => Address::from_slice(&word[12..]) == resolved,
        Err(_) => false,
    }
}

/// Verifies a P256 entry, whose 128 bytes are encoded `r || s || qx || qy`.
fn verify_p256(signature: &[u8], msg: B256, resolved: Address) -> bool {
    if signature.len() != 128 {
        return false;
    }
    let r = U256::from_be_slice(&signature[0..32]);
    let s = U256::from_be_slice(&signature[32..64]);
    if r.is_zero() || s.is_zero() || r >= SECP256R1_N || s > SECP256R1_N / U256::from(2u8) {
        return false;
    }
    let qx = &signature[64..96];
    let qy = &signature[96..128];
    if qx.iter().chain(qy).all(|b| *b == 0) {
        return false;
    }
    // The signer address must be keccak256(qx || qy)[12..].
    if Address::from_slice(&keccak256(&signature[64..128])[12..]) != resolved {
        return false;
    }

    let (rs, public_key) = signature.split_at(64);
    evm2::precompiles::crypto().secp256r1_verify_signature(
        &msg.0,
        rs.try_into().expect("checked signature length"),
        public_key.try_into().expect("checked public key length"),
    )
}

/// Why a frame transaction envelope is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameTxError {
    /// The transaction has no frames, or more than `MAX_FRAMES`.
    #[error("invalid number of frames: {0}")]
    FrameCount(usize),
    /// `maxPriorityFeePerGas` cannot be represented by Alloy/REVM's fee API.
    #[error("maxPriorityFeePerGas exceeds u128::MAX")]
    MaxPriorityFeePerGasOverflow,
    /// `maxFee` exceeds the toolkit's local `u128` fee profile.
    #[error("maxFee exceeds u128::MAX")]
    MaxFeeOverflow,
    /// A blob versioned hash uses an unknown version byte.
    #[error("blob {0} has invalid hash version")]
    BlobHashVersion(usize),
    /// A baseline nonce of `2**64 - 1`, which can never be incremented.
    #[error("nonce must be below 2**64 - 1")]
    NonceOverflow,
    /// An EIP-8288 dependency verification frame broke a static constraint.
    #[error("malformed dependency verification frame {index}")]
    MalformedDependencyFrame {
        /// Index of the offending frame.
        index: usize,
    },
    /// A signer field that is neither empty nor a 20-byte address.
    #[error("invalid signer length: {0}")]
    SignerLength(usize),
    /// An `ARBITRARY` entry named a signer, which the protocol cannot resolve.
    #[error("ARBITRARY signature must have empty signer")]
    ArbitrarySignerNotEmpty,
    /// An unknown signature scheme.
    #[error("invalid signature scheme: {0}")]
    SignatureScheme(u8),
    /// A msg field that is neither empty nor a 32-byte digest.
    #[error("invalid msg length: {0}")]
    MsgLength(usize),
    /// A frame declared an unknown mode or reserved flag bits.
    #[error("frame {index} has invalid mode or flags")]
    ModeOrFlags {
        /// Index of the offending frame.
        index: usize,
    },
    /// Only a `SENDER` frame may transfer value.
    #[error("frame {index} has non-zero value on a non-SENDER frame")]
    ValueOnNonSenderFrame {
        /// Index of the offending frame.
        index: usize,
    },
    /// A frame claiming `APPROVE_EXECUTION` targeted something other than the sender.
    #[error("frame {index}: APPROVE_EXECUTION target must be the sender")]
    ApproveExecutionTarget {
        /// Index of the offending frame.
        index: usize,
    },
    /// A `VERIFY` frame cannot take part in an atomic batch.
    #[error("frame {index}: atomic batch on a VERIFY frame")]
    AtomicBatchOnVerify {
        /// Index of the offending frame.
        index: usize,
    },
    /// An atomic batch must be closed by a following non-`VERIFY` frame.
    #[error("frame {index}: atomic batch must be followed by a non-VERIFY frame")]
    AtomicBatchTerminator {
        /// Index of the offending frame.
        index: usize,
    },
    /// A frame inside an atomic batch carried approval scope flags.
    #[error("frame {index}: approval scope inside an atomic batch")]
    ApproveScopeInBatch {
        /// Index of the offending frame.
        index: usize,
    },
    /// At most one expiry verifier frame may appear per transaction.
    #[error("multiple expiry verifier frames")]
    MultipleExpiryFrames,
    /// An expiry verifier frame carried flags or a deadline of the wrong length.
    #[error("malformed expiry verifier frame {index}")]
    MalformedExpiryFrame {
        /// Index of the offending frame.
        index: usize,
    },
    /// A baseline (EIP-8141 master) envelope selected non-zero nonce keys.
    #[error("keyed nonces require the Keyed (EIP-8250) envelope")]
    KeyedNoncesOnBaselineEnvelope,
    /// Invalid number of tuples in an EIP-8272 verifier frame.
    #[error("recent-root verifier requires 1..=16 tuples, got {0}")]
    RecentRootTupleCount(usize),

    /// `nonce_keys` is longer than `MAX_NONCE_KEYS`.
    #[error("invalid number of nonce keys: {0}")]
    NonceKeyCount(usize),
    /// `nonce_keys` is not strictly increasing.
    #[error("nonce keys must be strictly increasing")]
    NonceKeysNotIncreasing,
    /// `nonce_seq == MAX_NONCE_SEQ` is the exhausted state.
    #[error("nonce_seq is exhausted")]
    NonceSeqExhausted,
    /// The declared gas figures do not fit in 64 bits.
    #[error("frame transaction gas overflow")]
    GasOverflow,
    /// The execution budget exceeds the EIP-7825 transaction gas cap.
    #[error("execution budget exceeds TX_MAX_GAS_LIMIT")]
    GasCapExceeded,
    /// A signature entry failed structural or cryptographic validation.
    #[error("signature {index} invalid")]
    InvalidSignature {
        /// Index of the offending entry.
        index: usize,
    },
}

impl Sealable for TxFrame {
    /// The transaction hash: `keccak256(0x06 || rlp(payload))`.
    fn hash_slow(&self) -> B256 {
        let mut buf = Vec::with_capacity(1 + self.payload_length_with_header());
        buf.put_u8(FRAME_TX_TYPE_ID);
        self.encode_payload(&mut buf);
        keccak256(&buf)
    }
}

impl Typed2718 for TxFrame {
    fn ty(&self) -> u8 {
        FRAME_TX_TYPE_ID
    }
}

impl Encodable2718 for TxFrame {
    fn encode_2718_len(&self) -> usize {
        1 + self.payload_length_with_header()
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        out.put_u8(FRAME_TX_TYPE_ID);
        self.encode_payload(out);
    }
}

impl Decodable2718 for TxFrame {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        if ty != FRAME_TX_TYPE_ID {
            return Err(Eip2718Error::UnexpectedType(ty));
        }
        Ok(Self::decode_payload(buf)?)
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        // A frame transaction is always typed; there is no legacy form.
        Err(Eip2718Error::UnexpectedType(FRAME_TX_TYPE_ID))
    }
}

/// Narrows a wire fee for Alloy's generic transaction accessors.
///
/// Accepted frame transactions are validated to fit exactly in `u128`; raw
/// callers may inspect an unvalidated envelope, so the public trait surface must
/// remain total rather than panic on malformed input.
fn saturating_fee_u128(value: U256) -> u128 {
    u128::try_from(value).unwrap_or(u128::MAX)
}

impl Transaction for TxFrame {
    fn chain_id(&self) -> Option<ChainId> {
        ChainId::try_from(self.chain_id).ok()
    }

    fn nonce(&self) -> u64 {
        self.nonce
    }

    /// A frame transaction has no explicit gas field; the limit is derived from
    /// the frames and signatures.
    fn gas_limit(&self) -> u64 {
        self.max_gas()
    }

    fn gas_price(&self) -> Option<u128> {
        None
    }

    /// The per-gas equivalent of the `max_fee` budget, `max_fee / max_gas`.
    ///
    /// A frame transaction has no per-gas cap; generic fee code uses this only
    /// for ordering and coarse base-fee checks. Exact eligibility is
    /// [`TxFrame::fee_budget`].
    fn max_fee_per_gas(&self) -> u128 {
        saturating_fee_u128(self.max_fee / U256::from(self.max_gas().max(1)))
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        Some(saturating_fee_u128(self.max_priority_fee_per_gas))
    }

    /// Blob gas is paid from the `max_fee` budget; there is no per-blob-gas cap.
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        None
    }

    fn priority_fee_or_price(&self) -> u128 {
        saturating_fee_u128(self.max_priority_fee_per_gas)
    }

    /// The `GASPRICE` value at `base_fee`.
    ///
    /// ponytail: this trait has no blob base fee, so blobs are priced at zero
    /// here and a blob transaction's tip can be overstated. Anvil settles from
    /// [`TxFrame::fee_budget`] with the real blob base fee.
    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        let Some(base_fee) = base_fee else { return self.max_fee_per_gas() };
        self.fee_budget(base_fee, 0)
            .map_or_else(|| self.max_fee_per_gas(), |budget| saturating_fee_u128(budget.gas_price))
    }

    fn is_dynamic_fee(&self) -> bool {
        true
    }

    /// A frame transaction has no single call target; each frame carries its
    /// own. It is never a create.
    fn kind(&self) -> TxKind {
        TxKind::Call(self.sender)
    }

    fn is_create(&self) -> bool {
        false
    }

    fn value(&self) -> U256 {
        U256::ZERO
    }

    /// A frame transaction has no top-level calldata; each frame carries its own.
    fn input(&self) -> &Bytes {
        static EMPTY: std::sync::LazyLock<Bytes> = std::sync::LazyLock::new(Bytes::new);
        &EMPTY
    }

    fn access_list(&self) -> Option<&alloy_eips::eip2930::AccessList> {
        None
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        Some(&self.blob_versioned_hashes)
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal single-frame transaction: a DEFAULT frame with no target.
    pub(crate) fn sample() -> TxFrame {
        TxFrame {
            chain_id: U256::from(31337u64),
            nonce: 7,
            sender: Address::repeat_byte(0x11),
            frames: vec![
                Frame {
                    mode: mode::VERIFY,
                    flags: flags::APPROVE_EXECUTION_PAYMENT,
                    target: None,
                    gas_limit: 50_000,
                    state_gas_limit: 0,
                    value: U256::ZERO,
                    data: Bytes::from_static(b"\x01\x02\x00\x03"),
                },
                Frame {
                    mode: mode::SENDER,
                    flags: 0,
                    target: Some(Address::repeat_byte(0x22)),
                    gas_limit: 21_000,
                    state_gas_limit: 200_000,
                    value: U256::from(1_000u64),
                    data: Bytes::new(),
                },
            ],
            signatures: vec![FrameSignature {
                scheme: scheme::SECP256K1,
                signer: Bytes::new(),
                msg: Bytes::new(),
                signature: Bytes::from(vec![0xAB; 65]),
            }],
            max_priority_fee_per_gas: U256::from(1_000_000_000u64),
            max_fee: U256::from(1_000_000_000_000_000u64),
            blob_versioned_hashes: vec![],
            ..Default::default()
        }
    }

    /// Pinned wire vector for the transaction built by `sample()`, under the
    /// master-spec envelope (`fees` and `limits` sublists). The previous
    /// go-ethereum cross-check (`leekt/go-ethereum@fix/eip8141-frame-tx`)
    /// implements the pinned envelope and predates this format; regenerate the
    /// cross-check once the reference adopts the new wire format. If the RLP
    /// field order, the null-target encoding or the sig-hash eliding drifts,
    /// this test breaks.
    const REFERENCE_RAW: &str = "06f8a6827a6907941111111111111111111111111111111111111111f3ce010380c482c35080808401020003e30280942222222222222222222222222222222222222222c782520883030d408203e880f848f846018080b841abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababcd87038d7ea4c68000843b9aca00c0";
    const REFERENCE_TX_HASH: &str =
        "0xf6b9fd7c5c3346c560d4d86ad2c9523fbc142e21af30c4eea11ea388c266c44f";
    const REFERENCE_SIG_HASH: &str =
        "0x797833ff65532b7d211f08b2c9e7a8b25c95c32c28c433469985381a111a13ad";

    #[test]
    fn encoding_matches_the_pinned_vector() {
        let tx = sample();

        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);
        assert_eq!(alloy_primitives::hex::encode(&encoded), REFERENCE_RAW);

        assert_eq!(tx.hash_slow(), REFERENCE_TX_HASH.parse::<B256>().unwrap());
        assert_eq!(tx.signature_hash(), REFERENCE_SIG_HASH.parse::<B256>().unwrap());
    }

    #[test]
    fn decoding_the_reference_vector_reproduces_the_transaction() {
        let raw = alloy_primitives::hex::decode(REFERENCE_RAW).unwrap();
        let decoded = TxFrame::decode_2718_exact(raw.as_slice()).unwrap();
        assert_eq!(decoded, sample());
    }

    /// A fully signed single-frame transaction over the master-spec envelope,
    /// signed with anvil's first dev key
    /// (`0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80`)
    /// over the canonical signature hash of `signed_sample()`. Encoded
    /// `v || r || s` with `v` the recovery id.
    const SIGNED_SIGNATURE: &str = "0070919c56324c176948ea60def9baa155ba38dda2c8c999308636050d610a692c64e155a671e61ae15558c18d5452af12c43b28541a9397818a99f890dc34c585";
    const SIGNED_RAW: &str = "06f87e827a698094f39fd6e51aad88f6f4ce6ab8827279cfffb92266cbca010380c482c350808080f848f846018080b8410070919c56324c176948ea60def9baa155ba38dda2c8c999308636050d610a692c64e155a671e61ae15558c18d5452af12c43b28541a9397818a99f890dc34c585cd87038d7ea4c68000843b9aca00c0";
    const SIGNED_SENDER: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const SIGNED_SIG_HASH: &str =
        "0x382aa586e0466231f5c725c8c245006757d256b0b8327521e7e6704313e3c4f5";

    /// [`sample`] in the keyed-nonce layout with two non-zero keys and one reference.
    fn keyed_sample() -> TxFrame {
        TxFrame {
            nonce_keys: vec![U256::from(1u64), U256::from(1u64) << 255],
            envelope: FrameEnvelope::Keyed,
            ..sample()
        }
    }

    /// Byte-exact current EIP-8250 envelope from `tools/frametx_keyed_vector.py`.
    const KEYED_RAW: &str = "06f8c9827a69e201a0800000000000000000000000000000000000000000000000000000000000000007941111111111111111111111111111111111111111f3ce010380c482c35080808401020003e30280942222222222222222222222222222222222222222c782520883030d408203e880f848f846018080b841abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababcd87038d7ea4c68000843b9aca00c0";

    #[test]
    fn rejects_legacy_flat_fee_root_envelope() {
        let legacy = alloy_primitives::hex::decode("06f9010f827a69e201a0800000000000000000000000000000000000000000000000000000000000000007941111111111111111111111111111111111111111f3ce010380c482c35080808401020003e30280942222222222222222222222222222222222222222c782520883030d408203e880f848f846018080b841ababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab843b9aca00847735940080c0f847f845a05151515151515151515151515151515151515151515151515151515151515151821234a05252525252525252525252525252525252525252525252525252525252525252").unwrap();
        assert!(TxFrame::decode_2718_exact(&legacy).is_err());
    }

    #[test]
    fn keyed_layout_round_trips_and_is_detected_by_the_second_item() {
        let tx = keyed_sample();
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);
        assert_eq!(alloy_primitives::hex::encode(&encoded), KEYED_RAW);
        let decoded = TxFrame::decode_2718_exact(&encoded).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(decoded.envelope, FrameEnvelope::Keyed);
        assert!(decoded.uses_keyed_nonces());
        // Second payload item is a list: 0xe2 = list of 34 bytes (two keys).
        assert_eq!(encoded[..1], [FRAME_TX_TYPE_ID]);
        let baseline = sample();
        let mut baseline_bytes = Vec::new();
        baseline.encode_2718(&mut baseline_bytes);
        assert_eq!(
            TxFrame::decode_2718_exact(&baseline_bytes).unwrap().envelope,
            FrameEnvelope::Baseline
        );
        // The two layouts of the same fields hash differently, on purpose.
        assert_ne!(tx.signature_hash(), baseline.signature_hash());
        assert_ne!(tx.hash_slow(), baseline.hash_slow());
    }

    #[test]
    fn keyed_empty_key_set_encodes_as_an_empty_list_and_is_legacy() {
        let tx = TxFrame { envelope: FrameEnvelope::Keyed, ..sample() };
        let encoded = tx.encoded_2718();
        let decoded = TxFrame::decode_2718_exact(&encoded).unwrap();
        assert_eq!(decoded, tx);
        assert!(decoded.nonce_keys.is_empty());
        assert!(!decoded.uses_keyed_nonces());
        assert_eq!(decoded.envelope, FrameEnvelope::Keyed);
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn keyed_static_rules() {
        let mut tx = keyed_sample();
        assert!(tx.validate().is_ok());

        tx.nonce_keys = vec![U256::from(2u64), U256::from(1u64)];
        assert_eq!(tx.validate(), Err(FrameTxError::NonceKeysNotIncreasing));
        tx.nonce_keys = vec![U256::from(1u64), U256::from(1u64)];
        assert_eq!(tx.validate(), Err(FrameTxError::NonceKeysNotIncreasing));
        // Key 0 is an ordinary key.
        tx.nonce_keys = vec![U256::ZERO, U256::from(1u64)];
        assert!(tx.validate().is_ok());
        tx.nonce_keys = (1..=17u64).map(U256::from).collect();
        assert_eq!(tx.validate(), Err(FrameTxError::NonceKeyCount(17)));
        // `nonce_seq == MAX` marks a single-use key set, which needs keys.
        tx.nonce_keys = vec![U256::from(1u64)];
        tx.nonce = u64::MAX;
        assert!(tx.validate().is_ok());
        assert!(tx.is_single_use());
        tx.nonce_keys = vec![];
        assert_eq!(tx.validate(), Err(FrameTxError::NonceSeqExhausted));
        tx.nonce = 0;
        // The baseline layout reserves `nonce == MAX`.
        let exhausted = TxFrame { nonce: u64::MAX, ..sample() };
        assert_eq!(exhausted.validate(), Err(FrameTxError::NonceOverflow));
        // The baseline layout cannot carry keyed nonces.
        let keyed = TxFrame { nonce_keys: vec![U256::from(1u64)], ..sample() };
        assert_eq!(keyed.validate(), Err(FrameTxError::KeyedNoncesOnBaselineEnvelope));
    }

    #[test]
    fn decoder_rejects_invalid_key_sets_with_valid_outer_rlp() {
        let raw = keyed_sample().encoded_2718();
        let payload = Header::decode_bytes(&mut &raw[1..], true).unwrap();
        let mut tail = payload;
        U256::decode(&mut tail).unwrap();
        let chain_length = payload.len() - tail.len();
        Vec::<U256>::decode(&mut tail).unwrap();
        for keys in [
            vec![U256::from(2u64), U256::from(1u64)],
            vec![U256::from(1u64), U256::from(1u64)],
            (1..=17u64).map(U256::from).collect(),
        ] {
            let mut body = payload[..chain_length].to_vec();
            keys.encode(&mut body);
            body.extend_from_slice(tail);
            let mut malformed = vec![FRAME_TX_TYPE_ID];
            Header { list: true, payload_length: body.len() }.encode(&mut malformed);
            malformed.extend_from_slice(&body);
            assert!(TxFrame::decode_2718_exact(&malformed).is_err(), "accepted keys: {keys:?}");
        }
    }

    #[test]
    fn keyed_envelope_fields_are_priced_as_data() {
        let baseline = sample();
        let legacy = TxFrame { envelope: FrameEnvelope::Keyed, ..sample() };
        // `rlp([]) || rlp(7)` = c0 07: two non-zero bytes, no key access.
        assert_eq!(
            legacy.calldata_tokens().unwrap(),
            baseline.calldata_tokens().unwrap() + 2 * gas::TOKEN_PER_NON_ZERO_BYTE
        );
        assert_eq!(legacy.keyed_nonce_access_cost(), Some(0));

        let keyed = TxFrame { nonce_keys: vec![U256::from(1u64)], ..legacy.clone() };
        assert_eq!(keyed.keyed_nonce_access_cost(), Some(gas::KEYED_NONCE_ACCESS_COST));
        assert_eq!(
            keyed.intrinsic_gas().unwrap(),
            legacy.intrinsic_gas().unwrap()
                + gas::KEYED_NONCE_ACCESS_COST
                + gas::TOKEN_PER_NON_ZERO_BYTE * gas::STANDARD_TOKEN_COST
        );
        // A single-use transaction omits `nonce_seq` from priced calldata.
        let single_use = TxFrame { nonce: u64::MAX, ..keyed.clone() };
        assert_eq!(single_use.envelope_calldata(), alloy_rlp::encode(&keyed.nonce_keys));
    }

    #[test]
    fn recent_root_verifier_uses_fixed_width_frame_calldata() {
        let reference = RecentRootReference {
            source_id: B256::repeat_byte(0x11),
            slot: 0x0102030405060708,
            root: B256::repeat_byte(0x22),
        };
        let frame = Frame::recent_root_verifier(&[reference, reference], 10_000).unwrap();
        assert_eq!(frame.mode, mode::VERIFY);
        assert_eq!(frame.target, Some(RECENT_ROOT_ADDRESS));
        assert_eq!((frame.flags, frame.state_gas_limit, frame.value), (0, 0, U256::ZERO));
        assert_eq!(frame.data.len(), 144);
        assert_eq!(&frame.data[..32], reference.source_id.as_slice());
        assert_eq!(&frame.data[32..40], &reference.slot.to_be_bytes());
        assert_eq!(&frame.data[40..72], reference.root.as_slice());
        assert_eq!(&frame.data[..72], &frame.data[72..]);
        assert!(Frame::recent_root_verifier(&[], 10_000).is_err());
        assert!(Frame::recent_root_verifier(&[reference; 17], 10_000).is_err());
        assert!(Frame::recent_root_verifier(&[reference; 16], 10_000).is_ok());
    }

    #[test]
    fn recent_root_derivations_follow_the_spec_layouts() {
        let source = Address::repeat_byte(0xab);
        let salt = B256::repeat_byte(0xcd);
        let mut preimage = Vec::new();
        preimage.extend_from_slice(source.as_slice());
        preimage.extend_from_slice(salt.as_slice());
        assert_eq!(RecentRootReference::source_id(source, salt), keccak256(&preimage));

        let reference = RecentRootReference {
            source_id: B256::repeat_byte(0x01),
            slot: gas::RECENT_ROOT_LENGTH + 5,
            root: B256::repeat_byte(0x02),
        };
        let mut entry = Vec::new();
        entry.extend_from_slice(keccak256(b"RECENT_ROOT_ENTRY").as_slice());
        entry.extend_from_slice(reference.source_id.as_slice());
        entry.extend_from_slice(&(gas::RECENT_ROOT_LENGTH + 5).to_be_bytes());
        entry.extend_from_slice(reference.root.as_slice());
        assert_eq!(reference.entry_hash(), keccak256(&entry));
        let mut key = Vec::new();
        key.extend_from_slice(keccak256(b"RECENT_ROOT_STORAGE").as_slice());
        key.extend_from_slice(reference.source_id.as_slice());
        key.extend_from_slice(&5u64.to_be_bytes()); // slot mod 8192
        assert_eq!(reference.storage_key(), keccak256(&key));

        let sender = Address::repeat_byte(0x33);
        let mut slot_preimage = [0u8; 64];
        slot_preimage[12..32].copy_from_slice(sender.as_slice());
        slot_preimage[63] = 9;
        assert_eq!(keyed_nonce_slot(sender, U256::from(9u64)), keccak256(slot_preimage));
    }

    /// The signed vector's envelope: one self-verifying frame, no state gas.
    fn signed_sample() -> TxFrame {
        TxFrame {
            chain_id: U256::from(31337u64),
            nonce: 0,
            sender: SIGNED_SENDER.parse().unwrap(),
            frames: vec![Frame {
                mode: mode::VERIFY,
                flags: flags::APPROVE_EXECUTION_PAYMENT,
                target: None,
                gas_limit: 50_000,
                state_gas_limit: 0,
                value: U256::ZERO,
                data: Bytes::new(),
            }],
            signatures: vec![FrameSignature {
                scheme: scheme::SECP256K1,
                signer: Bytes::new(),
                msg: Bytes::new(),
                signature: alloy_primitives::hex::decode(SIGNED_SIGNATURE)
                    .unwrap_or_else(|_| vec![0xAB; 65])
                    .into(),
            }],
            max_priority_fee_per_gas: U256::from(1_000_000_000u64),
            max_fee: U256::from(1_000_000_000_000_000u64),
            blob_versioned_hashes: vec![],
            ..Default::default()
        }
    }

    fn signed_vector() -> TxFrame {
        let raw = alloy_primitives::hex::decode(SIGNED_RAW).unwrap();
        TxFrame::decode_2718_exact(raw.as_slice()).unwrap()
    }

    #[test]
    fn accepts_the_reference_signed_transaction() {
        let tx = signed_vector();

        assert_eq!(tx, signed_sample());
        assert_eq!(tx.sender, SIGNED_SENDER.parse::<Address>().unwrap());
        assert_eq!(tx.signature_hash(), SIGNED_SIG_HASH.parse::<B256>().unwrap());

        tx.validate().expect("reference envelope must be valid");
        tx.validate_signatures().expect("reference signature must verify");
    }

    #[test]
    fn rejects_a_signature_over_a_different_hash() {
        // Flipping a byte the signature commits to moves the canonical hash, so
        // the recovered signer no longer matches the declared sender.
        let mut tx = signed_vector();
        tx.nonce += 1;
        assert_eq!(tx.validate_signatures(), Err(FrameTxError::InvalidSignature { index: 0 }));
    }

    #[test]
    fn rejects_a_signature_in_r_s_v_order() {
        // EIP-8141 encodes secp256k1 as v || r || s. Re-encoding the same
        // signature as r || s || v must not verify, or the port would silently
        // accept the wrong layout.
        let tx = signed_vector();
        let vrs = tx.signatures[0].signature.clone();
        let mut rsv = Vec::with_capacity(65);
        rsv.extend_from_slice(&vrs[1..65]);
        rsv.push(vrs[0]);

        let mut mutated = tx.clone();
        mutated.signatures[0].signature = rsv.into();
        // The sig hash elides these bytes, so the digest is unchanged and only
        // the layout differs.
        assert_eq!(mutated.signature_hash(), tx.signature_hash());
        assert!(mutated.validate_signatures().is_err());
    }

    #[test]
    fn rejects_a_high_s_signature() {
        // the recovery primitive silently normalises a high s; the low-s check is
        // what actually keeps malleable signatures out.
        let tx = signed_vector();
        let sig = tx.signatures[0].signature.clone();
        let s = U256::from_be_slice(&sig[33..65]);
        let flipped_s = SECP256K1_N - s;

        let mut malleable = Vec::with_capacity(65);
        malleable.push(sig[0] ^ 1); // the flipped s pairs with the other parity
        malleable.extend_from_slice(&sig[1..33]);
        malleable.extend_from_slice(&flipped_s.to_be_bytes::<32>());

        let mut mutated = tx.clone();
        mutated.signatures[0].signature = malleable.into();
        assert!(mutated.validate_signatures().is_err());
    }

    /// Daimo's first EIP-7951 vector, split as
    /// `msg || r || s || qx || qy`. EIP-8141 carries the last four words in
    /// the signature field and resolves the signer from `keccak256(qx || qy)`.
    const P256_VECTOR: &str = "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4da73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d604aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff37618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e";

    fn p256_vector() -> (FrameSignature, B256) {
        let input = alloy_primitives::hex::decode(P256_VECTOR).unwrap();
        let msg = B256::from_slice(&input[..32]);
        let resolved = Address::from_slice(&keccak256(&input[96..160])[12..]);
        let signature = FrameSignature {
            scheme: scheme::P256,
            signer: Bytes::copy_from_slice(resolved.as_slice()),
            msg: Bytes::new(),
            signature: Bytes::copy_from_slice(&input[32..]),
        };
        (signature, msg)
    }

    #[test]
    fn accepts_a_canonical_p256_wire_signature() {
        let (signature, canonical_hash) = p256_vector();
        assert!(sample().validate_signature(&signature, canonical_hash));
    }

    #[test]
    fn rejects_p256_wrong_hash_signer_and_wire_length() {
        let (signature, canonical_hash) = p256_vector();
        let tx = sample();

        assert!(!tx.validate_signature(&signature, B256::repeat_byte(0x42)));

        let mut wrong_signer = signature.clone();
        wrong_signer.signer = Bytes::from(vec![0x42; 20]);
        assert!(!tx.validate_signature(&wrong_signer, canonical_hash));

        let mut short = signature;
        short.signature = Bytes::copy_from_slice(&short.signature[..127]);
        assert!(!tx.validate_signature(&short, canonical_hash));
    }

    #[test]
    fn rejects_a_high_s_p256_signature_from_the_pinned_profile() {
        let (mut signature, canonical_hash) = p256_vector();
        let s = U256::from_be_slice(&signature.signature[32..64]);
        let high_s = SECP256R1_N - s;
        let mut high_s_signature = signature.signature.to_vec();
        high_s_signature[32..64].copy_from_slice(&high_s.to_be_bytes::<32>());
        signature.signature = high_s_signature.into();

        // EIP-7951 verifies both forms, but the toolkit's pinned EIP-8141
        // profile requires the unique low-s encoding before frame execution.
        assert!(!sample().validate_signature(&signature, canonical_hash));
    }

    #[test]
    fn validate_rejects_malformed_envelopes() {
        let base = signed_vector();

        let mut no_frames = base.clone();
        no_frames.frames.clear();
        assert_eq!(no_frames.validate(), Err(FrameTxError::FrameCount(0)));

        let mut too_many = base.clone();
        too_many.frames = vec![base.frames[0].clone(); gas::MAX_FRAMES + 1];
        assert_eq!(too_many.validate(), Err(FrameTxError::FrameCount(gas::MAX_FRAMES + 1)));

        let mut bad_mode = base.clone();
        bad_mode.frames[0].mode = 3;
        assert_eq!(bad_mode.validate(), Err(FrameTxError::ModeOrFlags { index: 0 }));

        // Only a SENDER frame may carry value.
        let mut valued_verify = base.clone();
        valued_verify.frames[0].value = U256::from(1u8);
        assert_eq!(valued_verify.validate(), Err(FrameTxError::ValueOnNonSenderFrame { index: 0 }));

        // APPROVE_EXECUTION may only target the sender.
        let mut foreign_approval = base.clone();
        foreign_approval.frames[0].target = Some(Address::repeat_byte(0x99));
        assert_eq!(
            foreign_approval.validate(),
            Err(FrameTxError::ApproveExecutionTarget { index: 0 })
        );

        // An atomic batch may not sit on a VERIFY frame.
        let mut batched_verify = base.clone();
        batched_verify.frames[0].flags |= flags::ATOMIC_BATCH;
        assert_eq!(batched_verify.validate(), Err(FrameTxError::AtomicBatchOnVerify { index: 0 }));

        // A batch flag on the last frame has no terminator.
        let mut dangling_batch = base.clone();
        dangling_batch.frames[0].mode = mode::SENDER;
        dangling_batch.frames[0].flags = flags::ATOMIC_BATCH;
        assert_eq!(
            dangling_batch.validate(),
            Err(FrameTxError::AtomicBatchTerminator { index: 0 })
        );

        // Scheme 3 is reserved. Alternative and post-quantum signatures must
        // be carried explicitly as ARBITRARY bytes and interpreted by frame
        // code.
        let mut reserved_scheme = base.clone();
        reserved_scheme.signatures[0].scheme = 3;
        assert_eq!(reserved_scheme.signatures[0].verification_cost(), None);
        assert_eq!(reserved_scheme.validate(), Err(FrameTxError::SignatureScheme(3)));

        let mut unknown_scheme = base.clone();
        unknown_scheme.signatures[0].scheme = 9;
        assert_eq!(unknown_scheme.validate(), Err(FrameTxError::SignatureScheme(9)));

        let mut named_arbitrary = base.clone();
        named_arbitrary.signatures[0].scheme = scheme::ARBITRARY;
        named_arbitrary.signatures[0].signer = Bytes::from(vec![0x11; 20]);
        assert_eq!(named_arbitrary.validate(), Err(FrameTxError::ArbitrarySignerNotEmpty));

        let mut bad_msg = base.clone();
        bad_msg.signatures[0].msg = Bytes::from(vec![0x11; 31]);
        assert_eq!(bad_msg.validate(), Err(FrameTxError::MsgLength(31)));

        // Blob count is fork-dependent and is enforced by the pool against the
        // active BlobParams, not by this fork-agnostic envelope validation.
        let mut fork_dependent_blob_count = base.clone();
        fork_dependent_blob_count.blob_versioned_hashes = vec![B256::repeat_byte(0x01); 7];
        fork_dependent_blob_count.validate().unwrap();

        // The unmodified vector must still pass, or the cases above prove nothing.
        base.validate().unwrap();
    }

    #[test]
    fn validate_rejects_fees_that_tx_env_cannot_represent() {
        let base = signed_vector();
        let overflow = U256::from(u128::MAX) + U256::ONE;

        let mut priority_overflow = base.clone();
        priority_overflow.max_priority_fee_per_gas = overflow;
        assert_eq!(priority_overflow.validate(), Err(FrameTxError::MaxPriorityFeePerGasOverflow));

        let mut max_fee_overflow = base.clone();
        max_fee_overflow.max_fee = overflow;
        assert_eq!(max_fee_overflow.validate(), Err(FrameTxError::MaxFeeOverflow));

        // A tip above the budget is not invalid: it is capped by `max_fee`.
        let mut max_supported = base;
        max_supported.max_priority_fee_per_gas = U256::from(u128::MAX);
        max_supported.max_fee = U256::from(u128::MAX);
        max_supported.validate().unwrap();
        assert_eq!(max_supported.max_priority_fee_per_gas(), Some(u128::MAX));
        assert_eq!(max_supported.max_fee_per_blob_gas(), None);
    }

    #[test]
    fn unvalidated_fee_accessors_saturate_instead_of_panicking() {
        let overflow = U256::from(u128::MAX) + U256::ONE;
        let tx = TxFrame {
            max_priority_fee_per_gas: overflow,
            max_fee: U256::MAX,
            ..Default::default()
        };

        assert_eq!(tx.max_priority_fee_per_gas(), Some(u128::MAX));
        assert_eq!(tx.max_fee_per_gas(), u128::MAX);
        assert_eq!(tx.priority_fee_or_price(), u128::MAX);
        assert_eq!(tx.effective_gas_price(Some(u64::MAX)), u128::MAX);
    }

    #[test]
    fn fee_budget_and_settlement_follow_the_spec() {
        let max_gas = sample().max_gas();
        let base_fee = 10u64;
        let required = U256::from(max_gas * base_fee);
        let budget_of = |max_fee: U256, prio: u64| {
            TxFrame { max_fee, max_priority_fee_per_gas: U256::from(prio), ..sample() }
                .fee_budget(base_fee, 0)
        };

        // `max_fee < required_max_fee` is invalid.
        assert_eq!(budget_of(required - U256::ONE, 0), None);

        // Headroom smaller than `prio * max_gas` caps the tip.
        let headroom = U256::from(max_gas / 2 + 3);
        let capped = budget_of(required + headroom, 1).unwrap();
        assert_eq!(capped.required_max_fee, required);
        assert_eq!(capped.max_priority_fee, headroom);
        assert_eq!(capped.max_cost, required + headroom);
        assert_eq!(capped.gas_price, U256::from(base_fee) + headroom / U256::from(max_gas));

        // Settling at half the gas: base fee burned, tip at `prio * gas_used`,
        // the rest refunded; the parts sum to `max_cost`.
        let gas_used = max_gas / 2;
        let settled = capped.settle(gas_used);
        assert_eq!(settled.base_fee_paid, U256::from(gas_used * base_fee));
        assert_eq!(settled.priority_fee_paid, U256::from(gas_used));
        assert_eq!(
            settled.base_fee_paid + settled.priority_fee_paid + settled.payer_refund,
            capped.max_cost
        );

        // At full use the tip is the capped budget, not `prio * max_gas`.
        let full = capped.settle(max_gas);
        assert_eq!(full.priority_fee_paid, headroom);
        assert_eq!(full.payer_refund, U256::ZERO);

        // Blob fees are part of the required budget and are burned.
        let blobs = TxFrame {
            max_fee: U256::MAX >> 130,
            blob_versioned_hashes: vec![B256::repeat_byte(VERSIONED_HASH_VERSION_KZG)],
            ..sample()
        };
        let budget = blobs.fee_budget(base_fee, 7).unwrap();
        assert_eq!(budget.blob_fee, U256::from(DATA_GAS_PER_BLOB * 7));
        assert_eq!(budget.settle(0).base_fee_paid, budget.blob_fee);
    }

    /// One EIP-8288 dependency triple.
    pub(crate) fn triple(scheme: u8, data_hash: B256, vk: u8) -> Vec<u8> {
        let mut out = vec![0u8; 31];
        out.push(scheme);
        out.extend_from_slice(data_hash.as_slice());
        out.extend_from_slice(&[vk; 32]);
        out
    }

    /// `sample()` with a leading DEP_VERIFY frame over `triples`.
    pub(crate) fn with_dependencies(triples: &[Vec<u8>]) -> TxFrame {
        let mut tx = sample();
        tx.frames.insert(
            0,
            Frame {
                mode: mode::DEP_VERIFY,
                gas_limit: triples.len() as u64 * dep::LEANSPHINCS_VERIFICATION_GAS,
                data: triples.concat().into(),
                ..Default::default()
            },
        );
        tx
    }

    #[test]
    fn dependency_frames_follow_the_static_rules() {
        let a = triple(dep::LEANSPHINCS_SCHEME, B256::repeat_byte(0xaa), 1);
        let tx = with_dependencies(&[a.clone(), a.clone()]);
        tx.validate().unwrap();
        let malformed = Err(FrameTxError::MalformedDependencyFrame { index: 0 });

        let mutate = |f: &dyn Fn(&mut TxFrame)| {
            let mut tx = tx.clone();
            f(&mut tx);
            tx.validate()
        };
        assert_eq!(mutate(&|tx| tx.frames[0].gas_limit += 1), malformed);
        assert_eq!(mutate(&|tx| tx.frames[0].state_gas_limit = 1), malformed);
        assert_eq!(mutate(&|tx| tx.frames[0].target = Some(Address::ZERO)), malformed);
        assert_eq!(
            mutate(&|tx| tx.frames[0].value = U256::ONE),
            Err(FrameTxError::ValueOnNonSenderFrame { index: 0 })
        );
        assert_eq!(mutate(&|tx| tx.frames[0].data = Bytes::from(vec![0; 95])), malformed);
        assert_eq!(
            mutate(&|tx| {
                tx.frames[0].data = Bytes::new();
                tx.frames[0].gas_limit = 0;
            }),
            malformed
        );
        // leanSTARK is reserved, and the scheme word must be left-padded.
        let stark = triple(dep::LEANSTARK_SCHEME, B256::ZERO, 1);
        assert_eq!(with_dependencies(&[stark]).validate(), malformed);
        let mut dirty = a.clone();
        dirty[0] = 1;
        assert_eq!(with_dependencies(&[dirty]).validate(), malformed);
        // At most 256 triples per frame.
        let many = vec![a.clone(); dep::MAX_DEPENDENCIES_PER_FRAME + 1];
        assert_eq!(with_dependencies(&many).validate(), malformed);
    }

    #[test]
    fn dependencies_dedup_sort_and_bind_zero_hashes_to_the_sig_hash() {
        let late = triple(dep::LEANSPHINCS_SCHEME, B256::repeat_byte(0xbb), 1);
        let early = triple(dep::LEANSPHINCS_SCHEME, B256::repeat_byte(0x01), 1);
        let own = triple(dep::LEANSPHINCS_SCHEME, B256::ZERO, 2);
        let tx = with_dependencies(&[late.clone(), early, late, own]);

        let deps = tx.dependencies();
        assert_eq!(deps.len(), 3);
        assert!(deps.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(deps.iter().any(|d| d.data_hash == tx.signature_hash()));
        assert!(deps.iter().all(|d| !d.data_hash.is_zero()));

        // Proof gas counts duplicates and lands in both the intrinsic and the floor.
        let proof_gas = 4 * dep::LEANSTARK_VERIFICATION_GAS;
        assert_eq!(tx.dependency_proof_gas(), Some(proof_gas));
        let mut plain = tx.clone();
        plain.frames.remove(0);
        let (_, floor, _) = tx.gas_limits().unwrap();
        let (_, plain_floor, _) = plain.gas_limits().unwrap();
        assert_eq!(
            floor,
            plain_floor
                + proof_gas
                + gas::PER_FRAME_COST
                + tx.frames[0].data.len() as u64
                    * gas::TOKEN_PER_NON_ZERO_BYTE
                    * gas::COST_FLOOR_PER_TOKEN
        );
    }

    #[test]
    fn an_all_zero_explicit_msg_is_rejected() {
        let mut tx = signed_vector();
        tx.signatures[0].msg = Bytes::from(vec![0u8; 32]);
        // Structurally a 32-byte msg is fine, but the zero digest is not.
        tx.validate().unwrap();
        assert!(tx.validate_signatures().is_err());
    }

    #[test]
    fn arbitrary_signature_bytes_are_left_to_frame_code() {
        let mut tx = signed_vector();
        tx.signatures[0] = FrameSignature {
            scheme: scheme::ARBITRARY,
            signer: Bytes::new(),
            msg: Bytes::new(),
            // Large post-quantum signatures are opaque protocol payloads.
            signature: Bytes::from(vec![0xa5; 3_732]),
        };

        assert_eq!(tx.signatures[0].verification_cost(), Some(gas::SIGNATURE_ARBITRARY));
        tx.validate().unwrap();
        tx.validate_signatures().unwrap();
    }

    #[test]
    fn rlp_round_trip_preserves_every_field() {
        let tx = sample();
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);

        assert_eq!(encoded[0], FRAME_TX_TYPE_ID);
        assert_eq!(encoded.len(), tx.encode_2718_len());

        let decoded = TxFrame::decode_2718(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded, tx);
    }

    #[test]
    fn absent_target_round_trips_as_none() {
        let tx = sample();
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);
        let decoded = TxFrame::decode_2718(&mut encoded.as_slice()).unwrap();

        assert_eq!(decoded.frames[0].target, None);
        assert_eq!(decoded.frames[1].target, Some(Address::repeat_byte(0x22)));
        // A null target resolves to the sender.
        assert_eq!(decoded.frames[0].resolved_target(decoded.sender), decoded.sender);
    }

    #[test]
    fn signature_hash_elides_raw_bytes_of_empty_msg_entries() {
        let tx = sample();
        // Changing the raw bytes of an empty-msg entry must not move the hash.
        let mut mutated = tx.clone();
        mutated.signatures[0].signature = Bytes::from(vec![0xCD; 65]);
        assert_eq!(tx.signature_hash(), mutated.signature_hash());
        // The transaction hash, which does not elide, must move.
        assert_ne!(tx.hash_slow(), mutated.hash_slow());
        // The length is committed, so a resized signature moves the hash.
        let mut resized = tx.clone();
        resized.signatures[0].signature = Bytes::from(vec![0xAB; 64]);
        assert_ne!(tx.signature_hash(), resized.signature_hash());

        // With an explicit msg the raw bytes are committed to.
        let mut explicit = tx.clone();
        explicit.signatures[0].msg = Bytes::from(vec![0x01; 32]);
        let mut explicit_mutated = explicit.clone();
        explicit_mutated.signatures[0].signature = Bytes::from(vec![0xCD; 65]);
        assert_ne!(explicit.signature_hash(), explicit_mutated.signature_hash());
    }

    #[test]
    fn value_transfer_cost_only_charges_explicit_external_targets() {
        let sender = Address::repeat_byte(0x11);
        let tx = TxFrame {
            sender,
            frames: vec![
                // A missing target resolves to the sender and does not write a
                // distinct recipient balance or emit a transfer log.
                Frame { value: U256::ONE, target: None, ..Default::default() },
                Frame { value: U256::ONE, target: Some(sender), ..Default::default() },
                Frame {
                    value: U256::ONE,
                    target: Some(Address::repeat_byte(0x22)),
                    ..Default::default()
                },
                Frame {
                    value: U256::ZERO,
                    target: Some(Address::repeat_byte(0x33)),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        assert_eq!(tx.value_transfer_cost(), Some(gas::VALUE_COST));
        assert_eq!(
            tx.intrinsic_gas(),
            Some(gas::INTRINSIC_COST + 4 * gas::PER_FRAME_COST + gas::VALUE_COST)
        );
    }

    #[test]
    fn gas_limits_follow_the_reference_formula() {
        let tx = sample();
        let (standard, floor, max_gas) = tx.gas_limits().unwrap();

        // 4 bytes of frame data (2 zero-ish: 0x01,0x02,0x00,0x03 -> one zero)
        // plus the 65 signature bytes, all non-zero.
        let standard_tokens = tx.calldata_tokens().unwrap();
        let floor_tokens = tx.calldata_floor_tokens().unwrap();
        assert_eq!(standard_tokens, (1 + 3 * 4) + 65 * 4);
        assert_eq!(floor_tokens, (4 + 65) * 4);

        // One value-bearing frame charges TX_VALUE_COST inside the intrinsic.
        let base = 2 * gas::PER_FRAME_COST
            + gas::INTRINSIC_COST
            + gas::SIGNATURE_SECP256K1
            + gas::VALUE_COST;
        // Frame execution limits sum to 71_000, state limits to 200_000.
        assert_eq!(standard, base + standard_tokens * gas::STANDARD_TOKEN_COST + 71_000 + 200_000);
        assert_eq!(floor, base + floor_tokens * gas::COST_FLOOR_PER_TOKEN);
        // State gas never absorbs into the data floor.
        assert_eq!(max_gas, standard.max(floor + 200_000));
        assert_eq!(tx.max_gas(), max_gas);
        assert_eq!(tx.intrinsic_gas().unwrap(), base + standard_tokens * gas::STANDARD_TOKEN_COST);
    }

    #[test]
    fn calldata_floor_prices_zero_and_nonzero_bytes_uniformly() {
        let transaction = |byte| TxFrame {
            frames: vec![Frame { data: Bytes::from(vec![byte; 2]), ..Default::default() }],
            signatures: vec![FrameSignature {
                scheme: scheme::ARBITRARY,
                signer: Bytes::new(),
                msg: Bytes::new(),
                signature: Bytes::from(vec![byte; 2]),
            }],
            ..Default::default()
        };
        let zero = transaction(0);
        let nonzero = transaction(0xff);

        // Signature bytes elided from the sig hash price as non-zero.
        assert_eq!(zero.calldata_tokens(), Some(2 + 8));
        assert_eq!(nonzero.calldata_tokens(), Some(16));
        assert_eq!(zero.calldata_floor_tokens(), Some(16));
        assert_eq!(nonzero.calldata_floor_tokens(), Some(16));

        let base = gas::INTRINSIC_COST + gas::PER_FRAME_COST + gas::SIGNATURE_ARBITRARY;
        assert_eq!(zero.intrinsic_gas(), Some(base + 10 * gas::STANDARD_TOKEN_COST));
        assert_eq!(nonzero.intrinsic_gas(), Some(base + 16 * gas::STANDARD_TOKEN_COST));
        assert_eq!(zero.gas_limits().unwrap().1, base + 16 * gas::COST_FLOOR_PER_TOKEN);
        assert_eq!(zero.gas_limits().unwrap().1, nonzero.gas_limits().unwrap().1);
    }

    #[test]
    fn uniform_calldata_floor_enforces_the_transaction_gas_cap() {
        let base = gas::INTRINSIC_COST + gas::PER_FRAME_COST;
        let gas_per_floor_byte = gas::TOKEN_PER_NON_ZERO_BYTE * gas::COST_FLOOR_PER_TOKEN;
        let max_floor_bytes = ((gas::TX_MAX_GAS_LIMIT - base) / gas_per_floor_byte) as usize;
        let transaction = |length| TxFrame {
            frames: vec![Frame { data: Bytes::from(vec![0; length]), ..Default::default() }],
            ..Default::default()
        };

        let at_cap = transaction(max_floor_bytes);
        assert!(at_cap.gas_limits().unwrap().1 <= gas::TX_MAX_GAS_LIMIT);
        at_cap.validate().unwrap();

        let above_cap = transaction(max_floor_bytes + 1);
        assert!(above_cap.intrinsic_gas().unwrap() < gas::TX_MAX_GAS_LIMIT);
        assert!(above_cap.gas_limits().unwrap().1 > gas::TX_MAX_GAS_LIMIT);
        assert_eq!(above_cap.validate(), Err(FrameTxError::GasCapExceeded));
    }

    #[test]
    fn validate_enforces_batch_scope_and_state_gas_rules() {
        let base = signed_vector();

        // Approval scope on a frame that carries the batch flag.
        let mut scoped_batch = base.clone();
        scoped_batch.frames = vec![
            base.frames[0].clone(),
            Frame {
                mode: mode::SENDER,
                flags: flags::ATOMIC_BATCH | flags::APPROVE_PAYMENT,
                target: Some(Address::repeat_byte(0x22)),
                gas_limit: 21_000,
                ..Default::default()
            },
            Frame {
                mode: mode::SENDER,
                flags: 0,
                target: Some(Address::repeat_byte(0x22)),
                gas_limit: 21_000,
                ..Default::default()
            },
        ];
        assert_eq!(scoped_batch.validate(), Err(FrameTxError::ApproveScopeInBatch { index: 1 }));

        // Approval scope on a batch terminator (predecessor carries the flag).
        let mut scoped_terminator = base.clone();
        scoped_terminator.frames = vec![
            base.frames[0].clone(),
            Frame {
                mode: mode::SENDER,
                flags: flags::ATOMIC_BATCH,
                target: Some(Address::repeat_byte(0x22)),
                gas_limit: 21_000,
                ..Default::default()
            },
            Frame {
                mode: mode::SENDER,
                flags: flags::APPROVE_PAYMENT,
                target: Some(Address::repeat_byte(0x22)),
                gas_limit: 21_000,
                ..Default::default()
            },
        ];
        assert_eq!(
            scoped_terminator.validate(),
            Err(FrameTxError::ApproveScopeInBatch { index: 2 })
        );

        // An expiry verifier frame may not carry a state budget.
        let mut expiry_state = base.clone();
        expiry_state.frames.insert(
            0,
            Frame {
                mode: mode::VERIFY,
                flags: 0,
                target: Some(EXPIRY_VERIFIER_ADDRESS),
                gas_limit: 5_000,
                state_gas_limit: 1,
                value: U256::ZERO,
                data: Bytes::from(vec![0u8; gas::EXPIRY_DATA_LENGTH]),
            },
        );
        assert_eq!(expiry_state.validate(), Err(FrameTxError::MalformedExpiryFrame { index: 0 }));

        // The EIP-7825 cap binds the execution budget, not the state budget.
        let mut over_cap = base.clone();
        over_cap.frames[0].gas_limit = gas::TX_MAX_GAS_LIMIT;
        assert_eq!(over_cap.validate(), Err(FrameTxError::GasCapExceeded));
        let mut state_heavy = base.clone();
        state_heavy.frames[0].state_gas_limit = gas::TX_MAX_GAS_LIMIT * 4;
        state_heavy.validate().unwrap();
    }

    #[test]
    fn resolved_signer_defaults_to_sender_and_rejects_malformed() {
        let sender = Address::repeat_byte(0x11);
        let explicit = Address::repeat_byte(0x33);

        let empty = FrameSignature::default();
        assert_eq!(empty.resolved_signer(sender), Some(sender));

        let named = FrameSignature { signer: Bytes::from(explicit.to_vec()), ..Default::default() };
        assert_eq!(named.resolved_signer(sender), Some(explicit));

        let malformed = FrameSignature { signer: Bytes::from(vec![0u8; 7]), ..Default::default() };
        assert_eq!(malformed.resolved_signer(sender), None);
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let tx = sample();
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);
        encoded.push(0x80);
        assert!(TxFrame::decode_2718_exact(encoded.as_slice()).is_err());
    }

    #[test]
    fn decode_rejects_a_truncated_payload() {
        let tx = sample();
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);
        encoded.truncate(encoded.len() - 1);
        assert!(TxFrame::decode_2718(&mut encoded.as_slice()).is_err());
    }

    #[test]
    fn decode_rejects_a_frame_with_a_missing_field() {
        // A frame list with only five of the six fields must not decode.
        let mut frame = Vec::new();
        let payload = {
            let mut buf = Vec::new();
            0u8.encode(&mut buf);
            0u8.encode(&mut buf);
            encode_target(None, &mut buf);
            21_000u64.encode(&mut buf);
            U256::ZERO.encode(&mut buf);
            buf
        };
        Header { list: true, payload_length: payload.len() }.encode(&mut frame);
        frame.extend_from_slice(&payload);
        assert!(Frame::decode(&mut frame.as_slice()).is_err());
    }

    #[test]
    fn decode_rejects_a_wrong_type_byte() {
        let tx = sample();
        let mut encoded = Vec::new();
        tx.encode_2718(&mut encoded);
        encoded[0] = 0x05;
        assert!(TxFrame::decode_2718(&mut encoded.as_slice()).is_err());
    }
}
