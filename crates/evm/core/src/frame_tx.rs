//! Frame transaction introspection and approval instructions for Ethereum on evm2.

use crate::{
    abi::Vm,
    edgecov,
    evm::{FoundryEvmExt, FoundryTxResultExt, SendableExt},
};
use alloy_consensus::Typed2718;
use alloy_primitives::{Address, B256, U256, keccak256};
use evm2::{
    BaseEvmConfigSelector, Evm, EvmConfig, EvmTypesHost, ExecutionConfig, OpcodeConfig, SpecId,
    Version, ethereum,
    interpreter::{InstrStop, Result, Word, private::GasInstructionCx},
    registry::{TxRegistry, handler},
};
use evm2_macros::instruction;
use foundry_primitives::{FrameReceipt, TxFrame};
use std::sync::Arc;

mod adoption;
mod execute;
#[cfg(test)]
mod tests;

/// Type family used by the Ethereum execution factory.
#[derive(Clone, Copy, Debug)]
pub struct EthEvmTypes;
impl EvmTypesHost for EthEvmTypes {
    type ConfigSelector = BaseEvmConfigSelector;
    type SpecId = SpecId;
    type Tx = EthTx;
    type EvmExt = EthExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = Option<FrameOutcome>;
    type BlockEnvExt = EthereumOptions;
    type Host<'a> = Evm<'a, Self>;
}

/// Optional experimental rules on the canonical Ethereum network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthereumOptions {
    /// Restrict ECRecover to eligible account code.
    pub eip8151: bool,
    /// Enable deferred code adoption through SETCODEFROM.
    pub eip8298: bool,
    /// Enable code-controlled delegation through SETSELFDELEGATE, instead of SETCODEFROM.
    pub eip7851: bool,
}

/// Native transaction types accepted by the Ethereum engine.
#[derive(Clone, Debug)]
pub enum EthTx {
    Ethereum(ethereum::TxEnvelope),
    Frame(Box<TxFrame>),
}

impl Typed2718 for EthTx {
    fn ty(&self) -> u8 {
        match self {
            Self::Ethereum(tx) => tx.ty(),
            Self::Frame(tx) => tx.ty(),
        }
    }
}

impl EthTx {
    fn transaction(&self) -> &dyn alloy_consensus::Transaction {
        match self {
            Self::Ethereum(tx) => tx,
            Self::Frame(tx) => tx.as_ref(),
        }
    }

    fn ethereum(&self) -> Option<&ethereum::TxEnvelope> {
        match self {
            Self::Ethereum(tx) => Some(tx),
            Self::Frame(_) => None,
        }
    }
}

impl alloy_consensus::Transaction for EthTx {
    fn chain_id(&self) -> Option<u64> {
        self.transaction().chain_id()
    }

    fn nonce(&self) -> u64 {
        self.transaction().nonce()
    }

    fn gas_limit(&self) -> u64 {
        self.transaction().gas_limit()
    }

    fn gas_price(&self) -> Option<u128> {
        self.transaction().gas_price()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.transaction().max_fee_per_gas()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.transaction().max_priority_fee_per_gas()
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.transaction().max_fee_per_blob_gas()
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.transaction().priority_fee_or_price()
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.transaction().effective_gas_price(base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        self.transaction().is_dynamic_fee()
    }

    fn kind(&self) -> alloy_primitives::TxKind {
        self.transaction().kind()
    }

    fn is_create(&self) -> bool {
        self.transaction().is_create()
    }

    fn value(&self) -> U256 {
        self.transaction().value()
    }

    fn input(&self) -> &alloy_primitives::Bytes {
        self.transaction().input()
    }

    fn access_list(&self) -> Option<&alloy_eips::eip2930::AccessList> {
        self.transaction().access_list()
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.transaction().blob_versioned_hashes()
    }

    fn authorization_list(&self) -> Option<&[alloy_eips::eip7702::SignedAuthorization]> {
        self.transaction().authorization_list()
    }
}

/// Frame receipts and the gas charged and counted toward the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameOutcome {
    pub sender: Address,
    pub gas_limit: u64,
    pub payer: Address,
    pub receipts: Vec<FrameReceipt>,
    pub charged_gas: u64,
    pub block_gas: u64,
}

impl FoundryTxResultExt for Option<FrameOutcome> {
    fn frame_outcome(&self) -> Option<&FrameOutcome> {
        self.as_ref()
    }
}

/// Accounts whose raw code EIP-8151 inspected while deriving an access list.
pub type RecoveryAccesses = Arc<parking_lot::Mutex<std::collections::BTreeSet<Address>>>;

/// Context held by one EVM instance. Forge contexts survive nested calls.
#[derive(Clone, Debug, Default)]
pub struct EthExt {
    pub(crate) fixture: Option<Arc<FrameContext>>,
    runtime: Option<Arc<FrameContext>>,
    pending_codes: adoption::PendingCodes,
    pub(crate) recovery_accesses: Option<RecoveryAccesses>,
}

// SAFETY: Frame contexts are immutable. Deferred code uses owned bytecode and account data,
// and the access-list collector is protected by a mutex.
unsafe impl SendableExt for EthExt {}
impl FoundryEvmExt<EthTx> for EthExt {}

pub(crate) fn registry(spec: SpecId) -> TxRegistry<EthEvmTypes, evm2::TxResult<EthEvmTypes>> {
    let mut registry: TxRegistry<EthEvmTypes, _> = TxRegistry::new();
    macro_rules! register {
        ($id:literal, $spec:ident, $variant:ident, $module:ident) => {
            if spec >= SpecId::$spec {
                registry.register($id, |tx| tx.ethereum()?.$variant(), handler(
                    ethereum::$module::prepare_with_hooks::<EthEvmTypes,adoption::EthereumHooks>,
                    ethereum::$module::execute_prepared::<EthEvmTypes,adoption::EthereumHooks>));
            }
        };
    }
    register!(0, FRONTIER, as_legacy, legacy);
    register!(1, BERLIN, as_eip2930, eip2930);
    register!(2, LONDON, as_eip1559, eip1559);
    register!(3, CANCUN, as_eip4844, eip4844);
    register!(4, PRAGUE, as_eip7702, eip7702);
    if spec < SpecId::AMSTERDAM {
        registry.register(
            foundry_primitives::FRAME_TX_TYPE_ID,
            |tx| match tx {
                EthTx::Frame(frame) => Some(frame.as_ref()),
                _ => None,
            },
            handler(execute::prepare, execute::run),
        );
    }
    registry
}

/// Immutable context shared by the instructions in one frame.
#[derive(Debug)]
pub struct FrameContext {
    pub tx: Vm::FrameTx,
    pub max_cost: Option<U256>,
    pub legacy_nonce: u64,
    pub nonce_keys: Vec<U256>,
}

fn active(evm: &Evm<'_, EthEvmTypes>) -> Result<Arc<FrameContext>> {
    evm.ext()
        .runtime
        .as_ref()
        .or(evm.ext().fixture.as_ref())
        .cloned()
        .ok_or(InstrStop::OpcodeNotFound)
}

fn entry<T>(items: &[T], index: Word) -> Result<&T> {
    usize::try_from(index).ok().and_then(|i| items.get(i)).ok_or(InstrStop::InvalidFEOpcode)
}

fn selector(value: Word) -> Result<u8> {
    u8::try_from(value).map_err(|_| InstrStop::InvalidFEOpcode)
}

#[instruction(EvmTypes = EthEvmTypes)]
fn txparam(cx: _, [param]: [Word]) -> Result<out> {
    let frame = active(cx.state.host())?;
    let tx = &frame.tx;
    *out = match selector(*param)? {
        0 => Word::from(6),
        1 => Word::from(tx.nonce),
        2 => tx.sender.into_word().into(),
        3 => tx.maxPriorityFeePerGas,
        4 => tx.maxFee,
        7 => Word::from(tx.blobCount),
        8 => tx.sigHash.into(),
        9 => Word::from(tx.frames.len()),
        10 => Word::from(tx.frameIndex),
        11 => Word::from(tx.signatures.len()),
        12 => Word::from(
            execute::state_gas_left(cx.state.host(), &frame).map_err(|e| cx.state.fail(e))?,
        ),
        13 => Word::from(frame.legacy_nonce),
        14 => Word::from(frame.nonce_keys.len()),
        15 => {
            let mut keys = Vec::with_capacity(32 * (1 + frame.nonce_keys.len()));
            keys.extend_from_slice(&Word::from(frame.nonce_keys.len()).to_be_bytes::<32>());
            for key in &frame.nonce_keys {
                keys.extend_from_slice(&key.to_be_bytes::<32>());
            }
            keccak256(keys).into()
        }
        16 => frame.nonce_keys.first().copied().unwrap_or_default(),
        _ => return Err(InstrStop::InvalidFEOpcode),
    };
}

#[instruction(EvmTypes = EthEvmTypes)]
fn frameparam(cx: _, [index, param]: [Word]) -> Result<out> {
    let frame = active(cx.state.host())?;
    let info = entry(&frame.tx.frames, *index)?;
    let previous = *index < Word::from(frame.tx.frameIndex);
    *out = match selector(*param)? {
        0 => info.target.into_word().into(),
        1 => Word::from(info.gasLimit),
        2 => Word::from(info.mode),
        3 => Word::from(info.flags),
        4 => Word::from(info.data.len()),
        5 if previous => Word::from(info.status),
        6 => Word::from(info.flags & 3),
        7 => Word::from((info.flags >> 2) & 1),
        8 => info.value,
        9 => Word::from(info.stateGasLimit),
        10 if previous => Word::from(info.executionGasUsed),
        11 if previous => Word::from(info.stateGasUsed),
        _ => return Err(InstrStop::InvalidFEOpcode),
    };
}

/// Mode of a frame that proves a claim (EIP-8141 without a signature list).
const MODE_PROOF: u8 = 3;

/// `claim_length` of EIP-8141: the length of `k || m || key || msg`, or `None` if it is malformed.
fn claim_length(data: &[u8]) -> Option<usize> {
    let (k, m) = (usize::from(*data.first()?), usize::from(*data.get(1)?));
    if !(32..=64).contains(&k) || !(32..=64).contains(&m) {
        return None;
    }
    let end = 2 + k + m;
    (data.len() >= end && data[2..2 + k].iter().any(|b| *b != 0)).then_some(end)
}

/// `resolve_claim` of EIP-8141. The context carries the 32-byte signature hash only, so a zero
/// 40-byte message stays zero: it matches another zero one, but not a literal 40-byte hash.
fn resolve_claim(data: &[u8], sig_hash: B256) -> Option<Vec<u8>> {
    let end = claim_length(data)?;
    let mut claim = data[..end].to_vec();
    let msg = &mut claim[2 + usize::from(data[0])..];
    if msg.len() == 32 && msg.iter().all(|b| *b == 0) {
        msg.copy_from_slice(sig_hash.as_slice());
    }
    Some(claim)
}

/// Whether a proof frame of `tx` proves the claim in `slice` with `verifier`. The proofs themselves
/// are the host's to check: every claim of a valid transaction holds.
fn has_claim(tx: &Vm::FrameTx, verifier: Word, slice: &[u8]) -> bool {
    if claim_length(slice) != Some(slice.len()) {
        return false;
    }
    let claim = resolve_claim(slice, tx.sigHash);
    tx.frames.iter().any(|frame| {
        frame.mode == MODE_PROOF
            && B256::from(verifier) == frame.target.into_word()
            && resolve_claim(&frame.data, tx.sigHash) == claim
    })
}

/// Opcode 0xb4. `HASCLAIM(verifier, offset, length)` in the current EIP-8141, which has no signature
/// list. A context that carries signatures follows the earlier draft, where the opcode was
/// `SIGPARAM(index, param)`; without signatures SIGPARAM could only halt.
#[instruction(EvmTypes = EthEvmTypes, no_stack_preamble, dynamic_gas)]
fn hasclaim_or_sigparam(cx: _) -> Result {
    let frame = active(cx.state.host())?;
    if !frame.tx.signatures.is_empty() {
        let [index, param] = stack.popn::<2>()?;
        let sig = entry(&frame.tx.signatures, index)?;
        return stack.push(match selector(param)? {
            0 if sig.scheme != 0 => sig.signer.into_word().into(),
            1 => Word::from(sig.scheme),
            2 => sig.msgHash.into(),
            3 if sig.scheme == 0 => Word::from(sig.signature.len()),
            _ => return Err(InstrStop::InvalidFEOpcode),
        });
    }
    let [verifier, offset, len] = stack.popn::<3>()?;
    // The table charges 2 of the base cost of 3.
    cx.gas.spend(1)?;
    let len = len.saturating_to::<usize>();
    if !(66..=130).contains(&len) {
        return stack.push(Word::ZERO);
    }
    cx.gas.spend(3 * len.div_ceil(32) as u64)?;
    let offset = usize::try_from(offset).map_err(|_| InstrStop::MemoryOOG)?;
    cx.state.resize_memory(cx.gas, offset, len)?;
    let held = has_claim(&frame.tx, verifier, cx.state.memory().slice(offset, len));
    stack.push(Word::from(held))
}

#[instruction(EvmTypes = EthEvmTypes)]
fn framedataload(cx: _, [offset, index]: [Word]) -> Result<out> {
    let frame = active(cx.state.host())?;
    let data = &entry(&frame.tx.frames, *index)?.data;
    let mut word = [0; 32];
    if let Some(tail) = data.get(offset.saturating_to::<usize>()..) {
        let n = tail.len().min(32);
        word[..n].copy_from_slice(&tail[..n]);
    }
    *out = Word::from_be_bytes(word);
}

fn copy_data(
    cx: GasInstructionCx<'_, '_, '_, EthEvmTypes>,
    dest: Word,
    offset: Word,
    len: Word,
    data: &[u8],
    strict: bool,
) -> Result {
    let len = usize::try_from(len).map_err(|_| InstrStop::MemoryOOG)?;
    let offset = offset.saturating_to::<usize>();
    if strict && offset.saturating_add(len) > data.len() {
        return Err(InstrStop::OutOfOffset);
    }
    cx.gas.spend(cx.state.gas_params().copy_cost(len))?;
    if len > 0 {
        let dest = usize::try_from(dest).map_err(|_| InstrStop::MemoryOOG)?;
        cx.state.resize_memory(cx.gas, dest, len)?;
        cx.state.memory().set_data(dest, offset, len, data);
    }
    Ok(())
}

#[instruction(EvmTypes = EthEvmTypes, dynamic_gas)]
fn framedatacopy(cx: _, [dest, offset, len, index]: [Word]) -> Result {
    let frame = active(cx.state.host())?;
    copy_data(cx, *dest, *offset, *len, &entry(&frame.tx.frames, *index)?.data, false)
}

#[instruction(EvmTypes = EthEvmTypes, dynamic_gas)]
fn sigdatacopy(cx: _, [dest, offset, len, index]: [Word]) -> Result {
    let frame = active(cx.state.host())?;
    let sig = entry(&frame.tx.signatures, *index)?;
    if sig.scheme != 0 {
        return Err(InstrStop::InvalidFEOpcode);
    }
    copy_data(cx, *dest, *offset, *len, &sig.signature, false)
}

fn assert_trace(tx: &Vm::FrameTx) -> Result<&Vm::FrameTxTrace> {
    let frame = entry(&tx.frames, Word::from(tx.frameIndex))?;
    if frame.mode != 3 {
        return Err(InstrStop::InvalidFEOpcode);
    }
    Ok(&tx.trace)
}

#[instruction(EvmTypes = EthEvmTypes)]
fn txtrace(cx: _, [param, index]: [Word]) -> Result<out> {
    let frame = active(cx.state.host())?;
    let trace = assert_trace(&frame.tx)?;
    let i = *index;
    let param = selector(*param)?;
    *out = match param {
        0 if i.is_zero() => Word::from(trace.balanceDiffs.len()),
        1 if i.is_zero() => Word::from(trace.storageDiffs.len()),
        2 if i.is_zero() => Word::from(trace.codeDiffs.len()),
        3 if i.is_zero() => Word::from(trace.nonceDiffs.len()),
        4 => entry(&trace.balanceDiffs, i)?.account.into_word().into(),
        5 => entry(&trace.balanceDiffs, i)?.balanceBefore,
        6 => entry(&trace.balanceDiffs, i)?.balanceAfter,
        7 => entry(&trace.storageDiffs, i)?.account.into_word().into(),
        8 => entry(&trace.storageDiffs, i)?.valueBefore,
        9 => entry(&trace.storageDiffs, i)?.valueAfter,
        10 => entry(&trace.storageDiffs, i)?.key,
        11 => entry(&trace.codeDiffs, i)?.account.into_word().into(),
        12 => entry(&trace.codeDiffs, i)?.codeHashBefore.into(),
        13 => entry(&trace.codeDiffs, i)?.codeHashAfter.into(),
        14 => entry(&trace.nonceDiffs, i)?.account.into_word().into(),
        15 => Word::from(entry(&trace.nonceDiffs, i)?.nonceBefore),
        16 => Word::from(entry(&trace.nonceDiffs, i)?.nonceAfter),
        17 if i.is_zero() => Word::from(trace.events.len()),
        18 => entry(&trace.events, i)?.emitter.into_word().into(),
        19 => Word::from(entry(&trace.events, i)?.topics.len()),
        20..=23 => {
            let topic: &B256 = entry(&trace.events, i)?
                .topics
                .get(usize::from(param - 20))
                .ok_or(InstrStop::InvalidFEOpcode)?;
            (*topic).into()
        }
        24 => Word::from(entry(&trace.events, i)?.data.len()),
        25 if i.is_zero() => trace.gasPreCharge,
        26 if i.is_zero() => trace.gasPayer.into_word().into(),
        _ => return Err(InstrStop::InvalidFEOpcode),
    };
}

#[instruction(EvmTypes = EthEvmTypes, dynamic_gas)]
fn eventdatacopy(cx: _, [index, dest, offset, len]: [Word]) -> Result {
    let frame = active(cx.state.host())?;
    let trace = assert_trace(&frame.tx)?;
    copy_data(cx, *dest, *offset, *len, &entry(&trace.events, *index)?.data, true)
}

#[instruction(EvmTypes = EthEvmTypes, dynamic_gas)]
fn approve(cx: _, [offset, len, scope]: [Word]) -> Result {
    let frame = active(cx.state.host())?;
    let info = entry(&frame.tx.frames, Word::from(frame.tx.frameIndex))?;
    if info.mode >= 3 {
        return Err(InstrStop::InvalidFEOpcode);
    }
    let allowed = frame.tx.approvableScopes & u64::from(info.flags & 3);
    let scope = u64::try_from(*scope).map_err(|_| InstrStop::Revert)?;
    if info.target != cx.state.message().destination || scope == 0 || scope & !allowed != 0 {
        return Err(InstrStop::Revert);
    }
    let len = usize::try_from(*len).map_err(|_| InstrStop::MemoryOOG)?;
    let output = if len == 0 {
        0..0
    } else {
        let offset = usize::try_from(*offset).map_err(|_| InstrStop::MemoryOOG)?;
        cx.state.resize_memory(cx.gas, offset, len)?;
        offset as u32..(offset + len) as u32
    };
    execute::grant(cx.state.host(), &frame, info.target, scope).map_err(|e| cx.state.fail(e))??;
    cx.state.set_output(output);
    Err(InstrStop::Return)
}

struct FrameConfig<const SPEC: u32, const ADOPTION: bool>;

impl<const SPEC: u32, const ADOPTION: bool> EvmConfig<EthEvmTypes> for FrameConfig<SPEC, ADOPTION> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).expect("valid base spec");
    const OPCODE_CONFIG: &'static OpcodeConfig<EthEvmTypes> = &{
        let mut table = edgecov::with_instrumentation(OpcodeConfig::base::<Self>());
        if ADOPTION {
            table.set_instruction::<adoption::setcodefrom>(0xa7, 0);
            table.set_instruction::<adoption::create<false>>(0xf0, table.static_gas(0xf0));
            table.set_instruction::<adoption::create<true>>(0xf5, table.static_gas(0xf5));
            table.set_instruction::<adoption::return_code>(0xf3, table.static_gas(0xf3));
        }
        if SPEC < SpecId::AMSTERDAM as u32 {
            table.set_instruction::<approve>(0xaa, 0);
            table.set_instruction::<txparam>(0xb0, 2);
            table.set_instruction::<framedataload>(0xb1, 3);
            table.set_instruction::<framedatacopy>(0xb2, 3);
            table.set_instruction::<frameparam>(0xb3, 2);
            table.set_instruction::<hasclaim_or_sigparam>(0xb4, 2);
            table.set_instruction::<sigdatacopy>(0xb5, 3);
            table.set_instruction::<txtrace>(0xb6, 100);
            table.set_instruction::<eventdatacopy>(0xb7, 3);
        }
        table
    };
}

pub(crate) fn execution_config<const ADOPTION: bool>(
    spec: SpecId,
    version: Version,
) -> ExecutionConfig<EthEvmTypes> {
    evm2::spec_to_generic!(spec, |SPEC| ExecutionConfig::for_config::<FrameConfig<SPEC, ADOPTION>>(
    )
    .with_version(version))
}
