//! Frame transaction introspection and approval instructions for Ethereum on evm2.

use crate::{abi::Vm, edgecov};
use alloy_primitives::{B256, U256, keccak256};
use evm2::{
    BaseEvmTypes, EvmConfig, ExecutionConfig, OpcodeConfig, SpecId, Version,
    interpreter::{InstrStop, Result, Word, private::GasInstructionCx},
};
use evm2_macros::instruction;
use std::{cell::RefCell, rc::Rc};

/// Immutable context shared by the instructions in one frame.
#[derive(Debug)]
pub struct FrameContext {
    pub tx: Vm::FrameTx,
    pub legacy_nonce: u64,
    pub nonce_keys: Vec<U256>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Rc<FrameContext>>> = const { RefCell::new(None) };
}

/// Replaces the context installed by a Forge fixture.
pub fn set_frame_context(context: Option<FrameContext>) {
    ACTIVE.set(context.map(Rc::new));
}

/// Runs a frame synchronously, restoring its caller's context on return or unwind.
pub fn with_frame_context<R>(context: FrameContext, run: impl FnOnce() -> R) -> R {
    struct Restore(Option<Rc<FrameContext>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ACTIVE.set(self.0.take());
        }
    }
    let _restore = Restore(ACTIVE.replace(Some(Rc::new(context))));
    run()
}

fn active() -> Result<Rc<FrameContext>> {
    ACTIVE.with_borrow(Clone::clone).ok_or(InstrStop::OpcodeNotFound)
}

fn entry<T>(items: &[T], index: Word) -> Result<&T> {
    usize::try_from(index).ok().and_then(|i| items.get(i)).ok_or(InstrStop::InvalidFEOpcode)
}

fn selector(value: Word) -> Result<u8> {
    u8::try_from(value).map_err(|_| InstrStop::InvalidFEOpcode)
}

#[instruction(EvmTypes = BaseEvmTypes)]
fn txparam(_cx: _, [param]: [Word]) -> Result<out> {
    let frame = active()?;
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
        12 => Word::from(tx.stateGasLeft),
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

#[instruction(EvmTypes = BaseEvmTypes)]
fn frameparam(_cx: _, [index, param]: [Word]) -> Result<out> {
    let frame = active()?;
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

#[instruction(EvmTypes = BaseEvmTypes)]
fn sigparam(_cx: _, [index, param]: [Word]) -> Result<out> {
    let frame = active()?;
    let sig = entry(&frame.tx.signatures, *index)?;
    *out = match selector(*param)? {
        0 if sig.scheme != 0 => sig.signer.into_word().into(),
        1 => Word::from(sig.scheme),
        2 => sig.msgHash.into(),
        3 if sig.scheme == 0 => Word::from(sig.signature.len()),
        _ => return Err(InstrStop::InvalidFEOpcode),
    };
}

#[instruction(EvmTypes = BaseEvmTypes)]
fn framedataload(_cx: _, [offset, index]: [Word]) -> Result<out> {
    let frame = active()?;
    let data = &entry(&frame.tx.frames, *index)?.data;
    let mut word = [0; 32];
    if let Some(tail) = data.get(offset.saturating_to::<usize>()..) {
        let n = tail.len().min(32);
        word[..n].copy_from_slice(&tail[..n]);
    }
    *out = Word::from_be_bytes(word);
}

fn copy_data(
    cx: GasInstructionCx<'_, '_, '_, BaseEvmTypes>,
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

#[instruction(EvmTypes = BaseEvmTypes, dynamic_gas)]
fn framedatacopy(cx: _, [dest, offset, len, index]: [Word]) -> Result {
    let frame = active()?;
    copy_data(cx, *dest, *offset, *len, &entry(&frame.tx.frames, *index)?.data, false)
}

#[instruction(EvmTypes = BaseEvmTypes, dynamic_gas)]
fn sigdatacopy(cx: _, [dest, offset, len, index]: [Word]) -> Result {
    let frame = active()?;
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

#[instruction(EvmTypes = BaseEvmTypes)]
fn txtrace(_cx: _, [param, index]: [Word]) -> Result<out> {
    let frame = active()?;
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
            let topic: &B256 = entry(&trace.events, i)?.topics.get(usize::from(param - 20)).ok_or(InstrStop::InvalidFEOpcode)?;
            (*topic).into()
        }
        24 => Word::from(entry(&trace.events, i)?.data.len()),
        25 if i.is_zero() => trace.gasPreCharge,
        26 if i.is_zero() => trace.gasPayer.into_word().into(),
        _ => return Err(InstrStop::InvalidFEOpcode),
    };
}

#[instruction(EvmTypes = BaseEvmTypes, dynamic_gas)]
fn eventdatacopy(cx: _, [index, dest, offset, len]: [Word]) -> Result {
    let frame = active()?;
    let trace = assert_trace(&frame.tx)?;
    copy_data(cx, *dest, *offset, *len, &entry(&trace.events, *index)?.data, true)
}

#[instruction(EvmTypes = BaseEvmTypes, dynamic_gas)]
fn approve(cx: _, [offset, len, scope]: [Word]) -> Result {
    let frame = active()?;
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
    cx.state.set_output(output);
    Err(InstrStop::Return)
}

struct FrameConfig<const SPEC: u32>;

impl<const SPEC: u32> EvmConfig<BaseEvmTypes> for FrameConfig<SPEC> {
    const BASE_SPEC_ID: SpecId = SpecId::try_from_u32(SPEC).expect("valid base spec");
    const OPCODE_CONFIG: &'static OpcodeConfig<BaseEvmTypes> = &{
        let mut table = edgecov::with_instrumentation(OpcodeConfig::base::<Self>());
        table.set_instruction::<approve>(0xaa, 0);
        table.set_instruction::<txparam>(0xb0, 2);
        table.set_instruction::<framedataload>(0xb1, 3);
        table.set_instruction::<framedatacopy>(0xb2, 3);
        table.set_instruction::<frameparam>(0xb3, 2);
        table.set_instruction::<sigparam>(0xb4, 2);
        table.set_instruction::<sigdatacopy>(0xb5, 3);
        table.set_instruction::<txtrace>(0xb6, 100);
        table.set_instruction::<eventdatacopy>(0xb7, 3);
        table
    };
}

pub(crate) fn execution_config(spec: SpecId, version: Version) -> ExecutionConfig<BaseEvmTypes> {
    if spec < SpecId::AMSTERDAM {
        evm2::spec_to_generic!(spec, |SPEC| ExecutionConfig::for_config::<FrameConfig<SPEC>>().with_version(version))
    } else {
        edgecov::execution_config(spec, version)
    }
}
