//! EIP-8298 deferred adoption of existing runtime code.

use super::{EthEvmTypes, EthTx};
use alloy_primitives::{
    Address, B256, address,
    map::{AddressMap, B256Map},
};
use evm2::{
    DatabaseError, Evm, TxResult,
    bytecode::Bytecode,
    evm::AccountExtension,
    handler::{GasSettlement, TxHandlerHooks},
    interpreter::{Host, InstrStop, Word, instructions::create_with},
    registry::HandlerResult,
};
use evm2_macros::instruction;

// Contract bytecode cannot read account extensions. A journaled code-hash marker selects
// the pending code, so rolling back a nested call restores its previous selection.
#[derive(Debug, Clone)]
pub(super) struct PendingCode {
    original: AccountExtension,
    codes: B256Map<Bytecode>,
}
pub(super) type PendingCodes = AddressMap<PendingCode>;

fn selected(
    host: &mut Evm<'_, EthEvmTypes>,
    address: Address,
) -> core::result::Result<Option<(B256, Bytecode)>, DatabaseError> {
    if !host.ext().pending_codes.contains_key(&address) {
        return Ok(None);
    }
    let marker =
        host.state_mut().account(&address)?.get().map(|a| a.extension.clone()).unwrap_or_default();
    let Ok(hash) = B256::try_from(marker.as_ref()) else {
        return Ok(None);
    };
    Ok(host.ext().pending_codes[&address].codes.get(&hash).map(|code| (hash, code.clone())))
}

fn install(
    host: &mut Evm<'_, EthEvmTypes>,
    address: Address,
) -> core::result::Result<(), DatabaseError> {
    if let Some((hash, code)) = selected(host, address)? {
        let original = host.ext().pending_codes[&address].original.clone();
        let mut account = host.state_mut().account(&address)?;
        account.set_extension(original);
        account.set_code(hash, code);
    }
    Ok(())
}

pub(super) fn finish(host: &mut Evm<'_, EthEvmTypes>) -> core::result::Result<(), DatabaseError> {
    let addresses: Vec<_> = host.ext().pending_codes.keys().copied().collect();
    for address in addresses {
        install(host, address)?;
    }
    host.ext_mut().pending_codes.clear();
    Ok(())
}

pub(super) struct EthereumHooks;
impl TxHandlerHooks<EthEvmTypes> for EthereumHooks {
    fn before_execution(
        host: &mut Evm<'_, EthEvmTypes>,
        _: &EthTx,
        caller: Address,
        fee: Word,
    ) -> HandlerResult<()> {
        host.ext_mut().pending_codes.clear();
        evm2::ethereum::charge_upfront(host, caller, fee)
    }
    fn settle_transaction(
        host: &mut Evm<'_, EthEvmTypes>,
        _: &EthTx,
        mut gas: GasSettlement<EthEvmTypes>,
    ) -> HandlerResult<TxResult<EthEvmTypes>> {
        if gas.result.is_success() {
            if let Some(address) = gas.result.created_address
                && let Some((_, code)) = selected(host, address)?
            {
                gas.result.output = code.original_bytes();
            }
            finish(host)?;
        } else {
            host.ext_mut().pending_codes.clear();
        }
        evm2::ethereum::default_settle_gas(host, gas)
    }
}

const SYSTEM_CONTRACTS: [Address; 4] = [
    address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02"),
    address!("0000F90827F1C53a10cb7A02335B175320002935"),
    address!("00000961Ef480Eb55e80D19ad83579A64c007002"),
    address!("0000BBdDc7CE488642fb579F8B00f3a590007251"),
];

#[instruction(EvmTypes = EthEvmTypes, dynamic_gas)]
pub(super) fn setcodefrom(cx: _, [source]: [Word]) -> Result<out> {
    if !cx.state.host().block().ext.eip8298 {
        return Err(InstrStop::OpcodeNotFound);
    }
    if cx.state.is_static() {
        return Err(InstrStop::StateChangeDuringStaticCall);
    }
    let message = cx.state.message();
    let address = message.destination;
    if SYSTEM_CONTRACTS.contains(&address) {
        return Err(InstrStop::OpcodeNotFound);
    }
    let raw = cx
        .state
        .host()
        .state_mut()
        .account(&address)
        .and_then(|mut a| a.load_code())
        .map_err(|e| cx.state.fail(e))?;
    let own = if raw.is_empty() {
        message.kind.is_create()
    } else {
        let actual = if let Some(delegate) = raw.eip7702_address() {
            cx.state
                .host()
                .state_mut()
                .account(&delegate)
                .map(|a| a.code_hash())
                .map_err(|e| cx.state.fail(e))?
        } else {
            raw.hash_slow()
        };
        actual == message.code.hash_slow()
    };
    if !own {
        return Err(InstrStop::OpcodeNotFound);
    }
    cx.gas.spend(200)?;
    let source = Address::from_word((*source).into());
    let loaded = cx
        .state
        .host()
        .load_account(&source, true, cx.gas.remaining() < 2900)
        .map_err(|e| cx.state.fail(e))?;
    if loaded.is_cold {
        cx.gas.spend(2900)?;
    }
    let created = cx
        .state
        .host()
        .state_mut()
        .account(&source)
        .map(|a| a.is_created())
        .map_err(|e| cx.state.fail(e))?;
    if created || loaded.code.is_empty() || loaded.code.original_byte_slice().first() == Some(&0xef)
    {
        *out = Word::ZERO;
    } else {
        cx.gas.spend(100)?;
        let pending = selected(cx.state.host(), address).map_err(|e| cx.state.fail(e))?;
        if pending.map_or_else(|| raw.hash_slow(), |(hash, _)| hash) != loaded.code_hash {
            cx.gas.spend(9000)?;
        }
        let original = cx
            .state
            .host()
            .state_mut()
            .account(&address)
            .map(|a| a.get().map(|info| info.extension.clone()).unwrap_or_default())
            .map_err(|e| cx.state.fail(e))?;
        cx.state
            .host()
            .ext_mut()
            .pending_codes
            .entry(address)
            .or_insert_with(|| PendingCode { original, codes: Default::default() })
            .codes
            .insert(loaded.code_hash, loaded.code);
        cx.state
            .host()
            .state_mut()
            .account(&address)
            .map(|mut a| {
                a.set_extension(AccountExtension::copy_from_slice(loaded.code_hash.as_slice()))
            })
            .map_err(|e| cx.state.fail(e))?;
        *out = Word::ONE;
    }
}

#[instruction(EvmTypes = EthEvmTypes, no_stack_preamble, hooked)]
pub(super) fn create<const CREATE2: bool>(cx: _) -> Result {
    create_with(
        stack,
        cx.gas,
        cx.state,
        CREATE2,
        |_, _, _| Ok(()),
        |_, state, message, result| {
            if result.is_success() && state.host().block().ext.eip8298 {
                install(state.host(), message.destination).map_err(|e| state.fail(e))?;
            }
            Ok(())
        },
    )
}

#[instruction(EvmTypes = EthEvmTypes, dynamic_gas)]
pub(super) fn return_code(cx: _, [offset, len]: [Word]) -> Result {
    if !len.is_zero() && cx.state.message().kind.is_create() {
        let address = cx.state.message().destination;
        if selected(cx.state.host(), address).map_err(|e| cx.state.fail(e))?.is_some() {
            return Err(InstrStop::InvalidFEOpcode);
        }
    }
    let len = usize::try_from(*len).map_err(|_| InstrStop::MemoryOOG)?;
    let range = if len == 0 {
        0..0
    } else {
        let offset = usize::try_from(*offset).map_err(|_| InstrStop::MemoryOOG)?;
        let end = offset.checked_add(len).ok_or(InstrStop::MemoryOOG)?;
        cx.state.resize_memory(cx.gas, offset, len)?;
        offset as u32..end as u32
    };
    cx.state.set_output(range);
    Err(InstrStop::Return)
}
