//! Native Ethereum type-6 transaction handling.

use super::{EthEvmTypes, FrameContext, FrameOutcome};
use crate::abi::Vm;
use alloy_primitives::{Address, B256, Log, TxKind, U256};
use evm2::{
    DatabaseError, Evm, TxResult,
    ethereum::{execute_initial_frame, prepare_initial_frame, warm_base_accounts},
    evm::AccountExtension,
    interpreter::{GasTracker, InstrStop},
    registry::{HandlerError, HandlerResult, TxRequest},
};
use foundry_primitives::{
    ENTRY_POINT_ADDRESS, Frame, FrameFeeBudget, FrameReceipt, NONCE_MANAGER_ADDRESS, TxFrame,
    flags, frame_gas, keyed_nonce_slot, mode, scheme,
};
use std::sync::Arc;

type Request<'a, 'b> = TxRequest<'a, 'b, EthEvmTypes, TxFrame>;
type Host<'a> = Evm<'a, EthEvmTypes>;

fn invalid(reason: impl Into<String>) -> HandlerError {
    HandlerError::external(std::io::Error::other(reason.into()))
}

pub(super) fn prepare(req: &mut Request<'_, '_>) -> HandlerResult<FrameFeeBudget> {
    let tx = req.tx.inner();
    tx.validate().and_then(|()| tx.validate_signatures()).map_err(|e| invalid(e.to_string()))?;
    if tx.chain_id != U256::from(req.host.version().chain_id) || req.tx.signer() != tx.sender {
        return Err(invalid("frame transaction chain ID or sender mismatch"));
    }
    let db = req.host.state_mut();
    if tx.uses_keyed_nonces() {
        let expected = if tx.is_single_use() { U256::ZERO } else { U256::from(tx.nonce) };
        for key in &tx.nonce_keys {
            let slot = keyed_nonce_slot(tx.sender, *key).into();
            if db.storage_slot_untracked(&NONCE_MANAGER_ADDRESS, &slot)? != expected {
                return Err(invalid("frame transaction keyed nonce mismatch"));
            }
        }
    } else if db.account_info_untracked(&tx.sender)?.unwrap_or_default().nonce != tx.nonce {
        return Err(invalid("frame transaction nonce mismatch"));
    }
    evm2::ethereum::validate_block_gas_limit(
        req.host.version(),
        tx.max_gas(),
        req.host.block().gas_limit,
    )?;
    tx.fee_budget(
        req.host.block().basefee.saturating_to(),
        req.host.block().blob_basefee.saturating_to(),
    )
    .ok_or_else(|| invalid("frame fee cap below required base and blob fees"))
}

// The nonce manager is installed by the FrameTx activation transition. Its opaque evm2
// account extension is inaccessible to contract bytecode and follows the native call journal.
// Restore its prior value before returning any state to the block executor.
#[derive(Default, Clone, Copy)]
struct Approval {
    execution: bool,
    payer: Option<Address>,
    payment_frame: u8,
    key_charge: u64,
}

impl Approval {
    fn read(host: &mut Host<'_>) -> Result<Self, DatabaseError> {
        let account = host.state_mut().account(&NONCE_MANAGER_ADDRESS)?;
        let bytes = account.get().map_or(&[][..], |a| a.extension.as_ref());
        if bytes.len() != 30 {
            return Ok(Self::default());
        }
        Ok(Self {
            execution: bytes[0] & 2 != 0,
            payer: (bytes[0] & 1 != 0).then(|| Address::from_slice(&bytes[1..21])),
            payment_frame: bytes[21],
            key_charge: u64::from_be_bytes(bytes[22..].try_into().unwrap()),
        })
    }

    fn save(self, host: &mut Host<'_>) -> Result<(), DatabaseError> {
        let mut bytes = [0; 30];
        bytes[0] = (u8::from(self.execution) << 1) | u8::from(self.payer.is_some());
        bytes[1..21].copy_from_slice(self.payer.unwrap_or_default().as_slice());
        bytes[21] = self.payment_frame;
        bytes[22..].copy_from_slice(&self.key_charge.to_be_bytes());
        host.state_mut()
            .account(&NONCE_MANAGER_ADDRESS)?
            .set_extension(AccountExtension::copy_from_slice(&bytes));
        Ok(())
    }

    fn charge_at(&self, index: u64) -> u64 {
        if self.payer.is_some() && u64::from(self.payment_frame) == index {
            self.key_charge
        } else {
            0
        }
    }
}

pub(super) fn state_gas_left(
    host: &mut Host<'_>,
    ctx: &FrameContext,
) -> Result<u64, DatabaseError> {
    let used =
        if ctx.max_cost.is_some() { Approval::read(host)?.charge_at(ctx.tx.frameIndex) } else { 0 };
    Ok(ctx.tx.stateGasLeft.saturating_sub(used))
}

pub(super) fn grant(
    host: &mut Host<'_>,
    ctx: &FrameContext,
    target: Address,
    scope: u64,
) -> Result<Result<(), InstrStop>, DatabaseError> {
    let Some(max_cost) = ctx.max_cost else {
        return Ok(Ok(()));
    };
    let mut approval = Approval::read(host)?;
    let execution = scope & u64::from(flags::APPROVE_EXECUTION) != 0;
    let payment = scope & u64::from(flags::APPROVE_PAYMENT) != 0;
    if execution && (approval.execution || ctx.tx.sender != target)
        || payment && (approval.payer.is_some() || !(approval.execution || execution))
    {
        return Ok(Err(InstrStop::Revert));
    }
    if payment {
        let state = host.state_mut();
        let Some(balance) = state.account(&target)?.balance().checked_sub(max_cost) else {
            return Ok(Err(InstrStop::Revert));
        };
        let nonce = state.account(&ctx.tx.sender)?.nonce();
        if ctx.nonce_keys.is_empty() && nonce == u64::MAX {
            return Ok(Err(InstrStop::Revert));
        }
        let mut slots = Vec::with_capacity(ctx.nonce_keys.len());
        for key in &ctx.nonce_keys {
            let slot = keyed_nonce_slot(ctx.tx.sender, *key).into();
            if state.storage_slot_untracked(&NONCE_MANAGER_ADDRESS, &slot)?.is_zero() {
                approval.key_charge += frame_gas::KEYED_NONCE_FIRST_USE_STATE_GAS;
            }
            slots.push(slot);
        }
        if approval.key_charge > ctx.tx.stateGasLeft {
            return Ok(Err(InstrStop::OutOfGas));
        }
        state.account(&target)?.set_balance(balance);
        if slots.is_empty() {
            state.account(&ctx.tx.sender)?.set_nonce(nonce + 1);
        } else {
            for slot in slots {
                state
                    .storage_slot(&NONCE_MANAGER_ADDRESS, slot)?
                    .set(U256::from(ctx.tx.nonce.saturating_add(1)));
            }
        }
        approval.payer = Some(target);
        approval.payment_frame = ctx.tx.frameIndex as u8;
    }
    approval.execution |= execution;
    approval.save(host)?;
    Ok(Ok(()))
}

fn context(
    tx: &TxFrame,
    budget: FrameFeeBudget,
    legacy_nonce: u64,
    receipts: &[FrameReceipt],
    state_gas: u64,
) -> FrameContext {
    let index = receipts.len();
    let frames = tx
        .frames
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let receipt = receipts.get(i);
            Vm::FrameTxFrame {
                mode: f.mode,
                flags: f.flags,
                target: f.resolved_target(tx.sender),
                gasLimit: f.gas_limit,
                stateGasLimit: f.state_gas_limit,
                value: f.value,
                data: f.data.clone(),
                status: receipt.map_or(0, |r| r.status),
                executionGasUsed: receipt.map_or(0, |r| r.execution_gas_used),
                stateGasUsed: receipt.map_or(0, |r| r.state_gas_used),
            }
        })
        .collect();
    let signatures = tx
        .signatures
        .iter()
        .map(|s| Vm::FrameTxSignature {
            scheme: s.scheme,
            signer: s.resolved_signer(tx.sender).unwrap_or_default(),
            msgHash: if s.msg.is_empty() { B256::ZERO } else { B256::from_slice(&s.msg) },
            signature: s.signature.clone(),
        })
        .collect();
    FrameContext {
        legacy_nonce,
        nonce_keys: tx.nonce_keys.clone(),
        max_cost: Some(budget.max_cost),
        tx: Vm::FrameTx {
            sender: tx.sender,
            nonce: tx.nonce,
            stateGasLeft: state_gas,
            sigHash: tx.signature_hash(),
            maxPriorityFeePerGas: tx.max_priority_fee_per_gas,
            maxFee: tx.max_fee,
            gasPrice: budget.gas_price,
            blobCount: tx.blob_versioned_hashes.len() as u64,
            frameIndex: index as u64,
            frames,
            signatures,
            trace: Vm::FrameTxTrace {
                balanceDiffs: vec![],
                storageDiffs: vec![],
                codeDiffs: vec![],
                nonceDiffs: vec![],
                events: vec![],
                gasPreCharge: U256::ZERO,
                gasPayer: Address::ZERO,
            },
            approvableScopes: u64::from(tx.frames[index].flags & flags::APPROVE_EXECUTION_PAYMENT),
        },
    }
}

fn default_scope(tx: &TxFrame, frame: &Frame, target: Address) -> Option<u64> {
    let scope = frame.flags & flags::APPROVE_EXECUTION_PAYMENT;
    let signature = tx.signatures.get(usize::from(scope & flags::APPROVE_EXECUTION == 0))?;
    (scope != 0
        && signature.scheme == scheme::SECP256K1
        && signature.msg.is_empty()
        && signature.resolved_signer(tx.sender) == Some(target))
    .then_some(u64::from(scope))
}

fn receipt(status: u8, execution_gas_used: u64) -> FrameReceipt {
    FrameReceipt { status, execution_gas_used, state_gas_used: 0, logs: vec![] }
}

pub(super) fn run(
    req: Request<'_, '_>,
    budget: FrameFeeBudget,
) -> HandlerResult<TxResult<EthEvmTypes>> {
    let host = req.host;
    let tx = *req.tx.inner();
    let previous_context = host.ext_mut().runtime.take();
    // The per-frame messages share an implicit trace root. Offset the call depth and the
    // call-depth limit together, just as evm2 does for nested transaction scopes.
    let depth = host.initial_call_depth();
    host.set_initial_call_depth(depth + 1);
    let outcome = run_frames(host, tx, budget);
    host.set_initial_call_depth(depth);
    host.ext_mut().runtime = previous_context;
    outcome
}

fn run_frames(
    host: &mut Host<'_>,
    tx: &TxFrame,
    budget: FrameFeeBudget,
) -> HandlerResult<TxResult<EthEvmTypes>> {
    let legacy_nonce =
        host.state_mut().account_info_untracked(&tx.sender)?.unwrap_or_default().nonce;
    let original_extension = host
        .state_mut()
        .account(&NONCE_MANAGER_ADDRESS)?
        .get()
        .map(|a| a.extension.clone())
        .unwrap_or_default();
    if !original_extension.is_empty() {
        host.state_mut().account(&NONCE_MANAGER_ADDRESS)?.set_extension(Default::default());
    }
    warm_base_accounts(host, TxKind::Call(tx.sender));
    host.ext_mut().pending_codes.clear();
    let features = host.version().features;
    let (standard, floor, max) = tx.gas_limits().ok_or_else(|| invalid("frame gas overflow"))?;
    let mut receipts = Vec::with_capacity(tx.frames.len());
    let mut refund = 0i64;
    let mut start = 0;
    while start < tx.frames.len() {
        let end = start
            + tx.frames[start..]
                .iter()
                .position(|f| f.flags & flags::ATOMIC_BATCH == 0)
                .ok_or_else(|| invalid("unterminated frame batch"))?;
        let checkpoint = host.state().checkpoint();
        let refund_before = refund;
        for index in start..=end {
            let frame = &tx.frames[index];
            if frame.is_dep_verify() {
                receipts.push(receipt(1, frame.gas_limit));
                continue;
            }
            let frame_checkpoint = host.state().checkpoint();
            let mut got = run_frame(host, tx, frame, budget, legacy_nonce, &receipts, &mut refund)?;
            if got.status == 0 && frame.mode == mode::VERIFY {
                return Err(invalid(format!("VERIFY frame {index} failed")));
            }
            let failed = got.status == 0;
            if failed {
                host.state_mut().rollback(frame_checkpoint, features);
                got.logs.clear();
            } else {
                // Transient storage belongs to each frame. Journal the clears so an enclosing
                // atomic batch can roll back writes and clears as a single unit.
                let slots: Vec<_> = host.state().journal()[frame_checkpoint.journal_len()..]
                    .iter()
                    .filter_map(|entry| match entry {
                        evm2::JournalEntry::TransientStorageChange { address, key, .. } => {
                            Some((*address, *key))
                        }
                        _ => None,
                    })
                    .collect();
                for (address, key) in slots {
                    host.state_mut().tstore(&address, &key, &U256::ZERO);
                }
            }
            receipts.push(got);
            if failed {
                if end > start {
                    host.state_mut().rollback(checkpoint, features);
                    refund = refund_before;
                    for r in &mut receipts[start..] {
                        r.logs.clear();
                        r.state_gas_used = 0;
                    }
                    receipts.extend((index + 1..=end).map(|_| receipt(2, 0)));
                }
                break;
            }
        }
        start = end + 1;
    }
    let payer = Approval::read(host)?.payer.ok_or_else(|| invalid("no payer approved"))?;
    host.state_mut().account(&NONCE_MANAGER_ADDRESS)?.set_extension(original_extension);
    let state_gas = receipts.iter().map(|r| r.state_gas_used).sum::<u64>();
    let execution_gas = standard
        - tx.sum_frame_gas().ok_or_else(|| invalid("frame gas overflow"))?
        + receipts.iter().map(|r| r.execution_gas_used).sum::<u64>();
    let gross = execution_gas + state_gas;
    let refund = u64::try_from(refund).unwrap_or_default().min(gross / 5);
    let charged = (execution_gas.saturating_sub(refund).max(floor) + state_gas).min(max);
    let block_gas = (execution_gas.max(floor) + state_gas).min(max);
    let settlement = budget.settle(charged);
    for (addr, amount) in
        [(payer, settlement.payer_refund), (host.block().beneficiary, settlement.priority_fee_paid)]
    {
        if !amount.is_zero() {
            let mut account = host.state_mut().account(&addr)?;
            let balance = account
                .balance()
                .checked_add(amount)
                .ok_or_else(|| invalid("frame fee settlement overflow"))?;
            account.set_balance(balance);
        }
    }
    Ok(TxResult::<EthEvmTypes> {
        status: true,
        stop: InstrStop::Return,
        total_gas_spent: block_gas,
        state_gas_spent: state_gas,
        refunded: block_gas - charged,
        ext: Some(FrameOutcome {
            sender: tx.sender,
            gas_limit: max,
            payer,
            receipts,
            charged_gas: charged,
            block_gas,
        }),
        ..Default::default()
    })
}

fn run_frame(
    host: &mut Host<'_>,
    tx: &TxFrame,
    frame: &Frame,
    budget: FrameFeeBudget,
    legacy_nonce: u64,
    previous: &[FrameReceipt],
    refund: &mut i64,
) -> HandlerResult<FrameReceipt> {
    let target = frame.resolved_target(tx.sender);
    let before = Approval::read(host)?;
    let caller = if frame.mode == mode::SENDER {
        if !before.execution {
            return Err(invalid("SENDER frame before approval"));
        }
        tx.sender
    } else {
        ENTRY_POINT_ADDRESS
    };
    let missing_sender =
        host.state_mut().account_info_untracked(&tx.sender)?.is_none_or(|a| a.is_empty());
    let mut gas = GasTracker::new(frame.gas_limit);
    let warm = u64::from(evm2::interpreter::gas::WARM_STORAGE_READ_COST);
    let cold = host.version().gas_params.cold_account_additional_cost();
    if gas.spend(warm).is_err() {
        return Ok(receipt(0, frame.gas_limit));
    }
    let mut target_account = host.state_mut().account(&target)?;
    if !target_account.is_warm() {
        if gas.spend(cold).is_err() {
            return Ok(receipt(0, frame.gas_limit));
        }
        target_account.warm();
    }
    let empty = target_account.get().is_none_or(|a| a.is_empty());
    let empty_code = target_account.is_empty_code_hash();
    drop(target_account);
    let transfer_charge = if !frame.value.is_zero()
        && empty
        && host.state_mut().account(&caller)?.balance() >= frame.value
    {
        frame_gas::NEW_ACCOUNT_STATE_GAS
    } else {
        0
    };
    if transfer_charge > frame.state_gas_limit {
        return Ok(receipt(0, frame.gas_limit));
    }
    let ctx = Arc::new(context(
        tx,
        budget,
        legacy_nonce,
        previous,
        frame.state_gas_limit - transfer_charge,
    ));
    host.ext_mut().runtime = Some(ctx.clone());
    let chain_id = host.version().chain_id;
    *host.tx_env_mut() = evm2::env::TxEnvExt {
        origin: caller,
        gas_price: budget.gas_price,
        chain_id: U256::from(chain_id),
        blob_hashes: tx.blob_versioned_hashes.iter().copied().map(Into::into).collect(),
        ..Default::default()
    };
    let caller_nonce = host.state_mut().account_info_untracked(&caller)?.unwrap_or_default().nonce;
    let mut initial = prepare_initial_frame(
        host,
        caller,
        caller_nonce,
        TxKind::Call(target),
        &frame.data,
        frame.value,
        &mut gas,
    )?;
    initial.message.caller_is_static = frame.mode == mode::VERIFY;
    let logs_start = host.logs().len();
    let result = execute_initial_frame(host, initial, &mut gas, frame.gas_limit, 0)?;
    let spent = frame.gas_limit - result.gas.remaining();
    if !result.is_success() {
        host.ext_mut().pending_codes.clear();
        return Ok(receipt(0, spent));
    }
    super::adoption::finish(host)?;
    if frame.mode == mode::VERIFY && empty_code && !host.precompiles().contains(&target) {
        let scope = default_scope(tx, frame, target)
            .ok_or_else(|| invalid("default VERIFY signature mismatch"))?;
        if grant(host, &ctx, target, scope)?.is_err() {
            return Err(invalid("default VERIFY payment failed"));
        }
    }
    let after = Approval::read(host)?;
    let mut state_gas_used = transfer_charge + after.charge_at(ctx.tx.frameIndex);
    if !tx.uses_keyed_nonces() && missing_sender && before.payer.is_none() && after.payer.is_some()
    {
        state_gas_used += frame_gas::NEW_ACCOUNT_STATE_GAS;
        if state_gas_used > frame.state_gas_limit {
            return Err(invalid("sender creation exceeds frame state gas"));
        }
    }
    if !frame.value.is_zero() && target != tx.sender {
        let log = Log::new_unchecked(
            alloy_primitives::address!("fffffffffffffffffffffffffffffffffffffffe"),
            vec![
                alloy_primitives::keccak256("Transfer(address,address,uint256)"),
                tx.sender.into_word(),
                target.into_word(),
            ],
            frame.value.to_be_bytes::<32>().to_vec().into(),
        );
        host.logs_mut().insert(logs_start, log);
    }
    *refund += result.gas.refunded();
    Ok(FrameReceipt {
        status: 1,
        execution_gas_used: spent,
        state_gas_used,
        logs: host.logs()[logs_start..].to_vec(),
    })
}
