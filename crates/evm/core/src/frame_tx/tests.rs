//! evm2 regressions for transaction-scoped approval, frame gas and EIP-1153 isolation.
use super::*;
use alloy_consensus::transaction::Recovered;
use evm2::{AccountInfo, Precompiles, bytecode::Bytecode, evm::InMemoryDB};
use foundry_primitives::{Frame, flags, frame_gas, mode};
const TEST_GAS_LIMIT: u64 = 100_000;
const STATUS_SUCCESS: u8 = 1;
const STATUS_FAILED: u8 = 0;

fn test_evm(
    accounts: impl IntoIterator<Item = (Address, U256, u64, Bytecode)>,
) -> Evm<'static, EthEvmTypes> {
    test_evm_with(EthereumOptions { eip8298: true, ..Default::default() }, accounts)
}

fn test_evm_with(
    ext: EthereumOptions,
    accounts: impl IntoIterator<Item = (Address, U256, u64, Bytecode)>,
) -> Evm<'static, EthEvmTypes> {
    let mut db = InMemoryDB::default();
    for (address, balance, nonce, code) in accounts {
        db.insert_account_info(
            &address,
            AccountInfo::default().with_balance(balance).with_nonce(nonce).with_code(code),
        );
    }
    let spec = SpecId::OSAKA;
    let block =
        evm2::env::BlockEnvExt { gas_limit: U256::from(30_000_000), ext, ..Default::default() };
    Evm::new_with_execution_config_and_ext(
        execution_config::<true>(spec, Version::new(spec)),
        spec,
        block,
        registry(spec),
        db,
        Precompiles::base(spec),
        Default::default(),
    )
}

fn execute(evm: &mut Evm<'_, EthEvmTypes>, tx: &TxFrame) -> FrameOutcome {
    let tx = Recovered::new_unchecked(EthTx::Frame(Box::new(tx.clone())), tx.sender);
    evm.transact(&tx).unwrap().commit().ext.unwrap()
}

fn frame_statuses(outcome: &FrameOutcome) -> Vec<u8> {
    outcome.receipts.iter().map(|r| r.status).collect()
}

fn approver_code(scope: u8, mutate: bool) -> Bytecode {
    let mut code = Vec::new();
    if mutate {
        // SSTORE(0, calldataload(0)); LOG0(0, 0).
        code.extend_from_slice(&[0x5f, 0x35, 0x5f, 0x55, 0x5f, 0x5f, 0xa0]);
    }
    // APPROVE(0, 0, scope).
    code.extend_from_slice(&[0x60, scope, 0x5f, 0x5f, 0xaa]);
    Bytecode::new_raw(code.into())
}

fn reverter_code() -> Bytecode {
    Bytecode::new_raw(vec![0x5f, 0x5f, 0xfd].into())
}

fn push_word(code: &mut Vec<u8>, value: U256) {
    if value.is_zero() {
        code.push(0x5f);
        return;
    }
    let bytes = value.to_be_bytes::<32>();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap();
    let value = &bytes[first..];
    code.push(0x5f + value.len() as u8);
    code.extend_from_slice(value);
}

fn push_label(code: &mut Vec<u8>) -> usize {
    code.push(0x61);
    let patch = code.len();
    code.extend_from_slice(&[0, 0]);
    patch
}

fn patch_label(code: &mut [u8], patch: usize, destination: usize) {
    code[patch..patch + 2].copy_from_slice(&u16::try_from(destination).unwrap().to_be_bytes());
}

#[derive(Clone, Copy)]
struct NestedApproval {
    target: Option<Address>,
    scope: u8,
    length: U256,
    succeeds: bool,
}

/// Builds code whose empty-calldata entry point makes the requested calls,
/// while non-empty self-calls execute `APPROVE(scope, length)`.
fn nested_approver_code(calls: &[NestedApproval]) -> Bytecode {
    nested_approver_code_with_result(calls, true)
}

fn nested_approver_code_with_result(calls: &[NestedApproval], root_succeeds: bool) -> Bytecode {
    let mut code = vec![0x36]; // CALLDATASIZE.
    let child_patch = push_label(&mut code);
    code.push(0x57); // JUMPI.

    for call in calls {
        // Store the scope and return-data length as two calldata words.
        push_word(&mut code, U256::from(call.scope));
        code.extend_from_slice(&[0x5f, 0x52]); // MSTORE(0, scope).
        push_word(&mut code, call.length);
        code.extend_from_slice(&[0x60, 0x20, 0x52]); // MSTORE(32, length).

        // CALL(gas=30_000, target, value=0, in=[0, 64], out=[]).
        code.extend_from_slice(&[0x5f, 0x5f, 0x60, 0x40, 0x5f, 0x5f]);
        if let Some(target) = call.target {
            code.push(0x73);
            code.extend_from_slice(target.as_slice());
        } else {
            code.push(0x30); // ADDRESS.
        }
        code.extend_from_slice(&[0x61, 0x75, 0x30, 0xf1]);

        if !call.succeeds {
            code.push(0x15); // ISZERO.
        }
        let success_patch = push_label(&mut code);
        code.push(0x57); // JUMPI.
        code.extend_from_slice(&[0x5f, 0x5f, 0xfd]); // Unexpected result: REVERT(0, 0).
        let success = code.len();
        code.push(0x5b); // JUMPDEST.
        patch_label(&mut code, success_patch, success);
    }
    if root_succeeds {
        code.push(0x00); // STOP.
    } else {
        code.extend_from_slice(&[0x5f, 0x5f, 0xfd]); // REVERT(0, 0).
    }

    let child = code.len();
    code.push(0x5b); // JUMPDEST.
    code.extend_from_slice(&[
        0x5f, 0x35, // CALLDATALOAD(0): scope.
        0x60, 0x20, 0x35, // CALLDATALOAD(32): length.
        0x5f, // offset = 0.
        0xaa, // APPROVE.
    ]);
    patch_label(&mut code, child_patch, child);
    Bytecode::new_raw(code.into())
}

fn approval_frame(target: Address, frame_mode: u8, frame_flags: u8, value: u64) -> Frame {
    Frame {
        mode: frame_mode,
        flags: frame_flags,
        target: Some(target),
        gas_limit: TEST_GAS_LIMIT,
        data: U256::from(value).to_be_bytes::<32>().into(),
        ..Default::default()
    }
}

fn empty_approval_frame(target: Address, frame_flags: u8) -> Frame {
    Frame {
        mode: mode::DEFAULT,
        flags: frame_flags,
        target: Some(target),
        gas_limit: 250_000,
        ..Default::default()
    }
}

fn approval_tx(sender: Address, nonce: u64, chain_id: u64, frames: Vec<Frame>) -> TxFrame {
    let mut tx =
        TxFrame { chain_id: U256::from(chain_id), nonce, sender, frames, ..Default::default() };
    // One wei per gas of budget with a one-wei tip, so `max_cost` is
    // `max_gas` at a zero base fee and payment approval needs funds.
    tx.max_fee = U256::from(tx.max_gas());
    tx.max_priority_fee_per_gas = U256::ONE;
    tx
}

#[test]
fn frame_target_warmth_persists_only_after_success() {
    let sender = Address::repeat_byte(0x10);
    let retained_warm = Address::repeat_byte(0x20);
    let reverted_warm = Address::repeat_byte(0x30);
    let cold_oog = Address::repeat_byte(0x40);
    let mut evm = test_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (retained_warm, U256::ZERO, 0, Bytecode::new_raw(vec![0x00].into())),
        (reverted_warm, U256::ZERO, 0, reverter_code()),
        (cold_oog, U256::ZERO, 0, Bytecode::new_raw(vec![0x00].into())),
    ]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        approval_frame(sender, mode::DEFAULT, flags::APPROVE_EXECUTION_PAYMENT, 0),
        Frame {
            mode: mode::DEFAULT,
            target: Some(retained_warm),
            gas_limit: 2_600,
            ..Default::default()
        },
        Frame {
            mode: mode::DEFAULT,
            target: Some(retained_warm),
            gas_limit: 100,
            ..Default::default()
        },
        Frame {
            mode: mode::DEFAULT,
            target: Some(reverted_warm),
            gas_limit: 2_604,
            ..Default::default()
        },
        Frame {
            mode: mode::DEFAULT,
            target: Some(reverted_warm),
            gas_limit: 2_604,
            ..Default::default()
        },
        Frame {
            mode: mode::DEFAULT,
            target: Some(cold_oog),
            gas_limit: 2_599,
            ..Default::default()
        },
    ]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [
        STATUS_SUCCESS,
        STATUS_SUCCESS,
        STATUS_SUCCESS,
        STATUS_FAILED,
        STATUS_FAILED,
        STATUS_FAILED,
    ]);
    assert_eq!(outcome.receipts[1].execution_gas_used, 2_600);
    assert_eq!(outcome.receipts[2].execution_gas_used, 100);
    assert_eq!(outcome.receipts[3].execution_gas_used, 2_604);
    assert_eq!(outcome.receipts[4].execution_gas_used, 2_604);
    assert_eq!(outcome.receipts[5].execution_gas_used, 2_599);
}

#[test]
fn atomic_rollback_restores_target_coldness() {
    let sender = Address::repeat_byte(0x05);
    let target = Address::repeat_byte(0x06);
    let reverter = Address::repeat_byte(0x07);
    let mut evm = test_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (target, U256::ZERO, 0, Bytecode::new_raw(vec![0x00].into())),
        (reverter, U256::ZERO, 0, reverter_code()),
    ]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        approval_frame(sender, mode::DEFAULT, flags::APPROVE_EXECUTION_PAYMENT, 0),
        Frame {
            mode: mode::DEFAULT,
            flags: flags::ATOMIC_BATCH,
            target: Some(target),
            gas_limit: 2_600,
            ..Default::default()
        },
        approval_frame(reverter, mode::DEFAULT, 0, 0),
        Frame { mode: mode::DEFAULT, target: Some(target), gas_limit: 2_600, ..Default::default() },
    ]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [
        STATUS_SUCCESS,
        STATUS_SUCCESS,
        STATUS_FAILED,
        STATUS_SUCCESS
    ]);
    assert_eq!(outcome.receipts[1].execution_gas_used, 2_600);
    assert_eq!(outcome.receipts[3].execution_gas_used, 2_600);
}

#[test]
fn value_frame_without_state_budget_halts() {
    let sender = Address::repeat_byte(0x34);
    let fresh = Address::repeat_byte(0x35);
    let mut evm =
        test_evm([(sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false))]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        approval_frame(sender, mode::DEFAULT, flags::APPROVE_EXECUTION_PAYMENT, 0),
        Frame {
            mode: mode::SENDER,
            target: Some(fresh),
            gas_limit: 30_000,
            state_gas_limit: frame_gas::NEW_ACCOUNT_STATE_GAS - 1,
            value: U256::from(5u64),
            ..Default::default()
        },
    ]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [STATUS_SUCCESS, STATUS_FAILED]);
    let halted = &outcome.receipts[1];
    assert_eq!(halted.execution_gas_used, 30_000);
    assert_eq!(halted.state_gas_used, 0);
    assert!(halted.logs.is_empty());
}

#[test]
fn transient_storage_is_cleared_between_frames() {
    let sender = Address::repeat_byte(0x0c);
    let target = Address::repeat_byte(0x0d);
    // Non-empty calldata stores 1 in transient slot 0. Empty calldata reads
    // that slot and persists it to storage slot 0.
    let code = Bytecode::new_raw(
        vec![
            0x36, 0x60, 0x0b, 0x57, 0x60, 0x00, 0x5c, 0x60, 0x00, 0x55, 0x00, 0x5b, 0x60, 0x01,
            0x60, 0x00, 0x5d, 0x00,
        ]
        .into(),
    );
    let mut evm = test_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (target, U256::ZERO, 0, code),
    ]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        approval_frame(sender, mode::DEFAULT, flags::APPROVE_EXECUTION_PAYMENT, 0),
        Frame {
            mode: mode::DEFAULT,
            target: Some(target),
            gas_limit: TEST_GAS_LIMIT,
            data: vec![1].into(),
            ..Default::default()
        },
        Frame {
            mode: mode::DEFAULT,
            target: Some(target),
            gas_limit: TEST_GAS_LIMIT,
            ..Default::default()
        },
    ]);

    execute(&mut evm, &tx);

    assert_eq!(evm.state_mut().storage_slot_untracked(&target, &U256::ZERO).unwrap(), U256::ZERO);
}

#[test]
fn nested_self_calls_apply_each_approval_at_its_opcode_boundary() {
    let sender = Address::repeat_byte(0x12);
    let code = nested_approver_code(&[
        NestedApproval {
            target: None,
            scope: flags::APPROVE_EXECUTION,
            length: U256::ZERO,
            succeeds: true,
        },
        NestedApproval {
            target: None,
            scope: flags::APPROVE_PAYMENT,
            length: U256::ZERO,
            succeeds: true,
        },
    ]);
    let mut evm = test_evm([(sender, U256::MAX, 0, code)]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![empty_approval_frame(
        sender,
        flags::APPROVE_EXECUTION_PAYMENT,
    )]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [STATUS_SUCCESS]);
    assert_eq!(outcome.payer, sender);
    assert_eq!(evm.state_mut().account_info_untracked(&sender).unwrap().unwrap().nonce, 1);
}

#[test]
fn caught_nested_duplicate_approval_reverts_only_that_call() {
    let sender = Address::repeat_byte(0x13);
    let code = nested_approver_code(&[
        NestedApproval {
            target: None,
            scope: flags::APPROVE_EXECUTION_PAYMENT,
            length: U256::ZERO,
            succeeds: true,
        },
        NestedApproval {
            target: None,
            scope: flags::APPROVE_EXECUTION_PAYMENT,
            length: U256::ZERO,
            succeeds: false,
        },
    ]);
    let mut evm = test_evm([(sender, U256::MAX, 0, code)]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![empty_approval_frame(
        sender,
        flags::APPROVE_EXECUTION_PAYMENT,
    )]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [STATUS_SUCCESS]);
    assert_eq!(evm.state_mut().account_info_untracked(&sender).unwrap().unwrap().nonce, 1);
}

#[test]
fn rejected_duplicate_approval_still_charges_return_memory_expansion() {
    fn gas_used(length: U256) -> u64 {
        let sender = Address::repeat_byte(0x13);
        let code = nested_approver_code(&[
            NestedApproval {
                target: None,
                scope: flags::APPROVE_EXECUTION_PAYMENT,
                length: U256::ZERO,
                succeeds: true,
            },
            NestedApproval {
                target: None,
                scope: flags::APPROVE_EXECUTION_PAYMENT,
                length,
                succeeds: false,
            },
        ]);
        let mut evm = test_evm([(sender, U256::MAX, 0, code)]);
        let tx = approval_tx(sender, 0, evm.version().chain_id, vec![empty_approval_frame(
            sender,
            flags::APPROVE_EXECUTION_PAYMENT,
        )]);
        execute(&mut evm, &tx).receipts[0].execution_gas_used
    }

    // C_mem(256 words) - C_mem(1 word) = (3*256 + 256^2/512) - 3.
    assert_eq!(gas_used(U256::from(8192)) - gas_used(U256::from(32)), 893);
}

#[test]
fn caught_foreign_approval_reverts_and_is_not_recorded() {
    let sender = Address::repeat_byte(0x14);
    let foreign = Address::repeat_byte(0x15);
    let code = nested_approver_code(&[
        NestedApproval {
            target: Some(foreign),
            scope: flags::APPROVE_EXECUTION,
            length: U256::ZERO,
            succeeds: false,
        },
        NestedApproval {
            target: None,
            scope: flags::APPROVE_EXECUTION_PAYMENT,
            length: U256::ZERO,
            succeeds: true,
        },
    ]);
    let mut evm = test_evm([
        (sender, U256::MAX, 0, code),
        (foreign, U256::ZERO, 0, approver_code(flags::APPROVE_EXECUTION, false)),
    ]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![empty_approval_frame(
        sender,
        flags::APPROVE_EXECUTION_PAYMENT,
    )]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [STATUS_SUCCESS]);
    assert_eq!(outcome.payer, sender);
}

#[test]
fn caught_oog_approval_is_not_recorded() {
    let sender = Address::repeat_byte(0x16);
    let code = nested_approver_code(&[
        NestedApproval {
            target: None,
            scope: flags::APPROVE_EXECUTION,
            length: U256::MAX,
            succeeds: false,
        },
        NestedApproval {
            target: None,
            scope: flags::APPROVE_PAYMENT,
            length: U256::ZERO,
            succeeds: false,
        },
        NestedApproval {
            target: None,
            scope: flags::APPROVE_EXECUTION_PAYMENT,
            length: U256::ZERO,
            succeeds: true,
        },
    ]);
    let mut evm = test_evm([(sender, U256::MAX, 0, code)]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![empty_approval_frame(
        sender,
        flags::APPROVE_EXECUTION_PAYMENT,
    )]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [STATUS_SUCCESS]);
    assert_eq!(evm.state_mut().account_info_untracked(&sender).unwrap().unwrap().nonce, 1);
}

#[test]
fn sender_frame_executes_after_payment_moves_nonce_to_max() {
    let sender = Address::repeat_byte(0x70);
    let writer = Address::repeat_byte(0x71);
    let writer_code = Bytecode::new_raw(vec![0x60, 0x01, 0x5f, 0x55, 0x00].into());
    let mut evm = test_evm([
        (sender, U256::MAX, u64::MAX - 1, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (writer, U256::ZERO, 0, writer_code),
    ]);
    let tx = approval_tx(sender, u64::MAX - 1, evm.version().chain_id, vec![
        approval_frame(sender, mode::DEFAULT, flags::APPROVE_EXECUTION_PAYMENT, 0),
        approval_frame(writer, mode::SENDER, 0, 0),
    ]);

    let outcome = execute(&mut evm, &tx);

    assert_eq!(frame_statuses(&outcome), [STATUS_SUCCESS, STATUS_SUCCESS]);
    assert_eq!(evm.state_mut().account_info_untracked(&sender).unwrap().unwrap().nonce, u64::MAX);
    assert_eq!(evm.state_mut().storage_slot_untracked(&writer, &U256::ZERO).unwrap(), U256::ONE);
}

#[test]
fn later_frames_execute_code_adopted_by_a_successful_frame() {
    let sender = Address::repeat_byte(0x11);
    let adopter = Address::repeat_byte(0x22);
    let template = Address::repeat_byte(0x33);
    let reverter = Address::repeat_byte(0x44);
    // Increment slot zero before adopting the template. The second call should execute the adopted
    // STOP.
    let mut code = vec![0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55, 0x73];
    code.extend_from_slice(template.as_slice());
    code.extend_from_slice(&[0xa7, 0x50, 0x00]);
    let template_code = Bytecode::new_raw(vec![0x00].into());
    let mut evm = test_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (adopter, U256::ZERO, 0, Bytecode::new_raw(code.into())),
        (template, U256::ZERO, 0, template_code.clone()),
        (reverter, U256::ZERO, 0, reverter_code()),
    ]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        empty_approval_frame(sender, flags::APPROVE_EXECUTION_PAYMENT),
        empty_approval_frame(adopter, 0),
        empty_approval_frame(adopter, 0),
        empty_approval_frame(reverter, 0),
    ]);
    let outcome = execute(&mut evm, &tx);
    assert_eq!(frame_statuses(&outcome), [1, 1, 1, 0]);
    assert_eq!(evm.state_mut().storage_slot_untracked(&adopter, &U256::ZERO).unwrap(), U256::ONE);
    assert_eq!(evm.state_mut().code_untracked(&adopter).unwrap(), template_code);
}

#[test]
fn claims_match_by_verifier_and_resolved_bytes() {
    let sig_hash = B256::repeat_byte(0x5a);
    let claim = |key: u8, msg: B256| {
        let mut data = vec![32, 32];
        data.extend_from_slice(&[key; 32]);
        data.extend_from_slice(msg.as_slice());
        data
    };
    let verifier = Address::with_last_byte(0xa1);
    let mut proof_frame = claim(1, B256::ZERO);
    proof_frame.extend_from_slice(&[9; 65]);
    let frame = |mode, target, data: Vec<u8>| Vm::FrameTxFrame {
        mode,
        flags: 0,
        target,
        gasLimit: 0,
        stateGasLimit: 0,
        value: U256::ZERO,
        data: data.into(),
        status: 0,
        executionGasUsed: 0,
        stateGasUsed: 0,
    };
    let tx = Vm::FrameTx {
        sender: Address::ZERO,
        nonce: 0,
        stateGasLeft: 0,
        sigHash: sig_hash,
        maxPriorityFeePerGas: U256::ZERO,
        maxFee: U256::ZERO,
        gasPrice: U256::ZERO,
        blobCount: 0,
        frameIndex: 1,
        frames: vec![
            frame(MODE_PROOF, verifier, proof_frame),
            frame(1, verifier, claim(2, B256::ZERO)),
        ],
        signatures: vec![],
        trace: Vm::FrameTxTrace {
            balanceDiffs: vec![],
            storageDiffs: vec![],
            codeDiffs: vec![],
            nonceDiffs: vec![],
            events: vec![],
            gasPreCharge: U256::ZERO,
            gasPayer: Address::ZERO,
        },
        approvableScopes: 0,
    };
    let word = |address: Address| address.into_word().into();

    // A zero message and the signature hash name the same claim.
    assert!(has_claim(&tx, word(verifier), &claim(1, B256::ZERO)));
    assert!(has_claim(&tx, word(verifier), &claim(1, sig_hash)));
    assert!(!has_claim(&tx, word(verifier), &claim(1, B256::repeat_byte(1))));
    // Other verifiers, dirty upper bytes, and frames that are not proof frames match nothing.
    assert!(!has_claim(&tx, word(Address::with_last_byte(0xa2)), &claim(1, B256::ZERO)));
    assert!(!has_claim(&tx, word(verifier) | (Word::from(1) << 200), &claim(1, B256::ZERO)));
    assert!(!has_claim(&tx, word(verifier), &claim(2, B256::ZERO)));
    // The slice is the claim exactly, with a key that is not zero.
    assert!(!has_claim(&tx, word(verifier), &[claim(1, B256::ZERO), vec![0]].concat()));
    assert!(!has_claim(&tx, word(verifier), &claim(0, B256::ZERO)));
    assert!(!has_claim(&tx, word(verifier), &[]));
}

fn self_delegation_evm(
    accounts: impl IntoIterator<Item = (Address, U256, u64, Bytecode)>,
) -> Evm<'static, EthEvmTypes> {
    test_evm_with(EthereumOptions { eip7851: true, ..Default::default() }, accounts)
}

/// `SETSELFDELEGATE(delegate)`
fn redelegate(delegate: Address) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend_from_slice(delegate.as_slice());
    code.push(0xa7);
    code
}

/// `SSTORE(0, SLOAD(0) + 1)`
const COUNT: [u8; 7] = [0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55];

#[test]
fn self_delegation_is_written_when_the_frame_succeeds() {
    let sender = Address::repeat_byte(0x11);
    let [replaced, reverted, regular, zero] = [0x21, 0x22, 0x23, 0x24].map(Address::repeat_byte);
    let [old, new, plain, to_zero, caller, reverting, outer] =
        [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37].map(Address::repeat_byte);
    let raw = |code: Vec<u8>| Bytecode::new_raw(code.into());
    // Counts, then redelegates. The byte after the instruction must not run.
    let mut old_code = [COUNT.to_vec(), redelegate(new)].concat();
    old_code.push(0xfe);
    let call = |to: Address| {
        let mut code = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
        code.extend_from_slice(to.as_slice());
        code.extend_from_slice(&[0x62, 0x01, 0, 0, 0xf1, 0x50]);
        code
    };
    let delegated = Bytecode::new_eip7702;
    let mut evm = self_delegation_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (replaced, U256::ZERO, 0, delegated(old)),
        (reverted, U256::ZERO, 0, delegated(plain)),
        (zero, U256::ZERO, 0, delegated(to_zero)),
        (regular, U256::ZERO, 0, raw(redelegate(new))),
        (old, U256::ZERO, 0, raw(old_code)),
        (new, U256::ZERO, 0, raw(vec![0x60, 9, 0x5f, 0x55])),
        (plain, U256::ZERO, 0, raw(redelegate(new))),
        (to_zero, U256::ZERO, 0, raw(redelegate(Address::ZERO))),
        (caller, U256::ZERO, 0, raw([call(replaced), call(replaced)].concat())),
        // The redelegation succeeds and the call around it reverts.
        (reverting, U256::ZERO, 0, raw([call(reverted), vec![0x5f, 0x5f, 0xfd]].concat())),
        (outer, U256::ZERO, 0, raw(call(reverting))),
    ]);
    let slot = |evm: &mut Evm<'_, EthEvmTypes>, address| {
        evm.state_mut().storage_slot_untracked(&address, &U256::ZERO).unwrap()
    };
    let frames = |targets: &[Address]| {
        let mut frames = vec![empty_approval_frame(sender, flags::APPROVE_EXECUTION_PAYMENT)];
        frames.extend(targets.iter().map(|target| empty_approval_frame(*target, 0)));
        frames
    };
    let chain_id = evm.version().chain_id;

    // The old delegate runs for the rest of the frame.
    let outcome = execute(&mut evm, &approval_tx(sender, 0, chain_id, frames(&[caller])));
    assert_eq!(frame_statuses(&outcome), [1, 1]);
    assert_eq!(slot(&mut evm, replaced), U256::from(2));
    assert_eq!(evm.state_mut().code_untracked(&replaced).unwrap(), delegated(new));

    let outcome = execute(
        &mut evm,
        &approval_tx(sender, 1, chain_id, frames(&[replaced, outer, regular, zero])),
    );
    // A regular contract and a zero delegate halt.
    assert_eq!(frame_statuses(&outcome), [1, 1, 1, 0, 0]);
    assert_eq!(slot(&mut evm, replaced), U256::from(9));
    assert_eq!(evm.state_mut().code_untracked(&reverted).unwrap(), delegated(plain));
    assert_eq!(evm.state_mut().code_untracked(&zero).unwrap(), delegated(to_zero));

    // Without the call that reverts, the same account does change.
    let outcome = execute(&mut evm, &approval_tx(sender, 2, chain_id, frames(&[reverted])));
    assert_eq!(frame_statuses(&outcome), [1, 1]);
    assert_eq!(evm.state_mut().code_untracked(&reverted).unwrap(), delegated(new));
}

#[test]
fn later_frames_follow_a_new_self_delegation() {
    let sender = Address::repeat_byte(0x11);
    let [account, old, new] = [0x21, 0x31, 0x32].map(Address::repeat_byte);
    let mut evm = self_delegation_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (account, U256::ZERO, 0, Bytecode::new_eip7702(old)),
        (old, U256::ZERO, 0, Bytecode::new_raw(redelegate(new).into())),
        (new, U256::ZERO, 0, Bytecode::new_raw(COUNT.to_vec().into())),
    ]);
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        empty_approval_frame(sender, flags::APPROVE_EXECUTION_PAYMENT),
        empty_approval_frame(account, 0),
        empty_approval_frame(account, 0),
    ]);
    let outcome = execute(&mut evm, &tx);
    assert_eq!(frame_statuses(&outcome), [1, 1, 1]);
    assert_eq!(evm.state_mut().storage_slot_untracked(&account, &U256::ZERO).unwrap(), U256::ONE);
    // The cold delegate, the push, the access and the write.
    assert_eq!(outcome.receipts[1].execution_gas_used, 2600 + 3 + 100 + 9000);
}

#[test]
fn initcode_deposits_a_self_delegation_that_works_at_once() {
    let sender = Address::repeat_byte(0x11);
    let [factory, implementation] = [0x21, 0x31].map(Address::repeat_byte);
    let init = redelegate(implementation);
    // Copies the initcode from its own code, creates the account, calls it, stores its code size.
    let mut code = vec![0x60, 22, 0x60, 0, 0x5f, 0x39, 0x5f, 0x60, 22, 0x5f, 0x5f, 0xf5];
    code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x85, 0x62, 0x01, 0, 0, 0xf1, 0x50]);
    code.extend_from_slice(&[0x3b, 0x5f, 0x55, 0x00]);
    code[3] = code.len() as u8;
    code.extend_from_slice(&init);
    let mut evm = self_delegation_evm([
        (sender, U256::MAX, 0, approver_code(flags::APPROVE_EXECUTION_PAYMENT, false)),
        (factory, U256::ZERO, 0, Bytecode::new_raw(code.into())),
        (implementation, U256::ZERO, 0, Bytecode::new_raw(COUNT.to_vec().into())),
    ]);
    let mut frame = empty_approval_frame(factory, 0);
    frame.gas_limit = 200_000;
    let tx = approval_tx(sender, 0, evm.version().chain_id, vec![
        empty_approval_frame(sender, flags::APPROVE_EXECUTION_PAYMENT),
        frame,
    ]);
    assert_eq!(frame_statuses(&execute(&mut evm, &tx)), [1, 1]);
    let account = factory.create2_from_code(B256::ZERO, &init);
    let mut slot = |address| evm.state_mut().storage_slot_untracked(&address, &U256::ZERO).unwrap();
    assert_eq!(slot(factory), U256::from(23));
    assert_eq!(slot(account), U256::ONE);
    assert_eq!(
        evm.state_mut().code_untracked(&account).unwrap(),
        Bytecode::new_eip7702(implementation)
    );
}
