//! EIP-8141 frame transactions, end to end through a running node.
//!
//! The envelope tests in `foundry-primitives` prove the encoding and the
//! signature rules; these prove that a valid signed frame transaction is
//! accepted, mined and *executed* -- the storage and balance assertions below
//! fail if the frame loop is skipped.
//!
//! Author: taek <leekt216@gmail.com>

use crate::utils::http_provider;
use alloy_consensus::{Typed2718, proofs::calculate_receipt_root};
use alloy_eips::{Encodable2718, eip7840::BlobParams};
use alloy_network::{ReceiptResponse, TransactionBuilder};
use alloy_primitives::{Address, B256, Bytes, Sealable, U256, bytes, keccak256};
use alloy_provider::{Provider, ext::TraceApi};
use alloy_rpc_types::{
    TransactionRequest,
    trace::parity::{Action, TraceResults, TraceType},
};
use alloy_serde::WithOtherFields;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use anvil::{NodeConfig, eth::EthApi, spawn};
use foundry_common::provider::RetryProvider;
use foundry_evm_hardforks::EthereumHardfork;
use foundry_primitives::{
    DependencyWrapper, EXPIRY_VERIFIER_ADDRESS, EXPIRY_VERIFIER_RUNTIME_CODE, FoundryNetwork,
    FoundryReceiptEnvelope, Frame, FrameEnvelope, FrameReceipt, FrameSignature,
    NONCE_MANAGER_ADDRESS, RECENT_ROOT_ADDRESS, TxFrame, flags, frame_gas as gas, keyed_nonce_slot,
    mode, scheme,
};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::hazmat::PrehashSigner,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Deploys `5f355f5500`: `SSTORE(0, calldata[0..32])`, then stop. Payable by
/// virtue of having no value check at all.
const STORAGE_WRITER_INITCODE: Bytes = bytes!("645f355f55005f526005601bf3");

/// Deploys `5f5ffd`: `REVERT(0, 0)`, so every call to it fails.
const REVERTER_INITCODE: Bytes = bytes!("625f5ffd5f526003601df3");

/// Deploys `5f355f5560035f5faa`: write calldata to slot 0, then approve both scopes.
const MUTATING_APPROVER_INITCODE: Bytes = bytes!("685f355f5560035f5faa5f5260096017f3");

/// The metadata-free runtime emitted for `contracts/src/deprecated/P256Account.sol`.
///
/// The test installs the production runtime directly so it can focus on raw
/// frame-envelope admission and the account's VERIFY path without coupling the
/// Rust suite to an external Solidity build step. Slot zero is populated with
/// the key-derived signer below, exactly as the constructor would populate it.
/// Regenerate after rebuilding the contracts with:
/// `jq -r .deployedBytecode.object contracts/out/P256Account.sol/P256Account.json`.
const P256_ACCOUNT_RUNTIME: Bytes = bytes!(
    "608060405260043610610041575f3560e01c80636fa364651461004c5780638d2b1f571461006d578063ce4d01a3146100a7578063f3376a09146100c6575f5ffd5b3661004857005b5f5ffd5b348015610057575f5ffd5b5061006b6100663660046102d0565b6100e5565b005b348015610078575f5ffd5b505f5461008b906001600160a01b031681565b6040516001600160a01b03909116815260200160405180910390f35b3480156100b2575f5ffd5b5061006b6100c13660046102f0565b610158565b3480156100d1575f5ffd5b5061008b6100e03660046102d0565b610220565b333014610105576040516314e1dbf760e11b815260040160405180910390fd5b61010f8282610232565b5f80546001600160a01b0319166001600160a01b039290921691821781556040517f316aad49c9322783338ad5a4800300704fe9b4005f32d40bb8c1348713e975919190a25050565b60026101638261028a565b146101815760405163afd2b59d60e01b815260040160405180910390fd5b61018a81610295565b6101a75760405163afd2b59d60e01b815260040160405180910390fd5b5f546001600160a01b03166101bb826102a7565b6001600160a01b0316146101e25760405163afd2b59d60e01b815260040160405180910390fd5b5f6101f36101ee6102b1565b6102ba565b9050806102135760405163353dfba360e21b815260040160405180910390fd5b61021c81805f5faa5b5050565b5f61022b8383610232565b9392505050565b5f8215801561023f575081155b1561025d5760405163145a1fdd60e31b815260040160405180910390fd5b50604080516020808201949094528082019290925280518083038201815260609092019052805191012090565b5f600182b492915050565b5f806102a0836102c5565b1492915050565b5f5f82b492915050565b5f600ab0905090565b5f600682b392915050565b5f600282b492915050565b5f5f604083850312156102e1575f5ffd5b50508035926020909101359150565b5f60208284031215610300575f5ffd5b503591905056"
);

/// The metadata-free runtime emitted for `contracts/src/deprecated/MultisigAccount.sol`.
/// Storage is initialized below as constructor-equivalent owner mappings and
/// threshold. Regenerate with:
/// `jq -r .deployedBytecode.object contracts/out/MultisigAccount.sol/MultisigAccount.json`.
const MULTISIG_ACCOUNT_RUNTIME: Bytes = bytes!(
    "608060405260043610610036575f3560e01c806325b90494146100415780632f54bf6e1461006257806342cde4e8146100a5575f5ffd5b3661003d57005b5f5ffd5b34801561004c575f5ffd5b5061006061005b36600461026b565b6100c8565b005b34801561006d575f5ffd5b5061009061007c3660046102dc565b5f6020819052908152604090205460ff1681565b60405190151581526020015b60405180910390f35b3480156100b0575f5ffd5b506100ba60015481565b60405190815260200161009c565b5f80805b838110156101c0575f8585838181106100e7576100e7610309565b9050602002013590505f6100fa82610225565b90506001811415801561010e575060028114155b1561011a5750506101b8565b61012382610230565b61012e5750506101b8565b5f61013883610242565b6001600160a01b03165f8181526020819052604090205490915060ff16610161575050506101b8565b8481116101ad5760405162461bcd60e51b81526020600482015260156024820152741bdddb995c881cda59dcc81b9bdd081cdbdc9d1959605a1b60448201526064015b60405180910390fd5b600190950194935050505b6001016100cc565b506001548210156102075760405162461bcd60e51b81526020600482015260116024820152701d1a1c995cda1bdb19081b9bdd081b595d607a1b60448201526064016101a4565b61021f61021a61021561024c565b610255565b805f5faa5b50505050565b5f600182b492915050565b5f8061023b83610260565b1492915050565b5f5f82b492915050565b5f600ab0905090565b5f600682b392915050565b5f600282b492915050565b5f5f6020838503121561027c575f5ffd5b823567ffffffffffffffff811115610292575f5ffd5b8301601f810185136102a2575f5ffd5b803567ffffffffffffffff8111156102b8575f5ffd5b8560208260051b84010111156102cc575f5ffd5b6020919091019590945092505050565b5f602082840312156102ec575f5ffd5b81356001600160a01b0381168114610302575f5ffd5b9392505050565b634e487b7160e01b5f52603260045260245ffd"
);

/// The metadata-free runtime emitted for `contracts/src/accounts/LeanSphincsAccount.sol`.
/// The account keeps its leanSPHINCS key at [`lean_sphincs_pubkey_slot`]. Regenerate with:
/// `jq -r .deployedBytecode.object contracts/out/LeanSphincsAccount.sol/LeanSphincsAccount.json`.
const LEAN_SPHINCS_ACCOUNT_RUNTIME: Bytes = bytes!(
    "608060405260043610610036575f3560e01c806319730b4414610041578063ac2a5dfd14610062578063ea71500014610088575f5ffd5b3661003d57005b5f5ffd5b34801561004c575f5ffd5b5061006061005b3660046102ec565b6100a7565b005b34801561006d575f5ffd5b50610076610177565b60405190815260200160405180910390f35b348015610093575f5ffd5b506100606100a236600461030c565b6101ab565b5f6100b0610177565b90508015806100c757506100c383610252565b8210155b806100dc575060106100d98484610285565b14155b8061010557505f610102846100f2856060610337565b6100fd90602061034e565b61029c565b14155b8061011957508061011684846102a7565b14155b1561013757604051635950b49360e11b815260040160405180910390fd5b5f6101486101436102c2565b6102cb565b9050806101685760405163353dfba360e21b815260040160405180910390fd5b61017181805f5faa5b50505050565b5f806101a460017f238d3539e0fc7ebd7aae1beadccfaf9966b0fa5130c9c494d984ef895dcd0e14610361565b5492915050565b3330146101cb576040516314e1dbf760e11b815260040160405180910390fd5b806101e957604051630cc7509160e01b815260040160405180910390fd5b5f61021560017f238d3539e0fc7ebd7aae1beadccfaf9966b0fa5130c9c494d984ef895dcd0e14610361565b8281556040518381529091507fed94c776de7250efc50ee0f5a06bf37c1794239ec0b1931abdff27a88a3b91e59060200160405180910390a15050565b5f600461025e836102d6565b1461026a57505f919050565b6060610275836102e1565b61027f9190610374565b92915050565b5f610295836100fd846060610337565b9392505050565b5f8282b19392505050565b5f610295836102b7846060610337565b6100fd90604061034e565b5f600ab0905090565b5f600682b392915050565b5f600282b392915050565b5f600482b392915050565b5f5f604083850312156102fd575f5ffd5b50508035926020909101359150565b5f6020828403121561031c575f5ffd5b5035919050565b634e487b7160e01b5f52601160045260245ffd5b808202811582820484141761027f5761027f610323565b8082018082111561027f5761027f610323565b8181038181111561027f5761027f610323565b5f8261038e57634e487b7160e01b5f52601260045260245ffd5b50049056"
);

fn frame_node_config() -> NodeConfig {
    NodeConfig::test().with_frame_transactions(true)
}

/// Deploys `60035f5faa`: approve both scopes without any ordinary state change.
const APPROVER_INITCODE: Bytes = bytes!("6460035f5faa5f526005601bf3");

/// Deploys code that stores GASPRICE, BLOBHASH(0), and TXPARAM(0) in slots 0..2.
const TX_ENV_PROBE_INITCODE: Bytes = bytes!("6d3a5f555f496001555fb0600255005f52600e6012f3");

/// The word the SENDER frame writes to slot 0.
const MAGIC: u64 = 0xdead_beef;

/// Deploys `initcode` from `from` and returns the contract's address.
async fn deploy(provider: &RetryProvider, from: Address, initcode: Bytes) -> Address {
    deploy_with_value(provider, from, initcode, U256::ZERO).await
}

/// Deploys `initcode` with an initial contract balance and returns its address.
async fn deploy_with_value(
    provider: &RetryProvider,
    from: Address,
    initcode: Bytes,
    value: U256,
) -> Address {
    let deploy = TransactionRequest::default()
        .with_from(from)
        .into_create()
        .with_input(initcode)
        .with_value(value);
    let receipt = provider
        .send_transaction(WithOtherFields::new(deploy))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status(), "deployment reverted");
    receipt.contract_address.unwrap()
}

/// Signs `hash` into entry `index`.
///
/// EIP-8141 encodes secp256k1 as `v || r || s` with `v` the recovery id 0/1 --
/// not the `r || s || v` of an ordinary transaction, and not 27/28.
fn sign_hash_into(tx: &mut TxFrame, index: usize, signer: &PrivateKeySigner, hash: B256) {
    let sig = signer.sign_hash_sync(&hash).unwrap();
    let mut encoded = Vec::with_capacity(65);
    encoded.push(u8::from(sig.v()));
    encoded.extend_from_slice(&sig.r().to_be_bytes::<32>());
    encoded.extend_from_slice(&sig.s().to_be_bytes::<32>());
    tx.signatures[index].signature = encoded.into();
}

/// Signs entry `index` over the canonical signature hash.
///
/// The hash elides the raw bytes of empty-`msg` entries but commits to their
/// length, so every unsigned entry is sized before hashing.
fn sign_entry(tx: &mut TxFrame, index: usize, signer: &PrivateKeySigner) {
    size_unsigned_entries(tx);
    let hash = tx.signature_hash();
    sign_hash_into(tx, index, signer, hash);
}

/// Deterministic P256 test key (private scalar 1).
fn p256_test_key() -> P256SigningKey {
    let mut scalar = [0u8; 32];
    scalar[31] = 1;
    P256SigningKey::from_bytes((&scalar).into()).unwrap()
}

/// EIP-8141's P256 signer identity: `keccak256(qx || qy)[12..]`.
fn p256_signer(key: &P256SigningKey) -> Address {
    let public_key = key.verifying_key().to_encoded_point(false);
    let uncompressed = public_key.as_bytes();
    debug_assert_eq!(uncompressed.len(), 65);
    Address::from_slice(&keccak256(&uncompressed[1..])[12..])
}

/// Gives every still-empty signature its scheme's final length, which the
/// canonical signature hash commits to, so signing one entry never moves the
/// hash another entry signed.
fn size_unsigned_entries(tx: &mut TxFrame) {
    for sig in tx.signatures.iter_mut().filter(|sig| sig.signature.is_empty()) {
        match sig.scheme {
            scheme::SECP256K1 => sig.signature = vec![0; 65].into(),
            scheme::P256 => sig.signature = vec![0; 128].into(),
            _ => {}
        }
    }
}

/// Signs a canonical transaction hash into the native P256 wire encoding
/// `r || s || qx || qy` and normalizes `s` for the pinned low-s profile.
fn sign_p256_entry(tx: &mut TxFrame, index: usize, key: &P256SigningKey) {
    size_unsigned_entries(tx);
    let signature: P256Signature = key.sign_prehash(tx.signature_hash().as_slice()).unwrap();
    let signature = signature.normalize_s().unwrap_or(signature);
    let public_key = key.verifying_key().to_encoded_point(false);

    let mut encoded = Vec::with_capacity(128);
    encoded.extend_from_slice(signature.to_bytes().as_slice());
    encoded.extend_from_slice(&public_key.as_bytes()[1..]);
    debug_assert_eq!(encoded.len(), 128);
    tx.signatures[index].signature = encoded.into();
}

/// ABI encoding of `validate(uint256)` selecting signature entry zero.
fn validate_signature_zero_calldata() -> Bytes {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&[0xce, 0x4d, 0x01, 0xa3]);
    data.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    data.into()
}

/// ABI encoding of `validate(uint256[])` selecting entries zero and one.
fn validate_signature_zero_one_calldata() -> Bytes {
    let mut data = Vec::with_capacity(132);
    data.extend_from_slice(&[0x25, 0xb9, 0x04, 0x94]);
    data.extend_from_slice(&U256::from(32).to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(2).to_be_bytes::<32>());
    data.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    data.extend_from_slice(&U256::ONE.to_be_bytes::<32>());
    data.into()
}

/// Storage slot for `mapping(address => bool)` at Solidity slot zero.
fn owner_mapping_slot(owner: Address) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(owner.as_slice());
    U256::from_be_slice(keccak256(preimage).as_slice())
}

/// An empty-`msg` secp256k1 entry for `signer`, left unsigned. An empty `signer`
/// resolves to the transaction sender.
const fn signature_entry(signer: Bytes) -> FrameSignature {
    FrameSignature {
        scheme: scheme::SECP256K1,
        signer,
        msg: Bytes::new(), // empty == the canonical sig hash
        signature: Bytes::new(),
    }
}

/// The self-relay shape: a VERIFY frame on the sender approving both scopes,
/// then one SENDER frame per `(target, flags)` entry, each calling `target` with
/// 32 bytes of calldata. `flags` is where the atomic batch flag goes.
///
/// Every test below builds its transaction here, so a negative test differs from
/// its positive sibling only in the single field it changes afterwards.
fn frame_tx(
    sender: Address,
    nonce: u64,
    calls: &[(Address, u8)],
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> TxFrame {
    let verify = Frame {
        mode: mode::VERIFY,
        flags: flags::APPROVE_EXECUTION_PAYMENT,
        target: None, // null target == tx.sender
        gas_limit: 40_000,
        state_gas_limit: 0,
        value: U256::ZERO,
        data: Bytes::new(),
    };
    let frames = std::iter::once(verify)
        .chain(calls.iter().map(|(target, flags)| Frame {
            mode: mode::SENDER,
            flags: *flags,
            target: Some(*target),
            gas_limit: 120_000,
            state_gas_limit: 0,
            value: U256::ZERO,
            data: U256::from(MAGIC).to_be_bytes::<32>().into(),
        }))
        .collect();

    let mut tx = TxFrame {
        chain_id: U256::from(31337u64),
        nonce,
        sender,
        frames,
        signatures: vec![signature_entry(Bytes::new())],
        max_priority_fee_per_gas: U256::from(max_priority_fee_per_gas),
        ..Default::default()
    };
    // The EIP-8141 budget is in wei; `max_fee_per_gas` sizes it for `max_gas`.
    tx.max_fee = U256::from(max_fee_per_gas) * U256::from(tx.max_gas());
    tx
}

/// [`frame_tx`] with a single SENDER frame carrying `value`.
fn self_relay_tx(
    sender: Address,
    nonce: u64,
    target: Address,
    value: U256,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> TxFrame {
    let mut tx = frame_tx(sender, nonce, &[(target, 0)], max_fee_per_gas, max_priority_fee_per_gas);
    tx.frames[1].value = value;
    tx
}

/// Validates, encodes and submits an already-signed `tx`, mines a block and
/// returns the transaction hash.
async fn submit_and_mine(
    api: &EthApi<FoundryNetwork>,
    provider: &RetryProvider,
    tx: &TxFrame,
) -> B256 {
    tx.validate().unwrap();
    tx.validate_signatures().unwrap();

    let mut raw = Vec::new();
    tx.encode_2718(&mut raw);
    let hash = *provider.send_raw_transaction(&raw).await.unwrap().tx_hash();
    api.mine_one().await.unwrap();
    hash
}

/// Reports whether `target`'s slot 0 holds the word a SENDER frame writes.
async fn wrote_magic(provider: &RetryProvider, target: Address) -> bool {
    provider.get_storage_at(target, U256::ZERO).await.unwrap() == U256::from(MAGIC)
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_node_installs_the_canonical_expiry_verifier() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());

    let code = provider.get_code_at(EXPIRY_VERIFIER_ADDRESS).await.unwrap();

    assert_eq!(code.as_ref(), EXPIRY_VERIFIER_RUNTIME_CODE);
    assert_eq!(provider.get_transaction_count(RECENT_ROOT_ADDRESS).await.unwrap(), 0);
    let activated_state_root = api.state_root().await.unwrap();

    api.anvil_set_code(EXPIRY_VERIFIER_ADDRESS, Bytes::new()).await.unwrap();
    assert_ne!(api.state_root().await.unwrap(), activated_state_root);
    api.anvil_reset(None).await.unwrap();
    let code = provider.get_code_at(EXPIRY_VERIFIER_ADDRESS).await.unwrap();
    assert_eq!(code.as_ref(), EXPIRY_VERIFIER_RUNTIME_CODE);
    assert_eq!(api.state_root().await.unwrap(), activated_state_root);
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_profile_is_inactive_by_default() {
    let (_api, handle) = spawn(NodeConfig::test()).await;
    let provider = http_provider(&handle.http_endpoint());
    assert!(provider.get_code_at(EXPIRY_VERIFIER_ADDRESS).await.unwrap().is_empty());

    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let mut tx = self_relay_tx(sender, 0, sender, U256::ZERO, 1_000_000_000, 1);
    sign_entry(&mut tx, 0, &wallet);
    let err = provider.send_raw_transaction(&tx.encoded_2718()).await.unwrap_err().to_string();
    assert!(err.contains("--enable-frame-transactions"), "unexpected error: {err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_keyed_nonces_charge_first_use_and_preserve_the_legacy_nonce() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    let reverter = deploy(&provider, sender, REVERTER_INITCODE).await;
    let legacy_nonce = provider.get_transaction_count(sender).await.unwrap();
    let keys = vec![U256::from(5u64), U256::from(1u64) << 200];

    // First use charges state gas for each key; reuse has no state allocation charge.
    for sequence in 0..=1 {
        let fees = provider.estimate_eip1559_fees().await.unwrap();
        let mut tx = frame_tx(
            sender,
            sequence,
            &[(writer, 0)],
            fees.max_fee_per_gas,
            fees.max_priority_fee_per_gas,
        );
        tx.envelope = FrameEnvelope::Keyed;
        tx.nonce_keys = keys.clone();
        let state_charge = if sequence == 0 { 2 * gas::KEYED_NONCE_FIRST_USE_STATE_GAS } else { 0 };
        tx.frames[0].state_gas_limit = state_charge;
        sign_entry(&mut tx, 0, &wallet);
        let hash = submit_and_mine(&api, &provider, &tx).await;
        assert_eq!(hash, tx.hash_slow());
        let receipt =
            provider.get_transaction_receipt(hash).await.unwrap().expect("keyed transaction mined");
        assert!(receipt.status());
        let frames = receipt
            .0
            .other
            .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
            .transpose()
            .unwrap()
            .unwrap();
        assert_eq!(frames[0].state_gas_used, state_charge);
        assert_eq!(provider.get_transaction_count(sender).await.unwrap(), legacy_nonce);
        for key in &keys {
            assert_eq!(
                provider
                    .get_storage_at(NONCE_MANAGER_ADDRESS, keyed_nonce_slot(sender, *key).into())
                    .await
                    .unwrap(),
                U256::from(sequence + 1)
            );
        }
        assert!(wrote_magic(&provider, writer).await);
    }

    // A later atomic batch failure rolls back its body but keeps consumed keys.
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut rejected_body = frame_tx(
        sender,
        2,
        &[(writer, flags::ATOMIC_BATCH), (reverter, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    rejected_body.envelope = FrameEnvelope::Keyed;
    rejected_body.nonce_keys = keys.clone();
    rejected_body.frames[1].data = U256::from(MAGIC + 1).to_be_bytes::<32>().into();
    sign_entry(&mut rejected_body, 0, &wallet);
    let hash = submit_and_mine(&api, &provider, &rejected_body).await;
    let receipt = provider.get_transaction_receipt(hash).await.unwrap().unwrap();
    // A valid FrameTx receipt is successful even when an execution frame fails.
    assert!(receipt.status());
    let frames = receipt
        .0
        .other
        .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
        .transpose()
        .unwrap()
        .unwrap();
    assert_eq!(frames.iter().map(|frame| frame.status).collect::<Vec<_>>(), [1, 1, 0]);
    for key in &keys {
        assert_eq!(
            provider
                .get_storage_at(NONCE_MANAGER_ADDRESS, keyed_nonce_slot(sender, *key).into())
                .await
                .unwrap(),
            U256::from(3u64)
        );
    }
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), legacy_nonce);
    assert!(wrote_magic(&provider, writer).await, "failed batch left a storage change");

    // An empty key set selects the account nonce even in the keyed layout.
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        sender,
        legacy_nonce,
        &[(writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.envelope = FrameEnvelope::Keyed;
    sign_entry(&mut tx, 0, &wallet);
    let hash = submit_and_mine(&api, &provider, &tx).await;
    assert!(provider.get_transaction_receipt(hash).await.unwrap().unwrap().status());
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), legacy_nonce + 1);
}

/// Runs one custom-code frame whose target and declared sender are the same funded contract.
async fn run_contract_approval_frame(
    frame_mode: u8,
    initcode: Bytes,
    gas_limit: u64,
) -> (bool, U256, u64, u64, u64) {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let account = deploy_with_value(
        &provider,
        wallet.address(),
        initcode,
        U256::from(1_000_000_000_000_000_000u128),
    )
    .await;
    let nonce = provider.get_transaction_count(account).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = TxFrame {
        chain_id: U256::from(31337u64),
        nonce,
        sender: account,
        frames: vec![Frame {
            mode: frame_mode,
            flags: flags::APPROVE_EXECUTION_PAYMENT,
            target: None,
            gas_limit,
            state_gas_limit: 0,
            value: U256::ZERO,
            data: U256::from(MAGIC).to_be_bytes::<32>().into(),
        }],
        signatures: vec![],
        max_priority_fee_per_gas: U256::from(fees.max_priority_fee_per_gas),
        ..Default::default()
    };
    let max_gas = tx.max_gas();
    tx.max_fee = U256::from(fees.max_fee_per_gas) * U256::from(max_gas);
    let hash = submit_and_mine(&api, &provider, &tx).await;
    let mined = provider.get_transaction_receipt(hash).await.unwrap().is_some();
    let stored = provider.get_storage_at(account, U256::ZERO).await.unwrap();
    let nonce_after = provider.get_transaction_count(account).await.unwrap();
    (mined, stored, nonce, nonce_after, max_gas)
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_tx_is_mined_and_its_sender_frame_runs() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();

    let deploy = TransactionRequest::default()
        .with_from(sender)
        .into_create()
        .with_input(STORAGE_WRITER_INITCODE);
    let receipt = provider
        .send_transaction(WithOtherFields::new(deploy))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());
    let writer = receipt.contract_address.unwrap();

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let value = U256::from(1_234_000_000_000u64);

    let mut tx = self_relay_tx(
        sender,
        nonce,
        writer,
        value,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    sign_entry(&mut tx, 0, &wallet);
    tx.validate().unwrap();
    tx.validate_signatures().unwrap();

    let sender_balance_before = provider.get_balance(sender).await.unwrap();

    let mut raw = Vec::new();
    tx.encode_2718(&mut raw);
    let pending = provider.send_raw_transaction(&raw).await.unwrap();
    let hash = *pending.tx_hash();
    assert_eq!(hash, tx.hash_slow());

    api.mine_one().await.unwrap();

    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("frame transaction was not mined");
    assert!(receipt.status(), "frame transaction reverted");
    assert_eq!(receipt.from, sender);
    let payer = receipt
        .0
        .other
        .get_deserialized::<Address>("payer")
        .transpose()
        .unwrap()
        .expect("frame receipt has payer");
    let frame_receipts = receipt
        .0
        .other
        .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
        .transpose()
        .unwrap()
        .expect("frame receipt has nested receipts");
    assert_eq!(payer, sender);
    assert_eq!(frame_receipts.iter().map(|receipt| receipt.status).collect::<Vec<_>>(), [1, 1]);

    // The point of the test: the SENDER frame's side effects, which only exist
    // if the frame actually executed.
    let stored = provider.get_storage_at(writer, U256::ZERO).await.unwrap();
    assert_eq!(stored, U256::from(MAGIC), "SENDER frame did not write storage");
    assert_eq!(
        provider.get_balance(writer).await.unwrap(),
        value,
        "SENDER frame did not transfer value"
    );

    // The sender's nonce moves exactly once, on the payment approval.
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), nonce + 1);

    // The payer was charged: the value left plus a non-zero fee on top.
    let sender_balance_after = provider.get_balance(sender).await.unwrap();
    let spent = sender_balance_before - sender_balance_after;
    assert!(spent > value, "payer was not charged a fee (spent {spent}, value {value})");

    // The transaction is retrievable and reports its frame type.
    let onchain = provider.get_transaction_by_hash(hash).await.unwrap().unwrap();
    assert_eq!(onchain.inner.inner.ty(), 0x06);

    let consensus_receipt = FoundryReceiptEnvelope::from_frame_parts(
        receipt.cumulative_gas_used(),
        payer,
        frame_receipts.into_iter().map(|receipt| receipt.map_logs(|log| log.inner)).collect(),
    );
    let block =
        provider.get_block_by_number(receipt.block_number.unwrap().into()).await.unwrap().unwrap();
    assert!(block.transactions.hashes().any(|h| h == hash));
    assert_eq!(block.header.receipts_root, calculate_receipt_root(&[consensus_receipt]));
}

#[tokio::test(flavor = "multi_thread")]
async fn calldata_floor_with_state_gas_is_reflected_in_receipt_and_block() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let fresh = Address::repeat_byte(0xf1);
    assert!(provider.get_code_at(fresh).await.unwrap().is_empty());
    assert_eq!(provider.get_balance(fresh).await.unwrap(), U256::ZERO);

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = self_relay_tx(
        sender,
        nonce,
        fresh,
        U256::ONE,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.frames[1].gas_limit = 30_000;
    tx.frames[1].state_gas_limit = gas::NEW_ACCOUNT_STATE_GAS;
    // Make the EIP-7976 uniform calldata floor dominate actual execution gas.
    tx.frames[1].data = vec![0xff; 2_048].into();
    sign_entry(&mut tx, 0, &wallet);

    let (standard_gas, floor_gas, _) = tx.gas_limits().unwrap();
    let overhead = standard_gas - tx.sum_frame_gas().unwrap();
    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("floor-binding frame transaction was not mined");
    let frame_receipts = receipt
        .0
        .other
        .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
        .transpose()
        .unwrap()
        .expect("frame receipt has nested receipts");
    let execution_gas = frame_receipts.iter().map(|frame| frame.execution_gas_used).sum::<u64>();
    let state_gas = frame_receipts.iter().map(|frame| frame.state_gas_used).sum::<u64>();
    let gas_before_refund = overhead + execution_gas + state_gas;

    assert_eq!(state_gas, gas::NEW_ACCOUNT_STATE_GAS);
    assert!(
        gas_before_refund - state_gas < floor_gas,
        "test transaction did not bind its calldata floor"
    );
    // This transaction performs no refund-producing operation, so settlement
    // is exactly calldata_floor_gas + final state gas.
    let expected_gas_used = floor_gas + state_gas;
    assert_eq!(receipt.gas_used(), expected_gas_used);
    assert_eq!(receipt.cumulative_gas_used(), expected_gas_used);

    let block = provider
        .get_block_by_number(receipt.block_number.unwrap().into())
        .await
        .unwrap()
        .expect("receipt block exists");
    assert_eq!(block.header.gas_used, expected_gas_used);
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_p256_frame_tx_runs_the_p256_account_authorization_path() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let writer = deploy(&provider, wallet.address(), STORAGE_WRITER_INITCODE).await;

    // Install the production P256Account runtime with the same slot-zero value
    // its constructor derives from the uncompressed public key.
    let account = Address::repeat_byte(0xa5);
    let key = p256_test_key();
    let signer = p256_signer(&key);
    api.anvil_set_code(account, P256_ACCOUNT_RUNTIME.clone()).await.unwrap();
    api.anvil_set_storage_at(
        account,
        U256::ZERO,
        B256::from(U256::from_be_slice(signer.as_slice())),
    )
    .await
    .unwrap();
    api.anvil_set_balance(account, U256::MAX / U256::from(2)).await.unwrap();

    let nonce = provider.get_transaction_count(account).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        account,
        nonce,
        &[(writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.frames[0].gas_limit = 100_000;
    tx.frames[0].state_gas_limit = 100_000;
    tx.frames[0].data = validate_signature_zero_calldata();
    tx.signatures[0] = FrameSignature {
        scheme: scheme::P256,
        signer: Bytes::copy_from_slice(signer.as_slice()),
        msg: Bytes::new(),
        signature: Bytes::new(),
    };
    sign_p256_entry(&mut tx, 0, &key);

    assert_eq!(tx.signatures[0].signature.len(), 128, "P256 wire signature length");
    tx.validate().unwrap();
    tx.validate_signatures().unwrap();
    let raw = tx.encoded_2718();
    assert_eq!(raw[0], 0x06, "raw transaction type");

    // Corrupt r while retaining a canonical scalar and the matching public key.
    // This reaches cryptographic verification and must be refused at raw-envelope
    // admission, before any frame executes or nonce is consumed.
    let mut invalid = tx.clone();
    let mut invalid_wire_signature = invalid.signatures[0].signature.to_vec();
    invalid_wire_signature[0] ^= 1;
    invalid.signatures[0].signature = invalid_wire_signature.into();
    assert!(invalid.validate_signatures().is_err());
    provider.send_raw_transaction(&invalid.encoded_2718()).await.unwrap_err();
    assert_eq!(provider.get_transaction_count(account).await.unwrap(), nonce);
    assert!(!wrote_magic(&provider, writer).await);

    let payer_balance_before = provider.get_balance(account).await.unwrap();
    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("native-P256 frame transaction was not mined");
    assert!(receipt.status(), "native-P256 frame transaction reverted");
    let payer = receipt
        .0
        .other
        .get_deserialized::<Address>("payer")
        .transpose()
        .unwrap()
        .expect("frame receipt has payer");
    assert_eq!(payer, account, "P256Account did not approve its own payment");
    assert!(
        provider.get_balance(account).await.unwrap() < payer_balance_before,
        "P256Account was named as payer but was not charged"
    );
    assert!(wrote_magic(&provider, writer).await, "authorized SENDER frame did not execute");
    assert_eq!(provider.get_transaction_count(account).await.unwrap(), nonce + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn multisig_owner_reuses_its_execution_signature_to_pay_via_default_eoa_code() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let mut owners = handle.dev_wallets().take(2).collect::<Vec<_>>();
    owners.sort_by_key(|owner| owner.address());
    let owner_a = owners.remove(0);
    let owner_b = owners.remove(0);
    let deployer = handle.dev_wallets().nth(2).unwrap();
    let writer = deploy(&provider, deployer.address(), STORAGE_WRITER_INITCODE).await;

    // Install the production 2-of-2 account and reproduce its constructor
    // storage: isOwner lives in mapping slot zero; threshold lives in slot one.
    let account = Address::repeat_byte(0xa7);
    api.anvil_set_code(account, MULTISIG_ACCOUNT_RUNTIME.clone()).await.unwrap();
    for owner in [owner_a.address(), owner_b.address()] {
        api.anvil_set_storage_at(account, owner_mapping_slot(owner), B256::from(U256::ONE))
            .await
            .unwrap();
    }
    api.anvil_set_storage_at(account, U256::ONE, B256::from(U256::from(2))).await.unwrap();
    api.anvil_set_balance(account, U256::ZERO).await.unwrap();
    assert!(provider.get_code_at(owner_b.address()).await.unwrap().is_empty());

    let nonce = provider.get_transaction_count(account).await.unwrap();
    let owner_b_nonce_before = provider.get_transaction_count(owner_b.address()).await.unwrap();
    let owner_a_balance_before = provider.get_balance(owner_a.address()).await.unwrap();
    let owner_b_balance_before = provider.get_balance(owner_b.address()).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        account,
        nonce,
        &[(writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.frames[0].flags = flags::APPROVE_EXECUTION;
    tx.frames[0].gas_limit = 50_000;
    tx.frames[0].state_gas_limit = 100_000;
    tx.frames[0].data = validate_signature_zero_one_calldata();
    tx.frames.insert(1, Frame {
        mode: mode::VERIFY,
        flags: flags::APPROVE_PAYMENT,
        target: Some(owner_b.address()),
        gas_limit: 10_000,
        state_gas_limit: 0,
        value: U256::ZERO,
        data: Bytes::new(),
    });
    tx.signatures = vec![
        signature_entry(Bytes::copy_from_slice(owner_a.address().as_slice())),
        signature_entry(Bytes::copy_from_slice(owner_b.address().as_slice())),
    ];
    sign_entry(&mut tx, 0, &owner_a);
    sign_entry(&mut tx, 1, &owner_b);
    assert!(
        2 * gas::SIGNATURE_SECP256K1 + tx.frames[0].gas_limit + tx.frames[1].gas_limit
            <= gas::MAX_VERIFY_GAS,
        "both native signatures and the VERIFY prefix must fit the public-pool limit"
    );
    assert!(tx.frames[0].state_gas_limit <= gas::MAX_VERIFY_STATE_GAS);
    tx.validate().unwrap();
    tx.validate_signatures().unwrap();

    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("multisig owner-funded frame transaction was not mined");
    assert!(receipt.status(), "multisig owner-funded frame transaction reverted");
    let payer = receipt
        .0
        .other
        .get_deserialized::<Address>("payer")
        .transpose()
        .unwrap()
        .expect("frame receipt has payer");

    assert_eq!(payer, owner_b.address(), "the selected multisig owner was not the payer");
    assert!(
        provider.get_balance(owner_b.address()).await.unwrap() < owner_b_balance_before,
        "the selected owner did not pay the frame transaction fee"
    );
    assert_eq!(
        provider.get_balance(owner_a.address()).await.unwrap(),
        owner_a_balance_before,
        "the execution-only owner was unexpectedly charged"
    );
    assert_eq!(provider.get_balance(account).await.unwrap(), U256::ZERO);
    assert_eq!(provider.get_transaction_count(account).await.unwrap(), nonce + 1);
    assert_eq!(
        provider.get_transaction_count(owner_b.address()).await.unwrap(),
        owner_b_nonce_before,
        "paying through default EOA code must not consume the owner's account nonce"
    );
    assert!(wrote_magic(&provider, writer).await, "multisig-authorized SENDER frame did not run");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_and_replay_traces_execute_the_frame_calls() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = self_relay_tx(
        sender,
        nonce,
        writer,
        U256::ZERO,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    sign_entry(&mut tx, 0, &wallet);
    let raw = tx.encoded_2718();

    let raw_trace = provider.trace_raw_transaction(&raw).trace().state_diff().await.unwrap();
    assert!(
        raw_trace
            .trace
            .iter()
            .any(|trace| matches!(&trace.action, Action::Call(call) if call.to == writer))
    );
    assert!(raw_trace.state_diff.is_some());
    let root = raw_trace.trace.iter().find(|node| node.trace_address.is_empty()).unwrap();
    assert!(matches!(&root.action, Action::Call(call) if call.from == sender && call.to == sender));
    assert_eq!(root.subtraces, tx.frames.len());
    assert!(!wrote_magic(&provider, writer).await, "raw tracing committed frame state");

    let hash = *provider.send_raw_transaction(&raw).await.unwrap().tx_hash();
    api.mine_one().await.unwrap();
    let replay: TraceResults = provider
        .client()
        .request("trace_replayTransaction", (hash, vec![TraceType::Trace, TraceType::StateDiff]))
        .await
        .unwrap();
    assert!(
        replay
            .trace
            .iter()
            .any(|trace| matches!(&trace.action, Action::Call(call) if call.to == writer))
    );
    assert!(replay.state_diff.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn transaction_hash_fork_replays_frame_envelopes_from_raw_bytes() {
    let (origin_api, origin_handle) = spawn(frame_node_config()).await;
    let origin_provider = http_provider(&origin_handle.http_endpoint());
    let wallet = origin_handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let writer = deploy(&origin_provider, sender, STORAGE_WRITER_INITCODE).await;
    origin_api.anvil_set_auto_mine(false).await.unwrap();
    let nonce = origin_provider.get_transaction_count(sender).await.unwrap();
    let fees = origin_provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = self_relay_tx(
        sender,
        nonce,
        writer,
        U256::ZERO,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    sign_entry(&mut tx, 0, &wallet);
    let hash = *origin_provider.send_raw_transaction(&tx.encoded_2718()).await.unwrap().tx_hash();
    origin_api.mine_one().await.unwrap();
    assert!(wrote_magic(&origin_provider, writer).await);

    let (_fork_api, fork_handle) = spawn(
        frame_node_config()
            .with_eth_rpc_url(Some(origin_handle.http_endpoint()))
            .with_fork_transaction_hash(Some(hash))
            .with_no_mining(true),
    )
    .await;
    let fork_provider = http_provider(&fork_handle.http_endpoint());

    assert!(wrote_magic(&fork_provider, writer).await);
    let receipt = fork_provider.get_transaction_receipt(hash).await.unwrap().unwrap();
    assert_eq!(receipt.0.inner.inner.r#type, 0x06);
    assert_eq!(receipt.0.other.get_deserialized::<Address>("payer").unwrap().unwrap(), sender);
}

#[tokio::test(flavor = "multi_thread")]
async fn fork_activation_happens_after_source_transaction_replay() {
    let (origin_api, origin_handle) = spawn(NodeConfig::test()).await;
    origin_api.anvil_set_auto_mine(false).await.unwrap();
    let origin_provider = http_provider(&origin_handle.http_endpoint());
    let sender = origin_handle.dev_wallets().next().unwrap().address();
    let pending = origin_provider
        .send_transaction(WithOtherFields::new(
            TransactionRequest::default()
                .from(sender)
                .to(EXPIRY_VERIFIER_ADDRESS)
                .with_input(bytes!("01")),
        ))
        .await
        .unwrap();
    let hash = *pending.tx_hash();
    origin_api.mine_one().await.unwrap();
    assert!(origin_provider.get_transaction_receipt(hash).await.unwrap().unwrap().status());

    let (_fork_api, fork_handle) = spawn(
        frame_node_config()
            .with_eth_rpc_url(Some(origin_handle.http_endpoint()))
            .with_fork_transaction_hash(Some(hash))
            .with_no_mining(true),
    )
    .await;
    let fork_provider = http_provider(&fork_handle.http_endpoint());

    assert!(fork_provider.get_transaction_receipt(hash).await.unwrap().unwrap().status());
    let code = fork_provider.get_code_at(EXPIRY_VERIFIER_ADDRESS).await.unwrap();
    assert_eq!(code.as_ref(), EXPIRY_VERIFIER_RUNTIME_CODE);
}

#[tokio::test(flavor = "multi_thread")]
async fn object_form_frame_requests_are_rejected_instead_of_downgraded() {
    let (_api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let sender = handle.dev_wallets().next().unwrap().address();
    let request = serde_json::json!({
        "type": "0x6",
        "from": sender,
        "frames": [],
        "signatures": [],
    });

    let result: Result<serde_json::Value, _> =
        provider.raw_request("eth_call".into(), (request, "latest")).await;
    let err = result.unwrap_err().to_string();
    assert!(err.contains("raw signed envelopes"), "unexpected error: {err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unsupported_execution_profiles_reject_frame_envelopes_at_submission() {
    for config in [
        frame_node_config().with_hardfork(Some(EthereumHardfork::Amsterdam.into())),
        NodeConfig::test_tempo().with_frame_transactions(true),
    ] {
        let (_api, handle) = spawn(config).await;
        let provider = http_provider(&handle.http_endpoint());
        let wallet = handle.dev_wallets().next().unwrap();
        let sender = wallet.address();
        let mut tx = self_relay_tx(sender, 0, sender, U256::ZERO, 1_000_000_000, 1);
        sign_entry(&mut tx, 0, &wallet);

        let err = provider.send_raw_transaction(&tx.encoded_2718()).await.unwrap_err().to_string();
        assert!(err.contains("unsupported by the active"), "unexpected error: {err}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_tx_without_an_approving_verify_frame_is_not_mined() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();

    let deploy = TransactionRequest::default()
        .with_from(sender)
        .into_create()
        .with_input(STORAGE_WRITER_INITCODE);
    let writer = provider
        .send_transaction(WithOtherFields::new(deploy))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap();

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();

    // Same shape, but with no signature entry at all: the default VERIFY code
    // has nothing to bind the sender to, so nothing approves execution and the
    // SENDER frame must never run.
    let mut tx = self_relay_tx(
        sender,
        nonce,
        writer,
        U256::ZERO,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.signatures.clear();
    tx.validate().unwrap();

    let mut raw = Vec::new();
    tx.encode_2718(&mut raw);
    let hash = *provider.send_raw_transaction(&raw).await.unwrap().tx_hash();

    api.mine_one().await.unwrap();

    assert!(
        provider.get_transaction_receipt(hash).await.unwrap().is_none(),
        "a frame transaction with no approving VERIFY frame was mined"
    );
    assert_eq!(
        provider.get_storage_at(writer, U256::ZERO).await.unwrap(),
        U256::ZERO,
        "the SENDER frame ran despite no approval"
    );
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), nonce);
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_tx_with_a_foreign_signature_entry_is_not_mined() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let mut wallets = handle.dev_wallets();
    let wallet = wallets.next().unwrap();
    let other = wallets.next().unwrap();
    let sender = wallet.address();

    let deploy = TransactionRequest::default()
        .with_from(sender)
        .into_create()
        .with_input(STORAGE_WRITER_INITCODE);
    let writer = provider
        .send_transaction(WithOtherFields::new(deploy))
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap();

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();

    // A structurally valid signature -- by somebody who is not the sender. The
    // envelope check passes, so this has to be caught during execution.
    let mut tx = self_relay_tx(
        sender,
        nonce,
        writer,
        U256::ZERO,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.signatures[0].signer = Bytes::from(other.address().to_vec());
    sign_entry(&mut tx, 0, &other);
    tx.validate().unwrap();
    tx.validate_signatures().expect("the entry is a valid signature, just not the sender's");

    let mut raw = Vec::new();
    tx.encode_2718(&mut raw);
    let hash = *provider.send_raw_transaction(&raw).await.unwrap().tx_hash();

    api.mine_one().await.unwrap();

    assert!(
        provider.get_transaction_receipt(hash).await.unwrap().is_none(),
        "a frame transaction approved by a foreign signer was mined"
    );
    assert_eq!(provider.get_storage_at(writer, U256::ZERO).await.unwrap(), U256::ZERO);
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), nonce);
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_frame_state_change_is_static_and_invalidates_the_transaction() {
    let (mined, stored, nonce, nonce_after, _) =
        run_contract_approval_frame(mode::VERIFY, MUTATING_APPROVER_INITCODE, 100_000).await;

    assert!(!mined, "a VERIFY frame that executed SSTORE was mined");
    assert_eq!(stored, U256::ZERO, "VERIFY frame storage survived its static halt");
    assert_eq!(nonce_after, nonce, "failed VERIFY approval changed the sender nonce");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_frame_state_change_remains_non_static() {
    let (mined, stored, nonce, nonce_after, _) =
        run_contract_approval_frame(mode::DEFAULT, MUTATING_APPROVER_INITCODE, 100_000).await;

    assert!(mined, "a DEFAULT frame that executed SSTORE was not mined");
    assert_eq!(stored, U256::from(MAGIC), "DEFAULT frame did not write storage");
    assert_eq!(nonce_after, nonce + 1, "successful approval did not increment the nonce");
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_frame_can_still_execute_approve() {
    let (mined, stored, nonce, nonce_after, _) =
        run_contract_approval_frame(mode::VERIFY, APPROVER_INITCODE, 100_000).await;

    assert!(mined, "APPROVE was blocked by VERIFY static mode");
    assert_eq!(stored, U256::ZERO);
    assert_eq!(nonce_after, nonce + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_transaction_below_ordinary_intrinsic_gas_is_mined() {
    let (mined, stored, nonce, nonce_after, max_gas) =
        run_contract_approval_frame(mode::DEFAULT, APPROVER_INITCODE, 3_000).await;

    assert!(max_gas < 21_000, "test transaction has a {max_gas} gas limit");
    assert!(mined, "a valid sub-21k frame transaction was rejected");
    assert_eq!(stored, U256::ZERO);
    assert_eq!(nonce_after, nonce + 1);
}

// -- Atomic batches ---------------------------------------------------------

/// Runs `[VERIFY, first(batched), writer(batched), writer]` on a fresh node: an
/// atomic batch of three SENDER frames, whose first either writes storage or
/// reverts. Reports the transaction's gas used and whether the second and third
/// frames' writes survived.
///
/// The two calls to this are the positive/negative pair for the whole batch
/// mechanism: they differ only in whether the batch's first frame fails.
async fn run_three_frame_batch(first_reverts: bool) -> (u64, bool, bool, Vec<u8>) {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();

    let initcode = if first_reverts { REVERTER_INITCODE } else { STORAGE_WRITER_INITCODE };
    let first = deploy(&provider, sender, initcode).await;
    // Each writer gets its own contract, so "did this frame run" is answerable
    // per frame rather than for the batch as a whole.
    let second = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    let third = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        sender,
        nonce,
        &[(first, flags::ATOMIC_BATCH), (second, flags::ATOMIC_BATCH), (third, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    sign_entry(&mut tx, 0, &wallet);
    let hash = submit_and_mine(&api, &provider, &tx).await;

    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("frame transaction was not mined");
    // A failing frame does not fail the transaction: it is reported per frame.
    assert!(receipt.status(), "frame transaction reverted");
    let statuses = receipt
        .0
        .other
        .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
        .transpose()
        .unwrap()
        .expect("frame receipt has nested receipts")
        .iter()
        .map(|receipt| receipt.status)
        .collect();

    (
        receipt.gas_used(),
        wrote_magic(&provider, second).await,
        wrote_magic(&provider, third).await,
        statuses,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn atomic_batch_that_succeeds_keeps_its_state() {
    let (_, second, third, statuses) = run_three_frame_batch(false).await;
    assert!(second, "the batch's second frame did not write");
    assert!(third, "the batch's terminating frame did not write");
    assert_eq!(statuses, [1, 1, 1, 1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn atomic_batch_failure_rolls_back_and_skips_the_remaining_frames() {
    let (skipped_gas, second, third, statuses) = run_three_frame_batch(true).await;
    assert!(!second, "the frame after the batch failure ran and its write survived");
    assert!(!third, "the batch terminator ran after the batch had already failed");
    assert_eq!(statuses, [1, 0, 2, 2]);

    // A skipped frame's allotment is left unspent. Same frame count and
    // calldata means the overhead and calldata floor are identical.
    let (full_gas, _, _, _) = run_three_frame_batch(false).await;
    assert!(
        skipped_gas < full_gas,
        "skipped frames were charged: {skipped_gas} gas against {full_gas} when all three ran"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn atomic_batch_terminator_failure_rolls_the_batch_back() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();

    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    let reverter = deploy(&provider, sender, REVERTER_INITCODE).await;

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();

    // The batch terminator is the frame *without* the flag. It is still part of
    // the batch, so its failure has to undo the write the flagged frame made --
    // the case a rollback keyed on the flag alone gets wrong.
    let mut tx = frame_tx(
        sender,
        nonce,
        &[(writer, flags::ATOMIC_BATCH), (reverter, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    sign_entry(&mut tx, 0, &wallet);
    let hash = submit_and_mine(&api, &provider, &tx).await;

    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("frame transaction was not mined");
    assert!(receipt.status(), "frame transaction reverted");
    assert!(
        !wrote_magic(&provider, writer).await,
        "the batch was not rolled back: the write survived the terminator's failure"
    );

    // The same batch with a terminator that succeeds keeps the write, so the
    // assertion above is about the rollback and not about the batch never
    // having run.
    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let mut tx = frame_tx(
        sender,
        nonce,
        &[(writer, flags::ATOMIC_BATCH), (writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    sign_entry(&mut tx, 0, &wallet);
    submit_and_mine(&api, &provider, &tx).await;
    assert!(wrote_magic(&provider, writer).await, "a batch that succeeded was rolled back");
}

// -- Default code -----------------------------------------------------------

/// Runs the two-frame self-relay transaction on a fresh node, with the default
/// code's two inputs under the caller's control: the VERIFY frame's approval
/// flags, and whether the signature entry carries an explicit `msg` in place of
/// the empty one that stands for the canonical signature hash.
///
/// Reports whether the transaction was mined and whether the SENDER frame ran.
async fn run_default_code_verify(verify_flags: u8, explicit_msg: bool) -> (bool, bool) {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        sender,
        nonce,
        &[(writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.frames[0].flags = verify_flags;

    if explicit_msg {
        // A digest of the sender's own choosing, correctly signed by the sender.
        // The entry is a valid signature and passes envelope validation; the
        // default code rejects it only because EIP-8141 requires an empty msg,
        // so that the entry signs the canonical hash and nothing else.
        let msg = keccak256(b"not the canonical signature hash");
        tx.signatures[0].msg = Bytes::from(msg.to_vec());
        sign_hash_into(&mut tx, 0, &wallet, msg);
    } else {
        sign_entry(&mut tx, 0, &wallet);
    }
    let hash = submit_and_mine(&api, &provider, &tx).await;

    let mined = provider.get_transaction_receipt(hash).await.unwrap().is_some();
    (mined, wrote_magic(&provider, writer).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn default_code_verify_approves_the_scope_its_flags_name() {
    let (mined, written) = run_default_code_verify(flags::APPROVE_EXECUTION_PAYMENT, false).await;
    assert!(mined, "a well-formed default-code VERIFY frame was not mined");
    assert!(written, "the SENDER frame did not run");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_code_verify_without_an_approval_scope_is_not_mined() {
    // allowed_scope == 0: the default code has nothing to approve, so it
    // reverts and the transaction never establishes a payer.
    let (mined, written) = run_default_code_verify(0, false).await;
    assert!(!mined, "a VERIFY frame with no approvable scope was mined");
    assert!(!written, "the SENDER frame ran despite no approval");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_code_verify_with_an_explicit_msg_is_not_mined() {
    let (mined, written) = run_default_code_verify(flags::APPROVE_EXECUTION_PAYMENT, true).await;
    assert!(!mined, "the default code accepted a signature over an explicit msg");
    assert!(!written, "the SENDER frame ran despite no approval");
}

/// Runs a sponsored transaction whose payment is approved by the default code of
/// a second, code-less account:
///
/// 0. VERIFY on the sender, `APPROVE_EXECUTION` -- default code, signature 0.
/// 1. VERIFY on the sponsor, `APPROVE_PAYMENT` -- default code, signature 1.
/// 2. SENDER, writing storage.
///
/// With `displace_sponsor_signature` the sponsor's entry moves to index 2 and a
/// second copy of the sender's entry takes index 1. That is the only difference
/// between the two runs, and it changes only what the default code finds at the
/// index it selects for a payment-only scope.
async fn run_sponsored_payment(displace_sponsor_signature: bool) -> (bool, bool, Address) {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let mut wallets = handle.dev_wallets();
    let wallet = wallets.next().unwrap();
    let sponsor_wallet = wallets.next().unwrap();
    let sender = wallet.address();
    let sponsor = sponsor_wallet.address();
    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    api.anvil_set_balance(sender, U256::ZERO).await.unwrap();
    assert_eq!(provider.get_balance(sender).await.unwrap(), U256::ZERO);

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        sender,
        nonce,
        &[(writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    tx.frames[0].flags = flags::APPROVE_EXECUTION;
    tx.frames.insert(1, Frame {
        mode: mode::VERIFY,
        flags: flags::APPROVE_PAYMENT,
        target: Some(sponsor),
        gas_limit: 40_000,
        state_gas_limit: 0,
        value: U256::ZERO,
        data: Bytes::new(),
    });

    let sponsor_index = if displace_sponsor_signature {
        tx.signatures.push(signature_entry(Bytes::new()));
        2
    } else {
        1
    };
    tx.signatures.push(signature_entry(Bytes::from(sponsor.to_vec())));
    sign_entry(&mut tx, 0, &wallet);
    if displace_sponsor_signature {
        sign_entry(&mut tx, 1, &wallet);
    }
    sign_entry(&mut tx, sponsor_index, &sponsor_wallet);

    let sponsor_balance_before = provider.get_balance(sponsor).await.unwrap();
    let hash = submit_and_mine(&api, &provider, &tx).await;

    let mined = provider.get_transaction_receipt(hash).await.unwrap().is_some();
    if mined {
        assert!(
            provider.get_balance(sponsor).await.unwrap() < sponsor_balance_before,
            "the sponsor was named payer but paid nothing"
        );
    }
    (mined, wrote_magic(&provider, writer).await, sponsor)
}

/// Deploys `60015f5faa`: `APPROVE(APPROVE_PAYMENT)` for whoever the sender is,
/// with no signature check, no storage read and no external call -- the shape of
/// an open, code-bearing gas sponsor (the `pay` frame targets a contract, not a
/// default-code EOA). The same contract, written in Yul, is what the ethrex
/// Hegotá devnet uses to demonstrate sponsorship through its public mempool.
const OPEN_SPONSOR_INITCODE: Bytes = bytes!("6460015f5faa5f526005601bf3");

/// The canonical-paymaster prefix `[only_verify, pay]` with a *contract* payer:
/// the sender's default code approves execution from its own signature, the
/// sponsor contract's code approves payment, and the SENDER frame then runs with
/// the sponsor -- not the sender -- named as payer and charged. Only the sender
/// signs; the sponsor needs no envelope entry because its code is the policy.
#[tokio::test(flavor = "multi_thread")]
async fn contract_pay_frame_sponsors_a_zero_balance_sender() {
    run_contract_sponsorship(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn contract_pay_frame_consumes_keyed_nonces_without_creating_the_sender() {
    run_contract_sponsorship(true).await;
}

async fn run_contract_sponsorship(keyed: bool) {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let mut wallets = handle.dev_wallets();
    let wallet = wallets.next().unwrap();
    let deployer = wallets.next().unwrap().address();
    let sender = wallet.address();
    let writer = deploy(&provider, deployer, STORAGE_WRITER_INITCODE).await;
    let sponsor_funding = U256::from(10u64).pow(U256::from(18u64));
    let sponsor =
        deploy_with_value(&provider, deployer, OPEN_SPONSOR_INITCODE, sponsor_funding).await;
    api.anvil_set_balance(sender, U256::ZERO).await.unwrap();

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let mut tx = frame_tx(
        sender,
        nonce,
        &[(writer, 0)],
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    if keyed {
        tx.envelope = FrameEnvelope::Keyed;
        tx.nonce_keys = vec![U256::from(5u64)];
    }
    let state_charge =
        if keyed { gas::KEYED_NONCE_FIRST_USE_STATE_GAS } else { gas::NEW_ACCOUNT_STATE_GAS };
    // only_verify: the sender's default code approves execution from signature 0.
    tx.frames[0].flags = flags::APPROVE_EXECUTION;
    // pay: the sponsor contract approves payment. Its calldata is irrelevant to
    // this runtime, but it is still committed by the sender's signature. The
    // sender has never transacted and holds nothing, so it does not exist under
    // EIP-8037: approving payment increments its nonce, which creates the
    // account, and that charge comes out of the *approving* frame's state
    // budget. Without it the pay frame halts and the transaction is invalid.
    tx.frames.insert(1, Frame {
        mode: mode::VERIFY,
        flags: flags::APPROVE_PAYMENT,
        target: Some(sponsor),
        gas_limit: 40_000,
        state_gas_limit: state_charge,
        value: U256::ZERO,
        data: Bytes::new(),
    });
    sign_entry(&mut tx, 0, &wallet);

    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("contract-sponsored frame transaction was not mined");
    assert!(receipt.status(), "frame transaction reverted");
    let payer = receipt
        .0
        .other
        .get_deserialized::<Address>("payer")
        .transpose()
        .unwrap()
        .expect("frame receipt has payer");
    assert_eq!(payer, sponsor, "the sponsor contract was not recorded as payer");
    let frame_receipts = receipt
        .0
        .other
        .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
        .transpose()
        .unwrap()
        .expect("frame receipt has nested receipts");
    assert_eq!(frame_receipts.iter().map(|frame| frame.status).collect::<Vec<_>>(), [1, 1, 1]);
    // The sponsor pays for the keyed slot or legacy account creation.
    assert_eq!(frame_receipts[1].state_gas_used, state_charge);
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), if keyed { 0 } else { 1 });
    if keyed {
        assert_eq!(
            provider
                .get_storage_at(
                    NONCE_MANAGER_ADDRESS,
                    keyed_nonce_slot(sender, U256::from(5u64)).into()
                )
                .await
                .unwrap(),
            U256::from(1u64)
        );
    }
    assert!(wrote_magic(&provider, writer).await, "the SENDER frame did not run");
    assert_eq!(
        provider.get_balance(sender).await.unwrap(),
        U256::ZERO,
        "the gas-less sender was charged"
    );
    assert!(
        provider.get_balance(sponsor).await.unwrap() < sponsor_funding,
        "the sponsor was named payer but paid nothing"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn zero_balance_sender_is_accepted_when_signature_index_one_sponsor_pays() {
    let (mined, written, _) = run_sponsored_payment(false).await;
    assert!(mined, "the sponsor's default-code payment approval was rejected");
    assert!(written, "the SENDER frame did not run");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_code_payment_only_scope_ignores_a_signature_at_another_index() {
    // The sponsor's entry sits at index 2; index 1 holds the sender's. A
    // payment-only scope reads index 1, finds a signature by somebody other
    // than the frame's target, and approves nothing -- so no payer is ever set.
    let (mined, written, _) = run_sponsored_payment(true).await;
    assert!(!mined, "the default code approved payment off the wrong signature index");
    assert!(!written, "the SENDER frame ran despite no payer");
}

/// Submits a blob-carrying frame transaction at a zero base fee, whose whole
/// `max_fee` budget is the blob fee, short by `shortfall` wei.
async fn blob_frame_transaction_is_mined(
    hardfork: EthereumHardfork,
    blob_count: usize,
    shortfall: u128,
    disable_pool_balance_checks: bool,
) -> bool {
    let config = frame_node_config()
        .with_hardfork(Some(hardfork.into()))
        .with_base_fee(Some(0))
        .with_disable_pool_balance_checks(disable_pool_balance_checks);
    let (api, handle) = spawn(config).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let blob_base_fee = provider.get_blob_base_fee().await.unwrap();
    let mut tx = frame_tx(sender, nonce, &[(writer, 0)], 0, 0);
    tx.blob_versioned_hashes = vec![B256::repeat_byte(0x01); blob_count];
    tx.max_fee = U256::from(u128::from(tx.blob_gas()) * blob_base_fee - shortfall);
    sign_entry(&mut tx, 0, &wallet);
    tx.validate().unwrap();
    tx.validate_signatures().unwrap();

    let mut raw = Vec::new();
    tx.encode_2718(&mut raw);
    let Ok(pending) = provider.send_raw_transaction(&raw).await else {
        return false;
    };
    let hash = *pending.tx_hash();
    api.mine_one().await.unwrap();
    provider.get_transaction_receipt(hash).await.unwrap().is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_blob_count_uses_the_active_fork_limit() {
    let cancun_limit = BlobParams::cancun().max_blobs_per_tx as usize;
    let prague_limit = BlobParams::prague().max_blobs_per_tx as usize;
    assert!(prague_limit > cancun_limit);

    assert!(
        !blob_frame_transaction_is_mined(EthereumHardfork::Cancun, cancun_limit + 1, 0, false)
            .await
    );
    assert!(
        blob_frame_transaction_is_mined(EthereumHardfork::Prague, cancun_limit + 1, 0, false).await
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_blob_fee_is_part_of_the_max_fee_budget() {
    assert!(
        blob_frame_transaction_is_mined(EthereumHardfork::Cancun, 1, 0, false).await,
        "a max_fee covering exactly the blob fee was rejected"
    );
    assert!(
        !blob_frame_transaction_is_mined(EthereumHardfork::Cancun, 1, 1, false).await,
        "a max_fee one wei below the blob fee was accepted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_fee_caps_remain_mandatory_when_pool_balance_checks_are_disabled() {
    let (api, handle) = spawn(frame_node_config().with_disable_pool_balance_checks(true)).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let writer = deploy(&provider, sender, STORAGE_WRITER_INITCODE).await;
    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let mut tx = frame_tx(sender, nonce, &[(writer, 0)], 0, 0);
    sign_entry(&mut tx, 0, &wallet);
    tx.validate().unwrap();
    tx.validate_signatures().unwrap();
    let mut raw = Vec::new();
    tx.encode_2718(&mut raw);

    assert!(provider.send_raw_transaction(&raw).await.is_err());
    api.mine_one().await.unwrap();
    assert!(!wrote_magic(&provider, writer).await);

    assert!(
        !blob_frame_transaction_is_mined(EthereumHardfork::Cancun, 1, 1, true).await,
        "disabling balance checks also disabled the frame blob fee budget"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn frame_opcodes_observe_transaction_gas_price_blob_hash_and_type() {
    let (api, handle) =
        spawn(frame_node_config().with_hardfork(Some(EthereumHardfork::Prague.into()))).await;
    let provider = http_provider(&handle.http_endpoint());
    let wallet = handle.dev_wallets().next().unwrap();
    let sender = wallet.address();
    let probe = deploy(&provider, sender, TX_ENV_PROBE_INITCODE).await;
    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let blob_hash = B256::repeat_byte(0x01);
    let mut tx =
        frame_tx(sender, nonce, &[(probe, 0)], fees.max_fee_per_gas, fees.max_priority_fee_per_gas);
    tx.blob_versioned_hashes = vec![blob_hash];
    tx.max_fee = U256::from(u128::MAX);
    sign_entry(&mut tx, 0, &wallet);
    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("frame transaction was not mined");

    assert_eq!(
        provider.get_storage_at(probe, U256::ZERO).await.unwrap(),
        U256::from(receipt.effective_gas_price)
    );
    assert_eq!(
        provider.get_storage_at(probe, U256::ONE).await.unwrap(),
        U256::from_be_bytes(blob_hash.0)
    );
    assert_eq!(provider.get_storage_at(probe, U256::from(2)).await.unwrap(), U256::from(0x06));
}

/// `keccak256("frametx.leansphincs.pubkey") - 1`, the LeanSphincsAccount key slot.
fn lean_sphincs_pubkey_slot() -> U256 {
    U256::from_be_bytes(keccak256("frametx.leansphincs.pubkey").0) - U256::from(1u64)
}

/// Installs a LeanSphincsAccount at `account` holding `key` and `balance`.
async fn install_lean_sphincs(
    api: &EthApi<FoundryNetwork>,
    account: Address,
    key: B256,
    balance: U256,
) {
    api.anvil_set_code(account, LEAN_SPHINCS_ACCOUNT_RUNTIME.clone()).await.unwrap();
    api.anvil_set_storage_at(account, lean_sphincs_pubkey_slot(), key).await.unwrap();
    api.anvil_set_balance(account, balance).await.unwrap();
}

/// `(LEANSPHINCS_SCHEME, data_hash, key)` as 96 bytes.
fn leansphincs_triple(data_hash: B256, key: B256) -> Vec<u8> {
    let mut triple = vec![0u8; 31];
    triple.push(foundry_primitives::dep::LEANSPHINCS_SCHEME);
    triple.extend_from_slice(data_hash.as_slice());
    triple.extend_from_slice(key.as_slice());
    triple
}

/// An EIP-8288 dependency frame over `triples`, with the exact protocol fields.
fn dep_verify_frame(triples: &[Vec<u8>]) -> Frame {
    Frame {
        mode: mode::DEP_VERIFY,
        flags: 0,
        target: None,
        gas_limit: triples.len() as u64 * foundry_primitives::dep::LEANSPHINCS_VERIFICATION_GAS,
        state_gas_limit: 0,
        value: U256::ZERO,
        data: triples.concat().into(),
    }
}

/// ABI calldata for `LeanSphincsAccount.validate(frameIndex, tripleIndex)`.
fn lean_sphincs_validate_calldata(frame_index: u64, triple_index: u64) -> Bytes {
    let mut data = vec![0x19, 0x73, 0x0b, 0x44];
    data.extend_from_slice(&U256::from(frame_index).to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(triple_index).to_be_bytes::<32>());
    data.into()
}

/// A VERIFY frame calling `validate(frame_index, triple_index)` on `target`.
fn lean_sphincs_verify_frame(
    target: Option<Address>,
    flags: u8,
    frame_index: u64,
    triple_index: u64,
) -> Frame {
    Frame {
        mode: mode::VERIFY,
        flags,
        target,
        gas_limit: 100_000,
        state_gas_limit: 0,
        value: U256::ZERO,
        data: lean_sphincs_validate_calldata(frame_index, triple_index),
    }
}

/// `[DEP_VERIFY(key), VERIFY validate(0, 0) BOTH, SENDER writer]` from `account`,
/// with no signature entries at all: authorization is the dependency alone.
fn lean_sphincs_self_relay_tx(
    account: Address,
    nonce: u64,
    writer: Address,
    key: B256,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> TxFrame {
    let mut tx =
        frame_tx(account, nonce, &[(writer, 0)], max_fee_per_gas, max_priority_fee_per_gas);
    tx.signatures.clear();
    tx.frames[0] = lean_sphincs_verify_frame(None, flags::APPROVE_EXECUTION_PAYMENT, 0, 0);
    tx.frames.insert(0, dep_verify_frame(&[leansphincs_triple(B256::ZERO, key)]));
    tx.max_fee = U256::from(max_fee_per_gas) * U256::from(tx.max_gas());
    tx
}

/// The nested per-frame receipts of a mined frame transaction.
fn frame_receipts_from(
    other: &alloy_serde::OtherFields,
) -> Vec<FrameReceipt<alloy_rpc_types::Log>> {
    other
        .get_deserialized::<Vec<FrameReceipt<alloy_rpc_types::Log>>>("frameReceipts")
        .transpose()
        .unwrap()
        .expect("frame receipt has nested receipts")
}

/// The payer recorded in a mined frame transaction's receipt.
fn payer_from(other: &alloy_serde::OtherFields) -> Address {
    other
        .get_deserialized::<Address>("payer")
        .transpose()
        .unwrap()
        .expect("frame receipt has payer")
}

#[tokio::test(flavor = "multi_thread")]
async fn lean_sphincs_account_self_relays_on_a_dependency_alone() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let deployer = handle.dev_wallets().next().unwrap().address();
    let writer = deploy(&provider, deployer, STORAGE_WRITER_INITCODE).await;

    let account = Address::repeat_byte(0x5f);
    let key = B256::repeat_byte(0x10);
    let funding = U256::from(10u64).pow(U256::from(18u64));
    install_lean_sphincs(&api, account, key, funding).await;

    let nonce = provider.get_transaction_count(account).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let tx = lean_sphincs_self_relay_tx(
        account,
        nonce,
        writer,
        key,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    assert!(tx.signatures.is_empty(), "no signature entry: the dependency is the authorization");

    // The zero data hash stands for this transaction's signature hash, so the
    // proven statement is "key signed this transaction".
    assert_eq!(tx.dependencies(), vec![foundry_primitives::Dependency {
        scheme: foundry_primitives::dep::LEANSPHINCS_SCHEME,
        data_hash: tx.signature_hash(),
        verification_key_hash: key,
    }]);
    assert_eq!(
        tx.dependency_proof_gas(),
        Some(foundry_primitives::dep::LEANSTARK_VERIFICATION_GAS)
    );

    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("LeanSphincs frame transaction was not mined");
    assert!(receipt.status(), "LeanSphincs frame transaction reverted");
    assert_eq!(payer_from(&receipt.0.other), account, "the account must pay for itself");

    let frames = frame_receipts_from(&receipt.0.other);
    assert_eq!(frames.iter().map(|frame| frame.status).collect::<Vec<_>>(), [1, 1, 1]);
    // EIP-8288's fixed dependency-frame receipt: all of limits.execution, no state gas.
    assert_eq!(frames[0].execution_gas_used, foundry_primitives::dep::LEANSPHINCS_VERIFICATION_GAS);
    assert_eq!(frames[0].state_gas_used, 0);
    assert!(frames[0].logs.is_empty());

    assert!(wrote_magic(&provider, writer).await, "authorized SENDER frame did not execute");
    assert_eq!(provider.get_transaction_count(account).await.unwrap(), nonce + 1);
    assert!(provider.get_balance(account).await.unwrap() < funding, "the payer was not charged");
}

#[tokio::test(flavor = "multi_thread")]
async fn lean_sphincs_account_refuses_another_key_and_another_message() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let deployer = handle.dev_wallets().next().unwrap().address();
    let writer = deploy(&provider, deployer, STORAGE_WRITER_INITCODE).await;

    let account = Address::repeat_byte(0x5f);
    let key = B256::repeat_byte(0x10);
    install_lean_sphincs(&api, account, key, U256::from(10u64).pow(U256::from(18u64))).await;
    let nonce = provider.get_transaction_count(account).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();

    for (data_hash, declared_key, why) in [
        (B256::ZERO, B256::repeat_byte(0xbb), "another key"),
        (B256::repeat_byte(0xcc), key, "a signature over another message"),
    ] {
        let mut tx = lean_sphincs_self_relay_tx(
            account,
            nonce,
            writer,
            key,
            fees.max_fee_per_gas,
            fees.max_priority_fee_per_gas,
        );
        tx.frames[0] = dep_verify_frame(&[leansphincs_triple(data_hash, declared_key)]);
        tx.validate().unwrap();
        let raw = tx.encoded_2718();
        // Admission or mining refuses it; either way it must never be included.
        if let Ok(pending) = provider.send_raw_transaction(&raw).await {
            let hash = *pending.tx_hash();
            api.mine_one().await.unwrap();
            assert!(
                provider.get_transaction_receipt(hash).await.unwrap().is_none(),
                "{why} was mined"
            );
        }
        assert!(!wrote_magic(&provider, writer).await, "{why}: the SENDER frame ran");
        assert_eq!(provider.get_transaction_count(account).await.unwrap(), nonce, "{why}");
    }
}

/// `[DEP_VERIFY(sender, payer), VERIFY sender EXECUTION, VERIFY payer PAYMENT, SENDER writer]`:
/// two LeanSphincs accounts authorized by one shared dependency frame.
fn lean_sphincs_sponsored_tx(
    sender: Address,
    payer: Address,
    nonce: u64,
    writer: Address,
    sender_key: B256,
    payer_key: B256,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> TxFrame {
    let mut tx = frame_tx(sender, nonce, &[(writer, 0)], max_fee_per_gas, max_priority_fee_per_gas);
    tx.signatures.clear();
    tx.frames[0] = lean_sphincs_verify_frame(None, flags::APPROVE_EXECUTION, 0, 0);
    tx.frames.insert(1, lean_sphincs_verify_frame(Some(payer), flags::APPROVE_PAYMENT, 0, 1));
    tx.frames.insert(
        0,
        dep_verify_frame(&[
            leansphincs_triple(B256::ZERO, sender_key),
            leansphincs_triple(B256::ZERO, payer_key),
        ]),
    );
    tx.max_fee = U256::from(max_fee_per_gas) * U256::from(tx.max_gas());
    tx
}

#[tokio::test(flavor = "multi_thread")]
async fn lean_sphincs_payer_sponsors_a_lean_sphincs_sender_from_one_dependency_frame() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let deployer = handle.dev_wallets().next().unwrap().address();
    let writer = deploy(&provider, deployer, STORAGE_WRITER_INITCODE).await;

    let sender = Address::repeat_byte(0x5e);
    let payer = Address::repeat_byte(0xfa);
    let sender_key = B256::repeat_byte(0x11);
    let payer_key = B256::repeat_byte(0x22);
    let funding = U256::from(10u64).pow(U256::from(18u64));
    install_lean_sphincs(&api, sender, sender_key, U256::ZERO).await;
    install_lean_sphincs(&api, payer, payer_key, funding).await;

    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let tx = lean_sphincs_sponsored_tx(
        sender,
        payer,
        nonce,
        writer,
        sender_key,
        payer_key,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    assert_eq!(tx.dependencies().len(), 2);

    let hash = submit_and_mine(&api, &provider, &tx).await;
    let receipt = provider
        .get_transaction_receipt(hash)
        .await
        .unwrap()
        .expect("sponsored LeanSphincs frame transaction was not mined");
    assert!(receipt.status(), "sponsored LeanSphincs frame transaction reverted");
    assert_eq!(payer_from(&receipt.0.other), payer, "the LeanSphincs payer must pay");
    let frames = frame_receipts_from(&receipt.0.other);
    assert_eq!(frames.iter().map(|frame| frame.status).collect::<Vec<_>>(), [1, 1, 1, 1]);
    assert_eq!(
        frames[0].execution_gas_used,
        2 * foundry_primitives::dep::LEANSPHINCS_VERIFICATION_GAS
    );

    assert!(wrote_magic(&provider, writer).await, "the SENDER frame did not run");
    assert_eq!(provider.get_balance(sender).await.unwrap(), U256::ZERO, "the sender was charged");
    assert!(provider.get_balance(payer).await.unwrap() < funding, "the payer paid nothing");
    assert_eq!(provider.get_transaction_count(sender).await.unwrap(), nonce + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn lean_sphincs_payer_without_balance_or_on_the_senders_triple_is_not_mined() {
    let (api, handle) = spawn(frame_node_config()).await;
    let provider = http_provider(&handle.http_endpoint());
    let deployer = handle.dev_wallets().next().unwrap().address();
    let writer = deploy(&provider, deployer, STORAGE_WRITER_INITCODE).await;

    let sender = Address::repeat_byte(0x5e);
    let payer = Address::repeat_byte(0xfa);
    let sender_key = B256::repeat_byte(0x11);
    let payer_key = B256::repeat_byte(0x22);
    install_lean_sphincs(&api, sender, sender_key, U256::ZERO).await;
    let nonce = provider.get_transaction_count(sender).await.unwrap();
    let fees = provider.estimate_eip1559_fees().await.unwrap();

    let base = lean_sphincs_sponsored_tx(
        sender,
        payer,
        nonce,
        writer,
        sender_key,
        payer_key,
        fees.max_fee_per_gas,
        fees.max_priority_fee_per_gas,
    );
    let mut borrowed = base.clone();
    borrowed.frames[2].data = lean_sphincs_validate_calldata(0, 0);

    for (payer_balance, tx, why) in [
        (U256::ZERO, base, "a payer that cannot cover max_cost"),
        (
            U256::from(10u64).pow(U256::from(18u64)),
            borrowed,
            "a payer routed to the sender's triple",
        ),
    ] {
        install_lean_sphincs(&api, payer, payer_key, payer_balance).await;
        tx.validate().unwrap();
        if let Ok(pending) = provider.send_raw_transaction(&tx.encoded_2718()).await {
            let hash = *pending.tx_hash();
            api.mine_one().await.unwrap();
            assert!(
                provider.get_transaction_receipt(hash).await.unwrap().is_none(),
                "{why} was mined"
            );
        }
        assert!(!wrote_magic(&provider, writer).await, "{why}: the SENDER frame ran");
        assert_eq!(provider.get_transaction_count(sender).await.unwrap(), nonce, "{why}");
    }
}

/// A stand-in EIP-8288 proof system. A direct proof of a dependency is
/// `keccak256(data_hash || key)`, a recursive proof of `deps` is
/// `"agg" || get_deps_hash(deps)`, and aggregation only succeeds when the
/// evidence really covers every requested dependency.
#[derive(Debug, Default)]
struct MockDependencyBackend {
    aggregations: Arc<AtomicUsize>,
}

impl MockDependencyBackend {
    fn direct_proof(dep: &foundry_primitives::Dependency) -> Bytes {
        keccak256([dep.data_hash.as_slice(), dep.verification_key_hash.as_slice()].concat())
            .to_vec()
            .into()
    }

    fn recursive_proof(deps: &[foundry_primitives::Dependency]) -> Bytes {
        [b"agg".as_slice(), foundry_primitives::deps_hash(deps).as_slice()].concat().into()
    }
}

impl anvil::DependencyBackend for MockDependencyBackend {
    fn verify_direct(&self, dep: &foundry_primitives::Dependency, proof: &[u8]) -> bool {
        proof == Self::direct_proof(dep).as_ref()
    }

    fn verify_recursive(&self, deps: &[foundry_primitives::Dependency], proof: &[u8]) -> bool {
        proof == Self::recursive_proof(deps).as_ref()
    }

    fn aggregate(
        &self,
        deps: &[foundry_primitives::Dependency],
        direct: &[(foundry_primitives::Dependency, Bytes)],
        children: &[(Vec<foundry_primitives::Dependency>, Bytes)],
    ) -> Result<Bytes, String> {
        self.aggregations.fetch_add(1, Ordering::SeqCst);
        let covered = |dep| {
            direct.iter().any(|(d, p)| d == dep && self.verify_direct(d, p))
                || children.iter().any(|(ds, p)| ds.contains(dep) && self.verify_recursive(ds, p))
        };
        if !deps.iter().all(covered) {
            return Err("evidence does not cover the block".into());
        }
        Ok(Self::recursive_proof(deps))
    }
}

/// Two funded LeanSphincs accounts with distinct keys, and a writer contract.
async fn two_lean_sphincs_accounts(
    api: &EthApi<FoundryNetwork>,
    handle: &anvil::NodeHandle,
) -> (RetryProvider, TxFrame, TxFrame) {
    let provider = http_provider(&handle.http_endpoint());
    let deployer = handle.dev_wallets().next().unwrap().address();
    let writer = deploy(&provider, deployer, STORAGE_WRITER_INITCODE).await;
    let fees = provider.estimate_eip1559_fees().await.unwrap();
    let funding = U256::from(10u64).pow(U256::from(18u64));
    let mut txs = Vec::new();
    for (byte, key) in [(0x5a, B256::repeat_byte(0x10)), (0x5b, B256::repeat_byte(0x20))] {
        let account = Address::repeat_byte(byte);
        install_lean_sphincs(api, account, key, funding).await;
        txs.push(lean_sphincs_self_relay_tx(
            account,
            0,
            writer,
            key,
            fees.max_fee_per_gas,
            fees.max_priority_fee_per_gas,
        ));
    }
    let b = txs.pop().unwrap();
    (provider, txs.pop().unwrap(), b)
}

async fn mined_block_hash(provider: &RetryProvider, tx: &TxFrame) -> B256 {
    let receipt = provider
        .get_transaction_receipt(tx.trie_hash())
        .await
        .unwrap()
        .expect("dependency transaction was not mined");
    assert!(receipt.status(), "dependency transaction reverted");
    receipt.block_hash.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn dependency_backend_requires_verified_wrappers_and_proves_each_block() {
    let backend = MockDependencyBackend::default();
    let aggregations = backend.aggregations.clone();
    let (api, handle) = spawn(frame_node_config().with_dependency_backend(backend)).await;
    let (provider, a, b) = two_lean_sphincs_accounts(&api, &handle).await;
    // Blocks are mined only by `mine_one`, so both transactions share one.
    api.anvil_set_auto_mine(false).await.unwrap();

    // A dependency transaction outside a wrapper has no evidence.
    let err = api.send_raw_transaction(a.encoded_2718().into()).await.unwrap_err();
    assert!(err.to_string().contains("EIP-8288 wrapper"), "{err}");

    // Forged evidence is rejected in both modes, and nothing is recorded.
    let forged = DependencyWrapper::direct(vec![a.clone()], |_| Bytes::from_static(b"forged"));
    assert!(api.anvil_send_dependency_wrapper(forged.encode().into()).await.is_err());
    let forged = DependencyWrapper::recursive(vec![a.clone()], Bytes::from_static(b"forged"));
    assert!(api.anvil_send_dependency_wrapper(forged.encode().into()).await.is_err());
    assert!(api.send_raw_transaction(a.encoded_2718().into()).await.is_err());

    // Mode 0 for one transaction, mode 1 for the other; both land in one block.
    let direct = DependencyWrapper::direct(vec![a.clone()], MockDependencyBackend::direct_proof);
    let hashes = api.anvil_send_dependency_wrapper(direct.encode().into()).await.unwrap();
    assert_eq!(hashes, vec![a.trie_hash()]);
    let proof = MockDependencyBackend::recursive_proof(&b.dependencies());
    let recursive = DependencyWrapper::recursive(vec![b.clone()], proof);
    api.anvil_send_dependency_wrapper(recursive.encode().into()).await.unwrap();
    api.mine_one().await.unwrap();

    let block = mined_block_hash(&provider, &a).await;
    assert_eq!(mined_block_hash(&provider, &b).await, block, "both must share one block");

    let proof = api.anvil_get_dependency_proof(block).unwrap().expect("block has a proof");
    let deps =
        foundry_primitives::deduplicate_and_sort([a.dependencies(), b.dependencies()].concat());
    assert_eq!(proof.deps, deps);
    assert_eq!(proof.proof, MockDependencyBackend::recursive_proof(&deps));
    assert_eq!(proof.proof_hash, keccak256(&proof.proof));
    assert_eq!(proof.deps_hash, foundry_primitives::deps_hash(&deps));
    assert_eq!(aggregations.load(Ordering::SeqCst), 1);

    // An empty block carries the empty proof.
    api.mine_one().await.unwrap();
    let empty = provider.get_block_number().await.unwrap();
    let empty = provider.get_block(empty.into()).await.unwrap().unwrap().header.hash;
    let proof = api.anvil_get_dependency_proof(empty).unwrap().unwrap();
    assert!(proof.deps.is_empty() && proof.proof.is_empty());
    assert_eq!(proof.proof_hash, keccak256([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn block_proof_covers_only_included_transactions() {
    let (api, handle) =
        spawn(frame_node_config().with_dependency_backend(MockDependencyBackend::default())).await;
    let (provider, a, mut b) = two_lean_sphincs_accounts(&api, &handle).await;
    api.anvil_set_auto_mine(false).await.unwrap();
    // b waits on a nonce gap, so it is wrapped with a but left out of the block.
    b.nonce += 1;

    let deps =
        foundry_primitives::deduplicate_and_sort([a.dependencies(), b.dependencies()].concat());
    let proof = MockDependencyBackend::recursive_proof(&deps);
    let wrapper = DependencyWrapper::recursive(vec![a.clone(), b.clone()], proof);
    api.anvil_send_dependency_wrapper(wrapper.encode().into()).await.unwrap();
    api.mine_one().await.unwrap();

    let block = mined_block_hash(&provider, &a).await;
    assert!(provider.get_transaction_receipt(b.trie_hash()).await.unwrap().is_none());
    // The child proof covers a and b; the block proof is narrowed to a.
    let proof = api.anvil_get_dependency_proof(block).unwrap().unwrap();
    assert_eq!(proof.deps, a.dependencies());
    assert_eq!(proof.proof, MockDependencyBackend::recursive_proof(&a.dependencies()));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_dependency_backend_dependencies_stay_trusted() {
    let (api, handle) = spawn(frame_node_config()).await;
    let (provider, a, _) = two_lean_sphincs_accounts(&api, &handle).await;
    let wrapper = DependencyWrapper::direct(vec![a.clone()], MockDependencyBackend::direct_proof);
    assert!(api.anvil_send_dependency_wrapper(wrapper.encode().into()).await.is_err());
    submit_and_mine(&api, &provider, &a).await;
    let block = mined_block_hash(&provider, &a).await;
    assert_eq!(api.anvil_get_dependency_proof(block).unwrap(), None);
}
