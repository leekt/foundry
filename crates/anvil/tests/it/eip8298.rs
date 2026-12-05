//! EIP-8298 `SETCODEFROM` integration tests.

use alloy_network::{ReceiptResponse, TransactionBuilder};
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use alloy_provider::Provider;
use alloy_rpc_types::TransactionRequest;
use anvil::{NodeConfig, spawn};
use foundry_evm::hardfork::EthereumHardfork;

const TEMPLATE: Address = address!("0000000000000000000000000000000000008298");
const ADOPTER: Address = address!("0000000000000000000000000000000000008299");

/// Returns the 32-byte word 42.
const TEMPLATE_CODE: [u8; 10] = [0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];

/// `SSTORE(0, SETCODEFROM(TEMPLATE)); SSTORE(1, EXTCODEHASH(ADDRESS)); STOP`
fn adopter_code() -> Bytes {
    let mut code = vec![0x73];
    code.extend_from_slice(TEMPLATE.as_slice());
    code.extend_from_slice(&[0xa7, 0x5f, 0x55, 0x30, 0x3f, 0x60, 0x01, 0x55, 0x00]);
    code.into()
}

fn config(enabled: bool) -> NodeConfig {
    NodeConfig::test().with_hardfork(Some(EthereumHardfork::Prague.into())).enable_eip8298(enabled)
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_code_takes_effect_in_a_later_transaction() {
    let (api, handle) = spawn(config(true)).await;
    let provider = handle.http_provider();
    api.anvil_set_code(TEMPLATE, Bytes::from_static(&TEMPLATE_CODE)).await.unwrap();
    api.anvil_set_code(ADOPTER, adopter_code()).await.unwrap();

    let from = handle.dev_accounts().next().unwrap();
    let request =
        TransactionRequest::default().with_from(from).with_to(ADOPTER).with_gas_limit(100_000);
    let receipt =
        provider.send_transaction(request.into()).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status());

    // Inside the adopting transaction the account still had its old code.
    assert_eq!(provider.get_storage_at(ADOPTER, U256::ZERO).await.unwrap(), U256::from(1));
    let old_hash = keccak256(adopter_code());
    assert_eq!(
        B256::from(provider.get_storage_at(ADOPTER, U256::from(1)).await.unwrap()),
        old_hash
    );

    // After it, the account holds the template code and executes it.
    assert_eq!(provider.get_code_at(ADOPTER).await.unwrap(), Bytes::from_static(&TEMPLATE_CODE));
    let call = TransactionRequest::default().with_to(ADOPTER);
    let output = provider.call(call.into()).await.unwrap();
    assert_eq!(U256::from_be_slice(&output), U256::from(42));
}

#[tokio::test(flavor = "multi_thread")]
async fn initcode_adoption_deploys_template_code() {
    let (api, handle) = spawn(config(true)).await;
    let provider = handle.http_provider();
    api.anvil_set_code(TEMPLATE, Bytes::from_static(&TEMPLATE_CODE)).await.unwrap();

    // Initcode: `SSTORE(0, SETCODEFROM(TEMPLATE)); STOP` returns no data.
    let mut initcode = vec![0x73];
    initcode.extend_from_slice(TEMPLATE.as_slice());
    initcode.extend_from_slice(&[0xa7, 0x5f, 0x55, 0x00]);
    let from = handle.dev_accounts().next().unwrap();
    let request = TransactionRequest::default()
        .with_from(from)
        .with_deploy_code(Bytes::from(initcode))
        .with_gas_limit(200_000);
    let receipt =
        provider.send_transaction(request.into()).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status());
    let created = receipt.contract_address().unwrap();
    assert_eq!(provider.get_code_at(created).await.unwrap(), Bytes::from_static(&TEMPLATE_CODE));
    assert_eq!(provider.get_storage_at(created, U256::ZERO).await.unwrap(), U256::from(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_by_default_halts() {
    let (api, handle) = spawn(config(false)).await;
    let provider = handle.http_provider();
    api.anvil_set_code(TEMPLATE, Bytes::from_static(&TEMPLATE_CODE)).await.unwrap();
    api.anvil_set_code(ADOPTER, adopter_code()).await.unwrap();

    let from = handle.dev_accounts().next().unwrap();
    let request =
        TransactionRequest::default().with_from(from).with_to(ADOPTER).with_gas_limit(100_000);
    let receipt =
        provider.send_transaction(request.into()).await.unwrap().get_receipt().await.unwrap();
    assert!(!receipt.status());
    assert_eq!(provider.get_code_at(ADOPTER).await.unwrap(), adopter_code());
}
