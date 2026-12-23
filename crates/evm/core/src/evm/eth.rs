//! Ethereum on evm2.

use super::{
    EvmEnv, FoundryEvmFactory, FoundryEvmNetwork, FoundryExecutionHooks, FoundryTxConversion,
    TxPayload, eth_envelope_from_any_rpc, eth_tx, eth_tx_from_request, with_eip7702_delegations,
};
use crate::frame_tx;
pub use crate::frame_tx::{EthEvmTypes, EthExt, EthTx};
use alloy_consensus::transaction::Recovered;
use alloy_network::{AnyRpcTransaction, Ethereum};
use alloy_primitives::{Address, Bytes, U256, address};
use alloy_rpc_types::TransactionRequest;
use evm2::{
    Evm, EvmTypes, ExecutionConfig, PrecompileError, Precompiles, SpecId, TxResult, Version,
    evm::precompile::{PrecompileOutput, PrecompileProvider},
    interpreter::{GasTracker, Message},
    precompiles::{MovePrecompileError, PrecompileHalt, PrecompileId, PrecompileResult},
    registry::TxRegistry,
};
use foundry_evm_networks::{
    NetworkConfigs,
    celo::transfer::{CELO_TRANSFER_ADDRESS, CELO_TRANSFER_PRECOMPILE_NAME},
};

/// Gas Celo's transfer precompile charges.
const CELO_TRANSFER_GAS_COST: u64 = 9000;

/// Address of BSC's `P256VERIFY` precompile.
const BSC_P256_ADDRESS: Address = address!("0x0000000000000000000000000000000000000100");

const BSC_MAINNET_CHAIN_ID: u64 = 56;
const BSC_TESTNET_CHAIN_ID: u64 = 97;
const BSC_MAINNET_HABER_TIMESTAMP: u64 = 1_718_863_500;
const BSC_TESTNET_HABER_TIMESTAMP: u64 = 1_716_962_820;
const BSC_MAINNET_OSAKA_TIMESTAMP: u64 = 1_777_343_400;
const BSC_TESTNET_OSAKA_TIMESTAMP: u64 = 1_774_319_400;

/// Ethereum evm2 factory with native frame transaction support.
#[derive(Clone, Copy, Debug, Default)]
pub struct EthEvmFactory {
    /// Whether Celo's transfer precompile is installed.
    celo: bool,
}

/// Ethereum EVM network.
#[derive(Clone, Copy, Debug, Default)]
pub struct EthEvmNetwork;

impl FoundryEvmNetwork for EthEvmNetwork {
    type Network = Ethereum;
    type EvmFactory = EthEvmFactory;
}

impl FoundryExecutionHooks for EthEvmTypes {
    fn set_recovery_accesses(evm: &mut Evm<'_, Self>, accesses: frame_tx::RecoveryAccesses) {
        evm.ext_mut().recovery_accesses = Some(accesses);
    }

    fn set_ethereum_options(
        block: &mut evm2::env::BlockEnv<Self>,
        options: frame_tx::EthereumOptions,
    ) {
        block.ext = options;
    }

    fn set_frame_context(evm: &mut Evm<'_, Self>, context: Option<frame_tx::FrameContext>) -> bool {
        evm.ext_mut().fixture = context.map(std::sync::Arc::new);
        true
    }

    fn fixture_is_static(evm: &Evm<'_, Self>, target: Address) -> bool {
        evm.ext().fixture.as_ref().is_some_and(|context| {
            context
                .tx
                .frames
                .get(context.tx.frameIndex as usize)
                .is_some_and(|f| f.target == target && matches!(f.mode, 1 | 3))
        })
    }
}

impl FoundryTxConversion<Ethereum> for EthEvmTypes {
    fn evm_tx(
        envelope: alloy_consensus::TxEnvelope,
        sender: Address,
        _payload: TxPayload,
    ) -> eyre::Result<Recovered<EthTx>> {
        Ok(Recovered::new_unchecked(EthTx::Ethereum(eth_tx(envelope)), sender))
    }

    fn tx_from_request(request: TransactionRequest) -> eyre::Result<Recovered<EthTx>> {
        eth_tx_from_request(request).map(|tx| tx.map(EthTx::Ethereum))
    }

    fn envelope_from_any_rpc(tx: &AnyRpcTransaction) -> eyre::Result<alloy_consensus::TxEnvelope> {
        eth_envelope_from_any_rpc(tx, "TxEnv")
    }
}

impl FoundryEvmFactory for EthEvmFactory {
    type Types = EthEvmTypes;

    fn version(&self, spec: SpecId, chain_id: u64) -> Version {
        let mut version = Version::new(spec);
        version.chain_id = chain_id;
        with_eip7702_delegations(version)
    }

    fn execution_config(&self, spec: SpecId, version: Version) -> ExecutionConfig<EthEvmTypes> {
        frame_tx::execution_config::<false>(spec, version)
    }

    fn block_execution_config(
        &self,
        spec: SpecId,
        version: Version,
        block: &evm2::env::BlockEnv<EthEvmTypes>,
    ) -> ExecutionConfig<EthEvmTypes> {
        if (block.ext.eip8298 || block.ext.eip7851) && spec >= SpecId::PRAGUE && !self.celo {
            frame_tx::execution_config::<true>(spec, version)
        } else {
            self.execution_config(spec, version)
        }
    }

    fn tx_registry(&self, spec: SpecId) -> TxRegistry<EthEvmTypes, TxResult<EthEvmTypes>> {
        frame_tx::registry(spec)
    }

    fn precompiles(
        &self,
        env: &EvmEnv<EthEvmTypes>,
        _ext: &EthExt,
    ) -> Box<dyn PrecompileProvider<EthEvmTypes>> {
        let inner = Precompiles::base(env.spec);
        let p256 = bsc_p256(env.chain_id(), env.block.timestamp.saturating_to());
        let eip8151 = env.block.ext.eip8151 && env.spec >= SpecId::PRAGUE && !self.celo;
        if !self.celo && p256.is_none() && !eip8151 {
            return Box::new(inner);
        }
        Box::new(EthPrecompiles { inner, celo: self.celo, p256, eip8151 })
    }

    fn with_networks(&self, networks: NetworkConfigs) -> Self {
        Self { celo: networks.is_celo() }
    }
}

/// Ethereum precompiles with network additions: Celo's transfer precompile and BSC's
/// `P256VERIFY` rules.
struct EthPrecompiles {
    eip8151: bool,
    inner: Precompiles<EthEvmTypes>,
    celo: bool,
    /// BSC's `P256VERIFY`, see [`bsc_p256`].
    p256: Option<Option<bool>>,
}

impl PrecompileProvider<EthEvmTypes> for EthPrecompiles {
    fn addresses(&self) -> Vec<Address> {
        let mut addresses = self.inner.addresses();
        if self.celo {
            addresses.push(CELO_TRANSFER_ADDRESS);
        }
        if self.p256.is_some() {
            addresses.retain(|address| *address != BSC_P256_ADDRESS);
        }
        if let Some(Some(_)) = self.p256 {
            addresses.push(BSC_P256_ADDRESS);
        }
        addresses
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        let mut ids = self.inner.precompile_ids();
        if self.celo {
            ids.push((CELO_TRANSFER_ADDRESS, PrecompileId::custom(CELO_TRANSFER_PRECOMPILE_NAME)));
        }
        if self.p256.is_some() {
            ids.retain(|(address, _)| *address != BSC_P256_ADDRESS);
        }
        if let Some(Some(_)) = self.p256 {
            ids.push((BSC_P256_ADDRESS, PrecompileId::P256Verify));
        }
        ids
    }

    fn contains(&self, address: &Address) -> bool {
        if self.celo && *address == CELO_TRANSFER_ADDRESS {
            return true;
        }
        if self.p256.is_some() && *address == BSC_P256_ADDRESS {
            return self.p256.flatten().is_some();
        }
        self.inner.contains(address)
    }

    fn move_precompiles(
        &mut self,
        moves: &[(Address, Address)],
    ) -> Result<(), MovePrecompileError> {
        self.inner.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut Evm<'_, EthEvmTypes>,
        message: &Message<EthEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<PrecompileResult> {
        let target = message.call_target;
        if target == CELO_TRANSFER_ADDRESS {
            return self.celo.then(|| celo_transfer(evm, message, gas));
        }
        if target == BSC_P256_ADDRESS
            && let Some(p256) = self.p256
        {
            return p256.map(|osaka| {
                if osaka {
                    evm2::precompiles::secp256r1::run_osaka(evm.message_input(message), gas)
                } else {
                    evm2::precompiles::secp256r1::run(evm.message_input(message), gas)
                }
            });
        }
        let output = self.inner.execute(evm, message, gas)?;
        if self.eip8151 && target == crate::precompiles::EC_RECOVER {
            return Some(output.and_then(|output| {
                if output.bytes().len() != 32 {
                    return Ok(output);
                }
                let address = Address::from_slice(&output.bytes()[12..]);
                gas.spend(200)?;
                let skip_cold = gas.remaining() < 2900;
                let account =
                    evm2::interpreter::Host::load_account(evm, &address, true, skip_cold)?;
                if account.is_cold {
                    gas.spend(2900)?;
                }
                if let Some(accesses) = &evm.ext().recovery_accesses {
                    accesses.lock().insert(address);
                }
                let code = account.code.original_byte_slice();
                if code.is_empty() || (code.len() == 23 && code.starts_with(&[0xef, 1, 0])) {
                    Ok(output)
                } else {
                    Ok(PrecompileOutput::new(Bytes::new()))
                }
            }));
        }
        Some(output)
    }
}

/// Runs Celo's native token transfer precompile.
///
/// See <https://specs.celo.org/token_duality.html#the-transfer-precompile>
pub fn celo_transfer<T: EvmTypes>(
    evm: &mut Evm<'_, T>,
    message: &Message<T>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let halt =
        |reason: &'static str| Err(PrecompileError::Halt(PrecompileHalt::Other(reason.into())));
    gas.spend(CELO_TRANSFER_GAS_COST)?;
    if message.is_static() {
        return halt("state change during static call");
    }
    let input = evm.message_input(message);
    if input.len() != 96 {
        return halt("invalid input length for Celo transfer precompile");
    }
    let from = Address::from_slice(&input[12..32]);
    let to = Address::from_slice(&input[44..64]);
    let value = U256::from_be_slice(&input[64..96]);
    let state = evm.state_mut();
    let balance = {
        let mut account = state.account(&from)?;
        account.warm();
        account.balance()
    };
    if balance < value {
        return halt("insufficient balance");
    }
    state.account(&to)?.warm();
    if !state.transfer(&from, &to, &value)? {
        return halt("balance overflow in to account");
    }
    Ok(PrecompileOutput::new(Bytes::new()))
}

/// Returns BSC's `P256VERIFY` on `chain_id` at `timestamp`. The outer option distinguishes BSC
/// chains from unrelated chains, while the inner option disables P256 before Haber and otherwise
/// tells whether it uses the Osaka gas schedule.
pub const fn bsc_p256(chain_id: u64, timestamp: u64) -> Option<Option<bool>> {
    let (haber_timestamp, osaka_timestamp) = match chain_id {
        BSC_MAINNET_CHAIN_ID => (BSC_MAINNET_HABER_TIMESTAMP, BSC_MAINNET_OSAKA_TIMESTAMP),
        BSC_TESTNET_CHAIN_ID => (BSC_TESTNET_HABER_TIMESTAMP, BSC_TESTNET_OSAKA_TIMESTAMP),
        _ => return None,
    };
    if timestamp < haber_timestamp { Some(None) } else { Some(Some(timestamp >= osaka_timestamp)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_sol_types::SolValue;
    use evm2::{
        evm::{AccountInfo, InMemoryDB},
        interpreter::{Host, InstrStop, MessageKind},
    };

    fn ids(factory: EthEvmFactory, spec: SpecId, chain_id: u64, timestamp: u64) -> Vec<Address> {
        let block = evm2::env::BlockEnv::<EthEvmTypes> {
            timestamp: U256::from(timestamp),
            ..Default::default()
        };
        let env = EvmEnv::new(spec, factory.version(spec, chain_id), block);
        factory
            .precompiles(&env, &EthExt::default())
            .precompile_ids()
            .into_iter()
            .map(|(a, _)| a)
            .collect()
    }

    #[test]
    fn bsc_precompile_overrides_stock_p256() {
        let eth = EthEvmFactory::default();
        // Osaka includes P256, but BSC removes it before Haber and adds it from Haber on.
        assert!(ids(eth, SpecId::OSAKA, 1, 0).contains(&BSC_P256_ADDRESS));
        assert!(
            !ids(eth, SpecId::OSAKA, 56, BSC_MAINNET_HABER_TIMESTAMP - 1)
                .contains(&BSC_P256_ADDRESS)
        );
        assert!(
            ids(eth, SpecId::CANCUN, 56, BSC_MAINNET_HABER_TIMESTAMP).contains(&BSC_P256_ADDRESS)
        );
        assert!(
            !ids(eth, SpecId::CANCUN, 1, BSC_MAINNET_HABER_TIMESTAMP).contains(&BSC_P256_ADDRESS)
        );
    }

    #[test]
    fn celo_transfer_warms_accounts() {
        let from = Address::with_last_byte(0xa1);
        let recipient = Address::with_last_byte(0xb2);
        let factory = EthEvmFactory::default().with_networks(NetworkConfigs::with_celo());
        let spec = SpecId::OSAKA;
        let env = EvmEnv::new(spec, factory.version(spec, 42220), Default::default());
        let mut db = InMemoryDB::default();
        db.insert_account_info(&from, AccountInfo::default().with_balance(U256::from(10)));
        let mut evm = factory.create_evm(db, env);

        for (to, value) in [(recipient, 0), (recipient, 3), (from, 3)] {
            let checkpoint = evm.state().checkpoint();
            let mut message = Message::<EthEvmTypes> {
                destination: CELO_TRANSFER_ADDRESS,
                call_target: CELO_TRANSFER_ADDRESS,
                code_address: CELO_TRANSFER_ADDRESS,
                gas_limit: 9000,
                input: Bytes::from((from, to, U256::from(value)).abi_encode()).into(),
                ..Default::default()
            };

            assert_eq!(
                Host::execute_message(&mut evm, &mut message).unwrap().stop,
                InstrStop::Return
            );
            for address in [from, to] {
                assert!(evm.state_mut().account(&address).unwrap().is_warm());
            }

            // An enclosing revert must undo the transfer's warmth.
            let features = evm.version().features;
            evm.state_mut().rollback(checkpoint, features);
            for address in [from, to] {
                assert!(!evm.state_mut().account(&address).unwrap().is_warm());
            }
        }
    }

    #[test]
    fn celo_transfer_rejects_static_context() {
        let from = Address::with_last_byte(0xa1);
        let recipient = Address::with_last_byte(0xb2);
        let factory = EthEvmFactory::default().with_networks(NetworkConfigs::with_celo());
        let spec = SpecId::OSAKA;
        let env = EvmEnv::new(spec, factory.version(spec, 42220), Default::default());
        let mut db = InMemoryDB::default();
        db.insert_account_info(&from, AccountInfo::default().with_balance(U256::from(10)));
        let mut evm = factory.create_evm(db, env);

        for (kind, caller_is_static) in
            [(MessageKind::StaticCall, false), (MessageKind::Call, true)]
        {
            let mut message = Message::<EthEvmTypes> {
                kind,
                caller_is_static,
                destination: CELO_TRANSFER_ADDRESS,
                call_target: CELO_TRANSFER_ADDRESS,
                code_address: CELO_TRANSFER_ADDRESS,
                gas_limit: 9000,
                input: Bytes::from((from, recipient, U256::from(3)).abi_encode()).into(),
                ..Default::default()
            };

            assert_eq!(
                Host::execute_message(&mut evm, &mut message).unwrap().stop,
                InstrStop::PrecompileError
            );
            assert_eq!(evm.state_mut().account(&from).unwrap().balance(), U256::from(10));
            assert_eq!(evm.state_mut().account(&recipient).unwrap().balance(), U256::ZERO);
        }
    }
}
