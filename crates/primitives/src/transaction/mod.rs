#[cfg(feature = "base")]
mod base;
mod celo;
#[cfg(any(feature = "base", feature = "optimism"))]
mod deposit;
mod dependency;
mod envelope;
mod frame;
#[cfg(feature = "optimism")]
mod optimism;
mod receipt;
mod request;

pub use celo::{CIP64_TX_TYPE, TxCip64};
pub use envelope::{FoundryTxEnvelope, FoundryTxType, FoundryTypedTx};
pub use receipt::{FoundryReceiptEnvelope, FrameReceipt, FrameTransactionReceipt};
pub use request::{Cip64TransactionRequest, FoundryTransactionRequest, TempoTransactionRequest};

#[cfg(any(feature = "base", feature = "optimism"))]
pub use deposit::{DepositTransactionParts, get_deposit_tx_parts};
pub use dependency::{
    DependencyWrapper, WrapperContent, WrapperError, WrapperTransaction, deduplicate_and_sort,
    deps_hash,
};
pub use frame::{
    Dependency, ENTRY_POINT_ADDRESS, EXPIRY_VERIFIER_ADDRESS, EXPIRY_VERIFIER_RUNTIME_CODE,
    FRAME_TX_TYPE_ID, Frame, FrameEnvelope, FrameFeeBudget, FrameFeeSettlement, FrameSignature,
    NONCE_MANAGER_ADDRESS, NONCE_MANAGER_CODE, RECENT_ROOT_ADDRESS, RecentRootReference, TxFrame,
    dep, flags, gas as frame_gas, keyed_nonce_slot, mode, nonce_keys_hash, scheme,
};
