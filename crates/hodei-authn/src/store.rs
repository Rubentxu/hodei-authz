//! Login-transaction storage port and its in-memory adapter.
//!
//! Transactions are the ephemeral half of AC#4: proof material for one
//! browser round-trip, held apart from any verified context, keyed by
//! the SHA-256 of `state` (never the raw state), consumed exactly once
//! by `take`, and swept when expired. The in-memory adapter bounds its
//! size; a multi-replica deployment implements this port over shared
//! storage instead — the flow never knows the difference.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::error::AuthnError;
use crate::flow::LoginTransaction;
use crate::ports::Clock;

/// Transaction persistence port.
#[async_trait]
pub trait LoginTransactionStore: Send + Sync {
    async fn save(&self, transaction: LoginTransaction) -> Result<(), AuthnError>;
    /// Remove and return the transaction for `state_hash`, if present
    /// and unexpired. Removal is the single-use guarantee: a replayed
    /// callback finds nothing.
    async fn take(&self, state_hash: &str) -> Result<Option<LoginTransaction>, AuthnError>;
}

/// Bounded process-local store. Correct for the embedded profile; the
/// bound and expiry sweep keep a wedged callback flood from growing it
/// without limit.
pub struct InMemoryLoginTransactionStore {
    inner: Mutex<HashMap<String, LoginTransaction>>,
    clock: Arc<dyn Clock>,
    max_entries: usize,
}

pub const DEFAULT_MAX_TRANSACTIONS: usize = 10_000;

impl InMemoryLoginTransactionStore {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_max_entries(clock, DEFAULT_MAX_TRANSACTIONS)
    }

    pub fn with_max_entries(clock: Arc<dyn Clock>, max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            clock,
            max_entries,
        }
    }

    fn sweep_expired(&self, entries: &mut HashMap<String, LoginTransaction>, now: i64) {
        entries.retain(|_, txn| txn.expires_at_secs() >= now);
    }
}

#[async_trait]
impl LoginTransactionStore for InMemoryLoginTransactionStore {
    async fn save(&self, transaction: LoginTransaction) -> Result<(), AuthnError> {
        let now = self.clock.now_secs();
        let mut entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.sweep_expired(&mut entries, now);
        if entries.len() >= self.max_entries && !entries.contains_key(&transaction.state_hash()) {
            return Err(AuthnError::ProviderUnavailable(
                "login transaction store is full",
            ));
        }
        entries.insert(transaction.state_hash(), transaction);
        Ok(())
    }

    async fn take(&self, state_hash: &str) -> Result<Option<LoginTransaction>, AuthnError> {
        let now = self.clock.now_secs();
        let mut entries = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match entries.remove(state_hash) {
            Some(txn) if txn.expires_at_secs() >= now => Ok(Some(txn)),
            _ => Ok(None),
        }
    }
}
