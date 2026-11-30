use crate::bitcoin::{BlockHash, Txid};
use crate::bitcoin_slices::{bsl, EmptyVisitor, Visit};
use anyhow::{Context, Result};
use bindex::{IndexedChain, Location};

use crate::{
    config::Config,
    daemon::Daemon,
    mempool::{FeeHistogram, Mempool},
    metrics::Metrics,
    signals::ExitFlag,
    status::{Balance, ScriptHashStatus, UnspentEntry},
    tx_cache::{TxCache, TxKey},
};

/// Only transactions with at least this many confirmations are cached: newer ones may still be
/// reorged away, and are on disk anyway (bitcoind never prunes the last 288 blocks).
const TX_CACHE_MIN_CONFIRMATIONS: usize = 100;

/// Electrum protocol subscriptions' tracker
pub struct Tracker {
    index: IndexedChain,
    mempool: Mempool,
    ignore_mempool: bool,
    /// Height of the last prune lock set on bitcoind
    prune_lock_height: Option<usize>,
    /// Persistent cache of confirmed transactions (if enabled)
    tx_cache: Option<TxCache>,
}

impl Tracker {
    pub fn new(config: &Config, metrics: Metrics) -> Result<Self> {
        let url = format!("http://{}", config.daemon_rpc_addr);
        let options = bindex::Options {
            // Skip REST API check in case of pruned node (genesis, tip, any block may be missing)
            skip_rest_api_check: config.pruned,
        };
        let index =
            IndexedChain::open_with_options(&config.db_dir, config.network, Some(url), options)
                .context("failed to open index")?;
        let tx_cache = if config.tx_cache_size > 0 {
            let path = config
                .db_dir
                .join("tx-cache")
                .join(config.network.to_string());
            Some(TxCache::open(&path, config.tx_cache_size)?)
        } else {
            None
        };
        Ok(Self {
            index,
            mempool: Mempool::new(&metrics),
            ignore_mempool: config.ignore_mempool,
            prune_lock_height: None,
            tx_cache,
        })
    }

    pub(crate) fn headers(&self) -> &bindex::Headers {
        self.index.headers()
    }

    /// Height of the first block not indexed yet
    pub(crate) fn next_height(&self) -> usize {
        self.index
            .headers()
            .tip_height()
            .map_or(0, |height| height + 1)
    }

    pub(crate) fn fees_histogram(&self) -> &FeeHistogram {
        self.mempool.fees_histogram()
    }

    pub(crate) fn get_unspent(&self, status: &ScriptHashStatus) -> Vec<UnspentEntry> {
        status.get_unspent()
    }

    pub(crate) fn sync(&mut self, daemon: &Daemon, exit_flag: &ExitFlag) -> Result<bool> {
        exit_flag.poll()?;
        let stats = self.index.sync(1000)?;
        // keep the blocks that are not indexed yet from being pruned
        let next_height = self.next_height();
        if self.prune_lock_height != Some(next_height) {
            daemon.update_prune_lock(next_height)?;
            self.prune_lock_height = Some(next_height);
        }
        let done = stats.indexed_blocks == 0;
        if done && !self.ignore_mempool {
            self.mempool.sync(daemon, exit_flag);
            // TODO: double check tip - and retry on diff
        }
        Ok(done)
    }

    pub(crate) fn status(&self) -> Result<()> {
        Ok(())
    }

    pub(crate) fn update_scripthash_status(
        &self,
        daemon: &Daemon,
        status: &mut ScriptHashStatus,
    ) -> Result<bool> {
        let prev_statushash = status.statushash();
        status.sync(&self.index, &self.mempool, |location| {
            self.get_tx_bytes(daemon, location)
        })?;
        Ok(prev_statushash != status.statushash())
    }

    pub(crate) fn get_balance(&self, status: &ScriptHashStatus) -> Balance {
        status.get_balance()
    }

    pub(crate) fn lookup_transaction(
        &self,
        daemon: &Daemon,
        txid: Txid,
    ) -> Result<Option<(BlockHash, Box<[u8]>)>> {
        // Note: there are two blocks with coinbase transactions having same txid (see BIP-30)
        for loc in self.index.locations_by_txid(&txid)? {
            let tx_bytes = self.get_tx_bytes(daemon, &loc)?;
            if txid == compute_txid(&tx_bytes)? {
                return Ok(Some((loc.block_hash(), tx_bytes.into_boxed_slice())));
            }
        }
        Ok(None)
    }

    /// Get a confirmed transaction's bytes: from the tx cache if it is there, otherwise from
    /// bitcoind (and then store it in the tx cache). On a pruned node, if the data of its block
    /// is not available anymore, fetch the block from a peer and retry.
    fn get_tx_bytes(&self, daemon: &Daemon, location: &Location) -> Result<Vec<u8>> {
        let key = TxKey::new(location.block_hash(), location.block_offset());
        if let Some(tx_cache) = &self.tx_cache {
            match tx_cache.get(&key) {
                Ok(Some(tx_bytes)) => return Ok(tx_bytes),
                Ok(None) => (),
                Err(err) => warn!("failed to read from tx cache: {:#}", err),
            }
        }
        let tx_bytes = match self.index.get_tx_bytes(location) {
            Err(err) if err.is_not_found() && daemon.is_pruned() => {
                debug!("block {} not available: {}", location.block_hash(), err);
                daemon.fetch_pruned_block(location.block_hash())?;
                self.index.get_tx_bytes(location)?
            }
            res => res?,
        };
        self.cache_tx(key, location, &tx_bytes);
        Ok(tx_bytes)
    }

    fn cache_tx(&self, key: TxKey, location: &Location, tx_bytes: &[u8]) {
        let Some(tx_cache) = &self.tx_cache else {
            return;
        };
        let tip_height = self.index.headers().tip_height().unwrap_or(0);
        let confirmations = (tip_height + 1).saturating_sub(location.block_height());
        if confirmations < TX_CACHE_MIN_CONFIRMATIONS {
            return;
        }
        if let Err(err) = tx_cache.put(key, tx_bytes) {
            warn!("failed to write to tx cache: {:#}", err);
        }
    }
}

fn compute_txid(tx_bytes: &[u8]) -> Result<Txid> {
    let mut visit = EmptyVisitor {};
    let res = bsl::Transaction::visit(tx_bytes, &mut visit)
        .map_err(|err| anyhow!("invalid transaction: {:?}", err))?;
    ensure!(res.remaining().is_empty(), "non-empty remaining bytes");
    Ok(Txid::from_raw_hash(res.parsed().txid()))
}
