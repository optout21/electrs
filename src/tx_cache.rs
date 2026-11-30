//! Persistent cache for confirmed transactions.
//!
//! Transactions read from bitcoind are kept here, in a separate RocksDB database, so they stay
//! available without bitcoind. This is mostly useful on a pruned node: a transaction whose block
//! has been pruned is only available after fetching the block again from a peer, and the fetched
//! block is pruned again later.
//!
//! The cache is capped in size; when it is full, the oldest added transactions are evicted
//! (first in, first out). Reading from the cache doesn't write anything, so the order is only
//! updated when a transaction is added. The order is persisted, so it survives restarts.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use rust_rocksdb as rocksdb;

use crate::bitcoin::{hashes::Hash, BlockHash};

/// key -> transaction bytes
const TX_CF: &str = "tx";
/// key -> insertion sequence number (u64, big-endian) || transaction size (u32, big-endian)
const USAGE_CF: &str = "usage";

/// Identifies a confirmed transaction: block hash || byte offset within the block (big-endian).
/// Since it contains the block hash, an entry of a stale block is never matched after a reorg.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct TxKey([u8; 36]);

impl TxKey {
    pub(crate) fn new(blockhash: BlockHash, block_offset: u32) -> Self {
        let mut key = [0u8; 36];
        key[..32].copy_from_slice(blockhash.as_byte_array());
        key[32..].copy_from_slice(&block_offset.to_be_bytes());
        Self(key)
    }
}

fn encode_usage(seq: u64, size: usize) -> [u8; 12] {
    let mut value = [0u8; 12];
    value[..8].copy_from_slice(&seq.to_be_bytes());
    value[8..].copy_from_slice(&(size as u32).to_be_bytes());
    value
}

fn decode_usage(value: &[u8]) -> Option<(u64, usize)> {
    let seq = u64::from_be_bytes(value.get(..8)?.try_into().ok()?);
    let size = u32::from_be_bytes(value.get(8..12)?.try_into().ok()?);
    Some((seq, size as usize))
}

struct Entry {
    seq: u64,
    size: usize,
}

/// In-memory bookkeeping of the cached entries, for the size cap and the eviction order.
#[derive(Default)]
struct State {
    entries: HashMap<TxKey, Entry>,
    by_seq: BTreeMap<u64, TxKey>, // oldest added first
    total_size: usize,
    next_seq: u64,
    /// Whether the "cache is full" warning has been logged (once per run)
    full_warned: bool,
}

impl State {
    fn insert(&mut self, key: TxKey, seq: u64, size: usize) {
        if let Some(old) = self.entries.insert(key, Entry { seq, size }) {
            self.by_seq.remove(&old.seq);
            self.total_size -= old.size;
        }
        self.by_seq.insert(seq, key);
        self.total_size += size;
        self.next_seq = self.next_seq.max(seq + 1);
    }

    /// Remove the oldest added entry.
    fn pop_oldest(&mut self) -> Option<TxKey> {
        let (_seq, key) = self.by_seq.pop_first()?;
        let entry = self.entries.remove(&key).expect("missing cache entry");
        self.total_size -= entry.size;
        Some(key)
    }
}

pub(crate) struct TxCache {
    db: rocksdb::DB,
    max_size: usize,
    state: Mutex<State>,
}

impl TxCache {
    /// Open (or create) the cache at `path`, holding at most `max_size` bytes of transactions.
    pub(crate) fn open(path: &Path, max_size: usize) -> Result<Self> {
        std::fs::create_dir_all(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_compression_type(rocksdb::DBCompressionType::Zstd);
        // RocksDB writes a new LOG file on each start; for a small cache, they would take more
        // space than the data
        opts.set_keep_log_file_num(2);
        // Pass the options to each column family too (`DB::open_cf` would use the defaults for
        // them, without compression)
        let cfs = [TX_CF, USAGE_CF]
            .into_iter()
            .map(|name| rocksdb::ColumnFamilyDescriptor::new(name, opts.clone()));
        let db = rocksdb::DB::open_cf_descriptors(&opts, path, cfs)
            .with_context(|| format!("failed to open tx cache at {}", path.display()))?;

        let mut state = State::default();
        for item in db.iterator_cf(cf(&db, USAGE_CF), rocksdb::IteratorMode::Start) {
            let (key, value) = item.context("failed to load tx cache")?;
            match (<[u8; 36]>::try_from(&*key), decode_usage(&value)) {
                (Ok(key), Some((seq, size))) => state.insert(TxKey(key), seq, size),
                _ => warn!("ignoring invalid tx cache entry"),
            }
        }
        let cache = Self {
            db,
            max_size,
            state: Mutex::new(state),
        };
        {
            // The size limit may have been lowered since the last run
            let mut state = cache.state.lock().unwrap();
            let mut batch = rocksdb::WriteBatch::default();
            cache.evict(&mut state, &mut batch);
            cache
                .db
                .write(batch)
                .context("failed to evict from tx cache")?;
            info!(
                "tx cache: {} transactions, {:.3} MB (max {:.3} MB)",
                state.entries.len(),
                state.total_size as f64 / 1e6,
                max_size as f64 / 1e6
            );
        }
        Ok(cache)
    }

    /// Get a cached transaction (read-only: doesn't change the eviction order).
    pub(crate) fn get(&self, key: &TxKey) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get_cf(cf(&self.db, TX_CF), key.0)?)
    }

    /// Store a transaction, evicting the oldest added ones if the cache is full.
    pub(crate) fn put(&self, key: TxKey, tx_bytes: &[u8]) -> Result<()> {
        let size = tx_bytes.len();
        if size > self.max_size {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap();
        if state.entries.contains_key(&key) {
            return Ok(()); // stored concurrently
        }
        let seq = state.next_seq;
        state.insert(key, seq, size);
        let mut batch = rocksdb::WriteBatch::default();
        batch.put_cf(cf(&self.db, TX_CF), key.0, tx_bytes);
        batch.put_cf(cf(&self.db, USAGE_CF), key.0, encode_usage(seq, size));
        self.evict(&mut state, &mut batch);
        self.db.write(batch)?;
        Ok(())
    }

    fn evict(&self, state: &mut State, batch: &mut rocksdb::WriteBatch) {
        let mut evicted = 0;
        while state.total_size > self.max_size {
            let key = state.pop_oldest().expect("non-empty cache");
            batch.delete_cf(cf(&self.db, TX_CF), key.0);
            batch.delete_cf(cf(&self.db, USAGE_CF), key.0);
            evicted += 1;
        }
        if evicted > 0 {
            debug!("evicted {} transactions from tx cache", evicted);
            if !state.full_warned {
                warn!(
                    "tx cache is full ({:.3} MB), evicting the oldest transactions \
                    (consider increasing --tx-cache-size-mb)",
                    self.max_size as f64 / 1e6
                );
                state.full_warned = true;
            }
        }
    }
}

fn cf<'a>(db: &'a rocksdb::DB, name: &str) -> &'a rocksdb::ColumnFamily {
    db.cf_handle(name)
        .unwrap_or_else(|| panic!("missing CF: {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u32) -> TxKey {
        TxKey::new(BlockHash::all_zeros(), n)
    }

    #[test]
    fn test_fifo_eviction_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        {
            let cache = TxCache::open(dir.path(), 30).unwrap();
            cache.put(key(1), &[1; 10]).unwrap();
            cache.put(key(2), &[2; 10]).unwrap();
            cache.put(key(3), &[3; 10]).unwrap();
            // reading doesn't change the order: 1 is still the oldest added
            assert_eq!(cache.get(&key(1)).unwrap(), Some(vec![1; 10]));
            cache.put(key(4), &[4; 10]).unwrap();
            assert_eq!(cache.get(&key(1)).unwrap(), None);
            assert_eq!(cache.get(&key(2)).unwrap(), Some(vec![2; 10]));
            // too large to be cached
            cache.put(key(5), &[5; 31]).unwrap();
            assert_eq!(cache.get(&key(5)).unwrap(), None);
        }
        {
            // insertion order is persisted: 2 < 3 < 4 (newest), lowered limit evicts 2 and 3
            let cache = TxCache::open(dir.path(), 10).unwrap();
            assert_eq!(cache.get(&key(2)).unwrap(), None);
            assert_eq!(cache.get(&key(3)).unwrap(), None);
            assert_eq!(cache.get(&key(4)).unwrap(), Some(vec![4; 10]));
        }
    }
}
