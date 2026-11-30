use super::*;
use crate::index_key::{DerivedIndexKey, derive_index_key, encode_sql_tuple};
use crate::index_locator::IndexLocator;
use crate::row_record::RowRecord;
use crate::schema::{INDEX_NAMES, INDEXES, RELATION_NAMES, ROW_INDEXES, ROWS};
use crate::tuple::decode_tuple;
use redb::{ReadTransaction, ReadableTable};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;

/// Worker count for the point-lookup-heavy passes in [`validate_indexes`].
/// Each pass is dominated by random-access reads against other tables
/// (mmap'd redb B-trees) rather than CPU work, so this deliberately exceeds
/// the physical core count: a worker blocked on a page fault for one lookup
/// doesn't stop others from making progress. Measured on a validation of
/// 6.6M rows/index entries: 1x core count roughly halved the wall time
/// versus a single thread, 4x core count improved on that by only another
/// ~15-20% -- so this scales with the machine instead of hardcoding a
/// thread count that would be wasteful on small instances and limiting on
/// large ones, but stops well short of the 4x point of diminishing returns.
fn validation_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get() * 2)
        .unwrap_or(8)
}

/// Runs `check` once per item yielded by `produce`, fanning out across
/// [`validation_worker_threads`] worker threads and short-circuiting on the
/// first error from either side. `produce` runs on the calling thread (kept
/// to cheap, already-resident key/value parsing -- no further table
/// lookups); `check` runs on worker threads and may perform the expensive
/// point lookups, since reading a pinned [`ReadTransaction`] concurrently
/// from multiple threads is safe. Returns the total count of items `check`
/// accepted.
fn parallel_validate<T, I, F>(produce: I, check: F) -> Result<usize, StartupError>
where
    T: Send,
    I: Iterator<Item = Result<T, StartupError>>,
    F: Fn(T) -> Result<(), StartupError> + Sync,
{
    let worker_threads = validation_worker_threads();
    let (sender, receiver) = mpsc::sync_channel::<T>(worker_threads * 64);
    let receiver = Mutex::new(receiver);
    let stop = AtomicBool::new(false);
    let first_error: Mutex<Option<StartupError>> = Mutex::new(None);
    let record_error = |error: StartupError| {
        let mut slot = first_error.lock().unwrap();
        if slot.is_none() {
            *slot = Some(error);
        }
        stop.store(true, Ordering::Relaxed);
    };
    let counts = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..worker_threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut count = 0usize;
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let item = receiver.lock().unwrap().recv();
                        let Ok(item) = item else { break };
                        match check(item) {
                            Ok(()) => count += 1,
                            Err(error) => {
                                record_error(error);
                                break;
                            }
                        }
                    }
                    count
                })
            })
            .collect();
        for item in produce {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match item {
                Ok(item) => {
                    if sender.send(item).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    record_error(error);
                    break;
                }
            }
        }
        drop(sender);
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<usize>>()
    });
    if let Some(error) = first_error.into_inner().unwrap() {
        return Err(error);
    }
    counts.into_iter().try_fold(0usize, |total, count| {
        total.checked_add(count).ok_or(StartupError::CountOverflow)
    })
}

pub(super) fn validate_name_domains(read: &ReadTransaction) -> Result<(), StartupError> {
    let relation_names = read.open_table(RELATION_NAMES).map_err(storage_error)?;
    let index_names = read.open_table(INDEX_NAMES).map_err(storage_error)?;
    for entry in index_names.iter().map_err(storage_error)? {
        let (key, _) = entry.map_err(storage_error)?;
        if relation_names
            .get(key.value())
            .map_err(storage_error)?
            .is_some()
        {
            return Err(StartupError::InvalidCatalog);
        }
    }
    Ok(())
}

pub(super) fn validate_rows(
    read: &ReadTransaction,
    commit_sequence: u64,
    table_schemas: &PersistedTableSchemas,
) -> Result<usize, StartupError> {
    let table = read.open_table(ROWS).map_err(storage_error)?;
    let mut count = 0usize;
    for entry in table.iter().map_err(storage_error)? {
        let (key, value) = entry.map_err(storage_error)?;
        let key = key.value();
        if key.len() != 32 || key[..16] == [0; 16] {
            return Err(StartupError::InvalidRow);
        }
        let record = RowRecord::decode(value.value()).map_err(|_| StartupError::InvalidRow)?;
        if record.row_version > commit_sequence {
            return Err(StartupError::SequenceAhead);
        }
        let table_id: [u8; 16] = key[..16].try_into().map_err(|_| StartupError::InvalidRow)?;
        let schema = table_schemas
            .get(&table_id)
            .ok_or(StartupError::InvalidRow)?;
        decode_tuple(&schema.columns, schema.schema_version, &record.payload)
            .map_err(|_| StartupError::InvalidRow)?;
        count = count.checked_add(1).ok_or(StartupError::CountOverflow)?;
    }
    Ok(count)
}

pub(super) fn validate_foreign_key_rows(
    read: &ReadTransaction,
    foreign_keys: &[PersistedForeignKey],
    table_schemas: &PersistedTableSchemas,
) -> Result<(), StartupError> {
    let rows = read.open_table(ROWS).map_err(storage_error)?;
    let indexes = read.open_table(INDEXES).map_err(storage_error)?;
    let mut row_visits = 0usize;
    for foreign_key in foreign_keys {
        let source_schema = table_schemas
            .get(&foreign_key.source_table_id)
            .ok_or(StartupError::InvalidCatalog)?;
        let mut start = [0; 32];
        start[..16].copy_from_slice(&foreign_key.source_table_id);
        let mut end = [u8::MAX; 32];
        end[..16].copy_from_slice(&foreign_key.source_table_id);
        for entry in rows
            .range(start.as_slice()..=end.as_slice())
            .map_err(storage_error)?
        {
            let (key, value) = entry.map_err(storage_error)?;
            if key.value().len() != 32 || key.value()[..16] != foreign_key.source_table_id {
                return Err(StartupError::InvalidRow);
            }
            row_visits = row_visits
                .checked_add(1)
                .ok_or(StartupError::ForeignKeyValidationLimitExceeded)?;
            if row_visits > MAX_FOREIGN_KEY_ROW_VISITS_PER_STARTUP {
                return Err(StartupError::ForeignKeyValidationLimitExceeded);
            }
            let row = RowRecord::decode(value.value()).map_err(|_| StartupError::InvalidRow)?;
            let tuple = decode_tuple(
                &source_schema.columns,
                source_schema.schema_version,
                &row.payload,
            )
            .map_err(|_| StartupError::InvalidRow)?;
            let projected = foreign_key
                .source_ordinals
                .iter()
                .map(|ordinal| {
                    tuple
                        .values
                        .get(*ordinal)
                        .cloned()
                        .ok_or(StartupError::InvalidCatalog)
                })
                .collect::<Result<Vec<_>, _>>()?;
            if projected.iter().any(Option::is_none) {
                continue;
            }
            let encoded_tuple = encode_sql_tuple(&foreign_key.comparison_columns, &projected)
                .map_err(|_| StartupError::InvalidRow)?;
            let mut index_prefix = Vec::with_capacity(16 + encoded_tuple.len());
            index_prefix.extend_from_slice(&foreign_key.target_index_id);
            index_prefix.extend_from_slice(&encoded_tuple);
            let mut matching = indexes
                .range(index_prefix.as_slice()..)
                .map_err(storage_error)?;
            let Some(entry) = matching.next() else {
                return Err(StartupError::InvalidForeignKey);
            };
            let (candidate, _) = entry.map_err(storage_error)?;
            if !candidate.value().starts_with(&index_prefix) {
                return Err(StartupError::InvalidForeignKey);
            }
        }
    }
    Ok(())
}

struct IndexEntryItem {
    key: Vec<u8>,
    index_id: [u8; 16],
    table_id: [u8; 16],
    locator: IndexLocator,
}

struct RowIndexItem {
    row_key: [u8; 32],
    row_version: u64,
    payload: Vec<u8>,
    index_id: [u8; 16],
}

struct ReverseEntryItem {
    key: Vec<u8>,
}

/// Validates the three-way bijection between `INDEXES`, each row's expected
/// index entries, and `ROW_INDEXES` (see the per-pass comments below). Each
/// pass's point lookups against the other tables are independent per item,
/// so they run via [`parallel_validate`] rather than a plain loop -- this is
/// the dominant cost of startup validation for any table with more than a
/// few hundred thousand rows, since each lookup is a random-access read
/// against a (likely far larger than cache) mmap'd B-tree.
pub(super) fn validate_indexes(
    read: &ReadTransaction,
    commit_sequence: u64,
    index_definitions: &IndexDefinitions,
    index_columns: &IndexColumns,
    unique_index_ids: &UniqueIndexIds,
    table_schemas: &PersistedTableSchemas,
) -> Result<usize, StartupError> {
    let indexes = read.open_table(INDEXES).map_err(storage_error)?;
    let rows = read.open_table(ROWS).map_err(storage_error)?;
    let reverse = read.open_table(ROW_INDEXES).map_err(storage_error)?;
    let mut indexes_by_table = HashMap::<[u8; 16], Vec<[u8; 16]>>::new();
    for (index_id, table_id) in index_definitions {
        indexes_by_table
            .entry(*table_id)
            .or_default()
            .push(*index_id);
    }

    // Pass 1: every entry in INDEXES has a matching ROW (same version) and
    // an existing, empty ROW_INDEXES marker.
    let count = parallel_validate(
        indexes.iter().map_err(storage_error)?.map(|entry| {
            let (key, value) = entry.map_err(storage_error)?;
            let key = key.value();
            if key.len() < 33 {
                return Err(StartupError::InvalidIndex);
            }
            let index_id: [u8; 16] = key[..16]
                .try_into()
                .map_err(|_| StartupError::InvalidIndex)?;
            let table_id = *index_definitions
                .get(&index_id)
                .ok_or(StartupError::InvalidIndex)?;
            let locator = IndexLocator::decode_for_key(key, value.value())
                .map_err(|_| StartupError::InvalidIndex)?;
            if locator.row_version > commit_sequence {
                return Err(StartupError::SequenceAhead);
            }
            Ok(IndexEntryItem {
                key: key.to_vec(),
                index_id,
                table_id,
                locator,
            })
        }),
        |item| {
            let mut row_key = [0; 32];
            row_key[..16].copy_from_slice(&item.table_id);
            row_key[16..].copy_from_slice(&item.locator.row_id);
            let row = rows
                .get(&row_key[..])
                .map_err(storage_error)?
                .ok_or(StartupError::InvalidIndex)?;
            let row = RowRecord::decode(row.value()).map_err(|_| StartupError::InvalidIndex)?;
            let expected_key = derive_persisted_index_key(
                item.index_id,
                item.locator.row_id,
                item.table_id,
                &row.payload,
                index_columns,
                table_schemas,
            )?;
            if item.locator.row_version != row.row_version || expected_key.key != item.key {
                return Err(StartupError::InvalidIndex);
            }
            let mut reverse_key = row_key.to_vec();
            reverse_key.extend_from_slice(&item.key[..item.key.len() - 16]);
            let reverse_value = reverse.get(&reverse_key[..]).map_err(storage_error)?;
            if reverse_value.is_none_or(|value| !value.value().is_empty()) {
                return Err(StartupError::InvalidIndex);
            }
            Ok(())
        },
    )?;

    // Pass 2: every row has its expected INDEXES entry (completeness in the
    // other direction from pass 1, which can't detect an entry that's
    // simply missing) and, for unique indexes, no duplicate non-null keys.
    // No separate ROW_INDEXES check here: pass 1 already iterated *every*
    // key present in INDEXES -- including whichever one `indexes.get` below
    // finds -- and confirmed each has a matching, empty reverse marker.
    // ROW_INDEXES's own completeness (no orphaned or duplicate entries) is
    // independently covered by pass 3 below.
    let unique_keys: Mutex<HashSet<Vec<u8>>> = Mutex::new(HashSet::new());
    let expected_count = parallel_validate(
        rows.iter().map_err(storage_error)?.flat_map(|entry| {
            let result = (|| {
                let (key, value) = entry.map_err(storage_error)?;
                let row_key: [u8; 32] = key
                    .value()
                    .try_into()
                    .map_err(|_| StartupError::InvalidRow)?;
                let table_id: [u8; 16] = row_key[..16]
                    .try_into()
                    .map_err(|_| StartupError::InvalidRow)?;
                let row =
                    RowRecord::decode(value.value()).map_err(|_| StartupError::InvalidRow)?;
                let index_ids = indexes_by_table.get(&table_id).cloned().unwrap_or_default();
                Ok((row_key, row.row_version, row.payload, index_ids))
            })();
            match result {
                Ok((row_key, row_version, payload, index_ids)) => index_ids
                    .into_iter()
                    .map(|index_id| {
                        Ok(RowIndexItem {
                            row_key,
                            row_version,
                            payload: payload.clone(),
                            index_id,
                        })
                    })
                    .collect::<Vec<_>>(),
                Err(error) => vec![Err(error)],
            }
        }),
        |item| {
            let table_id: [u8; 16] = item.row_key[..16].try_into().unwrap();
            let row_id: [u8; 16] = item.row_key[16..].try_into().unwrap();
            let derived = derive_persisted_index_key(
                item.index_id,
                row_id,
                table_id,
                &item.payload,
                index_columns,
                table_schemas,
            )?;
            if unique_index_ids.contains(&item.index_id) && !derived.has_null {
                let unique_key = derived.key[..derived.key.len() - 16].to_vec();
                if !unique_keys.lock().unwrap().insert(unique_key) {
                    return Err(StartupError::InvalidIndex);
                }
            }
            let index_key = derived.key;
            let locator = indexes
                .get(index_key.as_slice())
                .map_err(storage_error)?
                .ok_or(StartupError::InvalidIndex)?;
            let locator = IndexLocator::decode_for_key(&index_key, locator.value())
                .map_err(|_| StartupError::InvalidIndex)?;
            if locator.row_version != item.row_version || locator.row_id != row_id {
                return Err(StartupError::InvalidIndex);
            }
            Ok(())
        },
    )?;

    // Pass 3: every ROW_INDEXES entry maps back to a real INDEXES entry and
    // ROW -- the direction pass 1 can't check, since it only looks at keys
    // that already exist in INDEXES, not at whether ROW_INDEXES holds any
    // extra or duplicate entries beyond those.
    let reverse_count = parallel_validate(
        reverse.iter().map_err(storage_error)?.map(|entry| {
            let (key, value) = entry.map_err(storage_error)?;
            let key = key.value();
            if key.len() < 49 || !value.value().is_empty() {
                return Err(StartupError::InvalidIndex);
            }
            Ok(ReverseEntryItem { key: key.to_vec() })
        }),
        |item| {
            let key = &item.key;
            let row_key: [u8; 32] = key[..32]
                .try_into()
                .map_err(|_| StartupError::InvalidIndex)?;
            let index_id: [u8; 16] = key[32..48]
                .try_into()
                .map_err(|_| StartupError::InvalidIndex)?;
            if row_key[..16] == [0; 16] {
                return Err(StartupError::InvalidIndex);
            }
            let table_id = index_definitions
                .get(&index_id)
                .ok_or(StartupError::InvalidIndex)?;
            if table_id.as_slice() != &row_key[..16] {
                return Err(StartupError::InvalidIndex);
            }
            let mut index_key = key[32..].to_vec();
            index_key.extend_from_slice(&row_key[16..]);
            let locator = indexes
                .get(&index_key[..])
                .map_err(storage_error)?
                .ok_or(StartupError::InvalidIndex)?;
            let locator = IndexLocator::decode_for_key(&index_key, locator.value())
                .map_err(|_| StartupError::InvalidIndex)?;
            let row = rows
                .get(&row_key[..])
                .map_err(storage_error)?
                .ok_or(StartupError::InvalidIndex)?;
            let row = RowRecord::decode(row.value()).map_err(|_| StartupError::InvalidIndex)?;
            if locator.row_version != row.row_version {
                return Err(StartupError::InvalidIndex);
            }
            Ok(())
        },
    )?;

    if reverse_count != count || expected_count != count {
        return Err(StartupError::InvalidIndex);
    }
    Ok(count)
}

pub(super) fn derive_persisted_index_key(
    index_id: [u8; 16],
    row_id: [u8; 16],
    table_id: [u8; 16],
    payload: &[u8],
    index_columns: &IndexColumns,
    table_schemas: &PersistedTableSchemas,
) -> Result<DerivedIndexKey, StartupError> {
    let schema = table_schemas
        .get(&table_id)
        .ok_or(StartupError::InvalidCatalog)?;
    let index_column_ids = index_columns
        .get(&index_id)
        .ok_or(StartupError::InvalidCatalog)?;
    derive_index_key(
        index_id,
        row_id,
        schema.schema_version,
        &schema.column_ids,
        &schema.columns,
        payload,
        index_column_ids,
    )
    .map_err(|_| StartupError::InvalidIndex)
}
