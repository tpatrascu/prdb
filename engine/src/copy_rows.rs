//! `CPY1` binary row payload format for the `COPY ... FROM BINARY` SQL
//! statement.
//!
//! The cell encoding is intentionally identical to the one
//! [`crate::executor_ipc::StageInsertRequest`] already uses for a single row
//! (mutation cell tag + scalar value record): COPY rows are staged through
//! the exact same `stage_insert` pipeline as INSERT rows once decoded, so
//! there is no reason for a second tag/scalar encoding to exist.
use crate::executor_ipc::{
    ExecutorRequestError, decode_mutation_cell_tag, decode_scalar_value_record,
    encode_scalar_value_into,
};
use crate::query_abi as generated;
use crate::transaction::InsertInput;
use crate::tuple::{ColumnSchema, ScalarType};

pub const COPY_ROWS_MAGIC: &[u8; 4] = b"CPY1";
const FORMAT_VERSION: u16 = 1;
/// Ceiling on one uploaded `copy_rows` payload (one client-issued `COPY`
/// invocation), enforced again at admission in `supervisor.rs`.
pub const COPY_ROWS_MAX_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_COLUMNS: usize = crate::tuple::MAX_COLUMNS;
const HEADER_LEN: usize = 8;
const ROW_LENGTH_PREFIX_BYTES: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyRowsError {
    InvalidPayload,
    TooLarge,
    ColumnShapeMismatch,
}

impl std::fmt::Display for CopyRowsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid copy_rows payload: {self:?}")
    }
}

impl std::error::Error for CopyRowsError {}

impl From<ExecutorRequestError> for CopyRowsError {
    fn from(_: ExecutorRequestError) -> Self {
        CopyRowsError::InvalidPayload
    }
}

/// Rough per-cell *wire record* byte estimate (mutation-cell tag + scalar
/// value record header + payload) used only to pre-size the output buffer
/// (see `encode_copy_rows_payload`) and avoid repeated reallocation while
/// encoding a large chunk; it does not need to be exact, only in the right
/// order of magnitude. Variable-length types get a conservative flat guess
/// since their real length isn't known until encoding.
fn estimated_cell_record_bytes(scalar_type: &ScalarType) -> usize {
    const FIXED_OVERHEAD: usize = 1 + 5; // mutation cell tag + scalar value record header
    FIXED_OVERHEAD
        + match scalar_type {
            ScalarType::Boolean => 1,
            ScalarType::SmallInt => 2,
            ScalarType::Integer => 4,
            ScalarType::BigInt | ScalarType::Date | ScalarType::TimestampTz => 8,
            ScalarType::Decimal { .. } => 16,
            ScalarType::Uuid => 16,
            ScalarType::Text | ScalarType::Varchar { .. } | ScalarType::Bytea => 24,
        }
}

fn scalar_type_code(scalar_type: &ScalarType) -> u8 {
    match scalar_type {
        ScalarType::Boolean => 1,
        ScalarType::SmallInt => 2,
        ScalarType::Integer => 3,
        ScalarType::BigInt => 4,
        ScalarType::Decimal { .. } => 5,
        ScalarType::Text => 6,
        ScalarType::Varchar { .. } => 7,
        ScalarType::Bytea => 8,
        ScalarType::Uuid => 9,
        ScalarType::Date => 10,
        ScalarType::TimestampTz => 11,
    }
}

/// Encode a sequence of rows (each already shaped to `columns`) into one
/// `CPY1` payload. The per-column type tags are a cheap shape guard only —
/// every row still goes through full NOT NULL/CHECK/grant/RLS validation
/// when staged downstream; nothing here substitutes for that.
pub fn encode_copy_rows_payload<'a>(
    columns: &[ColumnSchema],
    rows: impl Iterator<Item = &'a [InsertInput]>,
) -> Result<Vec<u8>, CopyRowsError> {
    if columns.is_empty() || columns.len() > MAX_COLUMNS {
        return Err(CopyRowsError::InvalidPayload);
    }
    let column_count = u16::try_from(columns.len()).map_err(|_| CopyRowsError::InvalidPayload)?;
    // Lower-bound row count (exact for the slice-backed iterators every
    // caller passes) times a per-row byte estimate, so the buffer doesn't
    // have to reallocate+copy itself repeatedly while growing to its final
    // (often multi-megabyte) size. An inexact estimate is fine; `Vec` still
    // grows correctly if it undershoots.
    let row_count_hint = rows.size_hint().0;
    let row_byte_estimate: usize = columns
        .iter()
        .map(|column| estimated_cell_record_bytes(&column.scalar_type))
        .sum::<usize>()
        + ROW_LENGTH_PREFIX_BYTES;
    let mut payload = Vec::with_capacity(
        HEADER_LEN + columns.len() + row_count_hint.saturating_mul(row_byte_estimate),
    );
    payload.extend_from_slice(COPY_ROWS_MAGIC);
    payload.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    payload.extend_from_slice(&column_count.to_be_bytes());
    for column in columns {
        payload.push(scalar_type_code(&column.scalar_type));
    }
    for row in rows {
        if row.len() != columns.len() {
            return Err(CopyRowsError::ColumnShapeMismatch);
        }
        let row_start = payload.len();
        payload.extend_from_slice(&[0u8; ROW_LENGTH_PREFIX_BYTES]);
        for value in row {
            match value {
                InsertInput::Default => {
                    payload.extend_from_slice(&generated::encode_mutation_cell_tag_record(2))
                }
                InsertInput::Value(None) => {
                    payload.extend_from_slice(&generated::encode_mutation_cell_tag_record(1))
                }
                InsertInput::Value(Some(value)) => {
                    payload.extend_from_slice(&generated::encode_mutation_cell_tag_record(0));
                    encode_scalar_value_into(&mut payload, value)?;
                }
            }
        }
        let row_len = u32::try_from(payload.len() - row_start - ROW_LENGTH_PREFIX_BYTES)
            .map_err(|_| CopyRowsError::InvalidPayload)?;
        payload[row_start..row_start + ROW_LENGTH_PREFIX_BYTES]
            .copy_from_slice(&row_len.to_be_bytes());
        if payload.len() > COPY_ROWS_MAX_PAYLOAD_BYTES {
            return Err(CopyRowsError::TooLarge);
        }
    }
    Ok(payload)
}

/// A decoded `CPY1` header, with rows left undecoded for streaming/chunked
/// consumption via [`CopyRowsPayload::rows`].
#[derive(Debug)]
pub struct CopyRowsPayload<'a> {
    bytes: &'a [u8],
    column_types: Vec<u8>,
    rows_start: usize,
}

impl<'a> CopyRowsPayload<'a> {
    pub fn column_count(&self) -> usize {
        self.column_types.len()
    }

    pub fn column_types(&self) -> &[u8] {
        &self.column_types
    }

    pub fn rows(&self) -> CopyRowsIter<'a> {
        CopyRowsIter {
            bytes: self.bytes,
            offset: self.rows_start,
            column_count: self.column_types.len(),
        }
    }
}

pub struct CopyRowsIter<'a> {
    bytes: &'a [u8],
    offset: usize,
    column_count: usize,
}

impl<'a> CopyRowsIter<'a> {
    fn decode_one(&mut self) -> Result<Vec<InsertInput>, CopyRowsError> {
        let length_bytes = self
            .bytes
            .get(self.offset..self.offset + ROW_LENGTH_PREFIX_BYTES)
            .ok_or(CopyRowsError::InvalidPayload)?;
        let row_len = u32::from_be_bytes(length_bytes.try_into().unwrap()) as usize;
        let row_start = self.offset + ROW_LENGTH_PREFIX_BYTES;
        let row_end = row_start
            .checked_add(row_len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(CopyRowsError::InvalidPayload)?;
        let mut offset = row_start;
        let mut values = Vec::with_capacity(self.column_count);
        for _ in 0..self.column_count {
            let tag = decode_mutation_cell_tag(self.bytes, &mut offset)?;
            match tag {
                2 => values.push(InsertInput::Default),
                1 => values.push(InsertInput::Value(None)),
                0 => values.push(InsertInput::Value(Some(decode_scalar_value_record(
                    self.bytes,
                    &mut offset,
                )?))),
                _ => return Err(CopyRowsError::InvalidPayload),
            }
        }
        if offset != row_end {
            return Err(CopyRowsError::InvalidPayload);
        }
        self.offset = row_end;
        Ok(values)
    }
}

impl<'a> Iterator for CopyRowsIter<'a> {
    type Item = Result<Vec<InsertInput>, CopyRowsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == self.bytes.len() {
            return None;
        }
        Some(self.decode_one())
    }
}

pub fn decode_copy_rows_payload(bytes: &[u8]) -> Result<CopyRowsPayload<'_>, CopyRowsError> {
    if bytes.len() > COPY_ROWS_MAX_PAYLOAD_BYTES {
        return Err(CopyRowsError::TooLarge);
    }
    if bytes.len() < HEADER_LEN || bytes[0..4] != *COPY_ROWS_MAGIC {
        return Err(CopyRowsError::InvalidPayload);
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(CopyRowsError::InvalidPayload);
    }
    let column_count = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
    if column_count == 0 || column_count > MAX_COLUMNS {
        return Err(CopyRowsError::InvalidPayload);
    }
    let rows_start = HEADER_LEN + column_count;
    let column_types = bytes
        .get(HEADER_LEN..rows_start)
        .ok_or(CopyRowsError::InvalidPayload)?
        .to_vec();
    Ok(CopyRowsPayload {
        bytes,
        column_types,
        rows_start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuple::ScalarValue;

    fn columns() -> Vec<ColumnSchema> {
        vec![
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Text,
                nullable: true,
            },
        ]
    }

    #[test]
    fn round_trips_mixed_cells() {
        let columns = columns();
        let rows: Vec<Vec<InsertInput>> = vec![
            vec![
                InsertInput::Value(Some(ScalarValue::BigInt(1))),
                InsertInput::Value(Some(ScalarValue::Text("alpha".to_owned()))),
            ],
            vec![
                InsertInput::Value(Some(ScalarValue::BigInt(2))),
                InsertInput::Value(None),
            ],
            vec![
                InsertInput::Value(Some(ScalarValue::BigInt(3))),
                InsertInput::Default,
            ],
        ];
        let row_refs: Vec<&[InsertInput]> = rows.iter().map(Vec::as_slice).collect();
        let payload = encode_copy_rows_payload(&columns, row_refs.into_iter()).unwrap();

        let decoded = decode_copy_rows_payload(&payload).unwrap();
        assert_eq!(decoded.column_count(), 2);
        assert_eq!(decoded.column_types(), &[4u8, 6u8]);
        let decoded_rows: Vec<Vec<InsertInput>> = decoded.rows().collect::<Result<_, _>>().unwrap();
        assert_eq!(decoded_rows, rows);
    }

    #[test]
    fn rejects_shape_mismatch() {
        let columns = columns();
        let bad_row = vec![InsertInput::Value(Some(ScalarValue::BigInt(1)))];
        let rows: Vec<&[InsertInput]> = vec![&bad_row];
        assert_eq!(
            encode_copy_rows_payload(&columns, rows.into_iter()),
            Err(CopyRowsError::ColumnShapeMismatch)
        );
    }

    #[test]
    fn rejects_corrupted_payload() {
        let columns = columns();
        let rows: Vec<Vec<InsertInput>> = vec![vec![
            InsertInput::Value(Some(ScalarValue::BigInt(1))),
            InsertInput::Value(None),
        ]];
        let row_refs: Vec<&[InsertInput]> = rows.iter().map(Vec::as_slice).collect();
        let mut payload = encode_copy_rows_payload(&columns, row_refs.into_iter()).unwrap();
        payload.truncate(payload.len() - 1);
        let decoded = decode_copy_rows_payload(&payload).unwrap();
        assert!(decoded.rows().collect::<Result<Vec<_>, _>>().is_err());

        assert_eq!(
            decode_copy_rows_payload(b"XXXX").unwrap_err(),
            CopyRowsError::InvalidPayload
        );
    }
}
