use thiserror::Error;

/// A byte range `(start, end)` within the source file.
pub type Span = (usize, usize);

/// A non-fatal issue detected during parsing.
#[derive(Debug, Clone)]
pub struct ValidationWarning {
    pub offset: usize,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Errors that can occur when parsing or writing a `.DS_Store` file.
#[derive(Debug, Error)]
pub enum DSError {
    #[error("file too small to be a .DS_Store (must be at least 36 bytes)")]
    TooShort,

    #[error("table of contents missing 'DSDB' key")]
    TocMissingDsdb { span: Span },

    #[error("block id {block_id} out of range (offsets len {len})")]
    BlockIdOutOfRange { block_id: usize, len: usize },

    #[error("unexpected end of input while parsing (file may be truncated)")]
    Eof,

    #[error("records need {needed} bytes but a single B-tree page holds {page_size}")]
    RecordsTooLarge { needed: usize, page_size: usize },

    #[error("record count {count} exceeds u32::MAX")]
    RecordCountTooLarge {
        count: usize,
        #[source]
        source: std::num::TryFromIntError,
    },

    #[error("integer overflow while computing writer file length")]
    FileLengthOverflow,

    #[error("integer overflow while placing block in file")]
    BlockPlacementOverflow,

    #[error("integer overflow while computing buddy allocation end")]
    BuddyAllocationEndOverflow,

    #[error("integer overflow while converting buddy offset to file index")]
    BuddyOffsetToFileIndexOverflow,

    #[error("integer overflow while computing encoded address range")]
    EncodedAddressRangeOverflow,

    #[error("integer overflow while splitting buddy block")]
    BuddySplitOverflow,

    #[error("invalid buddy block size {size}; expected a non-zero power of two")]
    InvalidBlockSize { size: u32 },

    #[error("buddy allocator exhausted while searching for bucket {requested_bucket}")]
    AllocatorExhausted { requested_bucket: u32 },

    #[error("bad magic bytes in header")]
    BadMagic,

    #[error("allocator offset mismatch: first {first:#x} != second {second:#x}")]
    AllocatorOffsetMismatch { first: u32, second: u32 },

    #[error("binary read/write error")]
    BinrwError(binrw::Error),
}
