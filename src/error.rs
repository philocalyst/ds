use thiserror::Error;

/// A byte range within the source file where an error was detected.
pub type Span = (usize, usize);

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone)]
pub struct ValidationWarning {
    pub offset: usize,
    pub message: String,
    pub suggestion: Option<String>,
}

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

    #[error("{what} count {count} exceeds u32::MAX")]
    CountTooLarge { what: &'static str, count: usize },

    #[error("integer overflow while computing {context}")]
    IntegerOverflow { context: &'static str },

    #[error("invalid buddy block size {size}; expected a non-zero power of two")]
    InvalidBlockSize { size: u32 },

    #[error("buddy allocator exhausted while searching for bucket {requested_bucket}")]
    AllocatorExhausted { requested_bucket: u32 },

    #[error("bad magic bytes in header")]
    BadMagic,

    #[error("invalid data type tag: {tag}")]
    UnknownDataType { tag: String },

    #[error("UTF-16BE decode error")]
    Utf16Decode,

    #[error("binary structure assertion failed: {message}")]
    AssertFail { message: String },
}



