use miette::{Diagnostic, NamedSource, SourceSpan};
use thiserror::Error;

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone)]
pub struct ValidationWarning {
    pub offset: usize,
    pub message: String,
    pub suggestion: Option<String>,
}

#[derive(Debug, Error, Diagnostic)]
pub enum DSError {
    #[error("file too small to be a .DS_Store")]
    #[diagnostic(help("A .DS_Store must be at least 36 bytes (header)."))]
    TooShort,

    #[error("alignment integer invalid: found {found:#x}, expected 0x00000001")]
    #[diagnostic(help("This does not look like a valid .DS_Store header."))]
    BadAlignment {
        found: u32,
        #[source_code]
        src: NamedSource<String>,
        #[label("found here")]
        span: SourceSpan,
    },

    #[error("magic bytes invalid: found {found:#x}, expected 0x42756431 ('Bud1')")]
    #[diagnostic(help(
        "Are you sure this is a .DS_Store file (and not a different macOS binary like AppleDouble)?"
    ))]
    BadMagic {
        found: u32,
        #[source_code]
        src: NamedSource<String>,
        #[label("found here")]
        span: SourceSpan,
    },

    #[error("allocator offsets mismatch: {first:#x} != {second:#x}")]
    #[diagnostic(help("The file may be truncated or corrupted."))]
    AllocatorOffsetMismatch {
        first: u32,
        second: u32,
        #[source_code]
        src: NamedSource<String>,
        #[label("first here")]
        span_first: SourceSpan,
        #[label("second here")]
        span_second: SourceSpan,
    },

    #[error("table of contents missing 'DSDB' key")]
    #[diagnostic(help(
        "The 'DSDB' key points at the master node; without it, the B-tree cannot be traversed."
    ))]
    TocMissingDsdb {
        #[source_code]
        src: NamedSource<String>,
        #[label("TOC region")]
        span: SourceSpan,
    },

    #[error("block id {block_id} out of range (offsets len {len})")]
    #[diagnostic(help(
        "The B-tree references a block id that does not exist; file may be corrupted."
    ))]
    BlockIdOutOfRange { block_id: usize, len: usize },

    #[error("unexpected end of input while parsing")]
    #[diagnostic(help("File may be truncated. Ensure the file was fully copied."))]
    Eof,

    #[error("UTF-16BE decode error for filename")]
    #[diagnostic(help("Name contained unpaired surrogate or invalid UTF-16 sequence."))]
    Utf16Decode {
        #[source_code]
        src: NamedSource<String>,
        #[label("name bytes")]
        span: SourceSpan,
    },

    #[error("unknown DS_Store data type tag: {tag}")]
    #[diagnostic(help("Encountered an unknown data type; consider reporting this sample."))]
    UnknownDataType {
        tag: String,
        #[source_code]
        src: NamedSource<String>,
        #[label("type tag here")]
        span: SourceSpan,
    },

    #[error("invalid fourcc (not ASCII): {bytes:?}")]
    #[diagnostic(help("FourCC must be four ASCII bytes; file may be corrupted."))]
    InvalidFourCC { bytes: [u8; 4] },

    #[error("B-tree master page size unexpected: found {found:#x}, expected 0x00001000")]
    #[diagnostic(help("This is a warning promoted to error because strict mode is on."))]
    UnexpectedPageSize {
        found: u32,
        #[source_code]
        src: NamedSource<String>,
        #[label("value")]
        span: SourceSpan,
    },

    #[error("records need {needed} bytes but a single B-tree page holds {page_size}")]
    #[diagnostic(help("Reduce the number or size of records; multi-page writing is unsupported."))]
    RecordsTooLarge { needed: usize, page_size: usize },

    #[error("{what} count {count} exceeds u32::MAX")]
    #[diagnostic(help("The .DS_Store binary format stores this count in a 32-bit field."))]
    CountTooLarge { what: &'static str, count: usize },

    #[error("integer overflow while computing {context}")]
    #[diagnostic(help(
        "The input describes offsets or lengths that cannot be represented safely."
    ))]
    IntegerOverflow { context: &'static str },

    #[error("invalid buddy block size {size}; expected a non-zero power of two")]
    #[diagnostic(help("Buddy allocator block sizes are encoded as log2(size)."))]
    InvalidBlockSize { size: u32 },

    #[error("buddy allocator exhausted while searching for bucket {requested_bucket}")]
    #[diagnostic(help("The writer could not find a large enough free buddy block."))]
    AllocatorExhausted { requested_bucket: u32 },

    #[error("binary format error: {context}")]
    #[diagnostic(help("The .DS_Store binary layout did not match the expected on-disk format."))]
    Binrw { context: String },
}

impl DSError {
    pub fn eof() -> Self {
        DSError::Eof
    }
}
