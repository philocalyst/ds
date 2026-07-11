#![allow(unstable_name_collisions)]

//! Parser and writer for Apple `.DS_Store` files.
//!
//! ```ignore
//! let bytes = std::fs::read(".DS_Store")?;
//! let store = ds_parser::parse_dsstore(&bytes)?;
//! for record in &store.records {
//!     println!("{} {:?} {:?}", record.name, record.field, record.value);
//! }
//! ```

mod codec;
mod error;
pub mod layout;
mod parser;
pub mod types;
mod writer;

pub use error::{DSError, ValidationWarning};
pub use layout::{
    AllocatorOffsetTable, BTreeMaster, BTreeNodeHeader, BlockId, BlockSize, BuddyOffset,
    DsStoreHeader, EncodedAddress, FreeListBucket, TableOfContents, TocEntry,
};
pub use parser::{DSStore, parse_dsstore};
pub use types::{FieldKey, FourCC, Record, Value, ValueTag};
pub use writer::write_dsstore;
