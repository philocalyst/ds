mod error;
mod parser;
mod types;

pub use error::{DSError, ValidationWarning};
pub use parser::{DSStore, parse_dsstore};
pub use types::{FieldKey, FourCC, Record, Value};

