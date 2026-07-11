use binrw::binrw;
use std::{error::Error, fmt};

/// A four-character code as used throughout `.DS_Store` files.
///
/// Construct from raw bytes via [`FourCC::from_array`], [`FourCC::from_bytes`],
/// or the infallible `From<[u8; 4]>`.
#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FourCC(pub u8, pub u8, pub u8, pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourCcError {
    pub bytes: [u8; 4],
}

impl fmt::Display for FourCcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "non-ASCII FourCC bytes: {:?}", self.bytes)
    }
}

impl Error for FourCcError {}

impl FourCC {
    /// Create a `FourCC` from four bytes (no validation).
    pub const fn from_array(bytes: [u8; 4]) -> Self {
        FourCC(bytes[0], bytes[1], bytes[2], bytes[3])
    }

    /// Create a `FourCC` from four ASCII bytes.
    pub fn from_bytes(bytes: [u8; 4]) -> Result<Self, FourCcError> {
        if bytes.is_ascii() {
            Ok(FourCC::from_array(bytes))
        } else {
            Err(FourCcError { bytes })
        }
    }

    /// Return the four bytes of this code.
    pub const fn bytes(self) -> [u8; 4] {
        [self.0, self.1, self.2, self.3]
    }
}

impl From<[u8; 4]> for FourCC {
    fn from(value: [u8; 4]) -> Self {
        Self::from_array(value)
    }
}

impl From<FourCC> for [u8; 4] {
    fn from(value: FourCC) -> Self {
        value.bytes()
    }
}

impl fmt::Display for FourCC {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = [self.0, self.1, self.2, self.3];
        for byte in bytes {
            match byte {
                b' '..=b'~' => write!(f, "{}", byte as char)?,
                _ => write!(f, "\\x{byte:02x}")?,
            }
        }
        Ok(())
    }
}

macro_rules! fourcc_enum {
    (pub enum $name:ident {
        $($variant:ident = $bytes:literal),+ $(,)?
    }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant,)+
        }

        impl $name {
            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$variant,)+];

    /// Look up a known variant by its FourCC code. Returns `None` for unrecognised codes.
    pub const fn from_fourcc(code: FourCC) -> Option<Self> {
        $(if code.0 == $bytes[0] && code.1 == $bytes[1] && code.2 == $bytes[2] && code.3 == $bytes[3] { return Some(Self::$variant); })+
        None
    }

    /// Return the FourCC for this variant.
    pub const fn fourcc(self) -> FourCC {
                match self {
                    $(Self::$variant => FourCC($bytes[0], $bytes[1], $bytes[2], $bytes[3]),)+
                }
            }
        }
    };
    (pub enum $name:ident with_unknown {
        $($variant:ident = $bytes:literal),+ $(,)?
    }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[allow(non_camel_case_types)]
        pub enum $name {
            $($variant,)+
            Unknown(FourCC),
        }

        impl $name {
            #[cfg(test)]
            const KNOWN: &'static [Self] = &[$(Self::$variant,)+];

    /// Look up a known variant, wrapping unrecognised codes as `Unknown`.
    pub const fn from_fourcc(code: FourCC) -> Self {
        $(if code.0 == $bytes[0] && code.1 == $bytes[1] && code.2 == $bytes[2] && code.3 == $bytes[3] { return Self::$variant; })+
        Self::Unknown(code)
    }

    /// Return the FourCC for this variant (including any `Unknown` code).
    pub const fn fourcc(&self) -> FourCC {
                match self {
                    $(Self::$variant => FourCC($bytes[0], $bytes[1], $bytes[2], $bytes[3]),)+
                    Self::Unknown(code) => *code,
                }
            }
        }
    };
}

impl From<FourCC> for FieldKey {
    fn from(code: FourCC) -> Self {
        FieldKey::from_fourcc(code)
    }
}

impl From<FieldKey> for FourCC {
    fn from(key: FieldKey) -> Self {
        key.fourcc()
    }
}

fourcc_enum!(pub enum FieldKey with_unknown {
    Bkgd = b"BKGD",
    Grp0 = b"GRP0",
    Icvo = b"icvo",
    ICVO = b"ICVO",
    Iloc = b"Iloc",
    LSVO = b"LSVO",
    dscl = b"dscl",
    bwsp = b"bwsp",
    cmmt = b"cmmt",
    dilc = b"dilc",
    extn = b"extn",
    fwi0 = b"fwi0",
    fwsw = b"fwsw",
    fwvh = b"fwvh",
    icgo = b"icgo",
    icsp = b"icsp",
    icvp = b"icvp",
    info = b"info",
    logS = b"logS",
    lg1S = b"lg1S",
    lssp = b"lssp",
    lsvC = b"lsvC",
    lsvP = b"lsvP",
    lsvo = b"lsvo",
    lsvp = b"lsvp",
    lsvt = b"lsvt",
    moDD = b"moDD",
    modD = b"modD",
    phyS = b"phyS",
    ph1S = b"ph1S",
    pict = b"pict",
    vSrn = b"vSrn",
    vstl = b"vstl",
});

fourcc_enum!(
    pub enum ValueTag {
        Bool = b"bool",
        Shor = b"shor",
        Long = b"long",
        Comp = b"comp",
        Dutc = b"dutc",
        Type = b"type",
        Blob = b"blob",
        Ustr = b"ustr",
    }
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Shor(u32),
    Long(u32),
    Comp(u64),
    Dutc(u64),
    Type(FourCC),
    Blob(Vec<u8>),
    Ustr(String),
}

impl Value {
    /// The type tag identifying this value variant on disk.
    pub const fn tag(&self) -> ValueTag {
        match self {
            Value::Bool(_) => ValueTag::Bool,
            Value::Shor(_) => ValueTag::Shor,
            Value::Long(_) => ValueTag::Long,
            Value::Comp(_) => ValueTag::Comp,
            Value::Dutc(_) => ValueTag::Dutc,
            Value::Type(_) => ValueTag::Type,
            Value::Blob(_) => ValueTag::Blob,
            Value::Ustr(_) => ValueTag::Ustr,
        }
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Long(v)
    }
}

impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Value::Comp(v)
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Ustr(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Ustr(v.to_owned())
    }
}

impl From<FourCC> for Value {
    fn from(v: FourCC) -> Self {
        Value::Type(v)
    }
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Value::Blob(v)
    }
}

/// A single record in a `.DS_Store` file: a filename, a field key, and a typed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub field: FieldKey,
    pub value: Value,
}

impl Record {
    /// Create a new record.
    ///
    /// `name` can be a `String` or `&str`; `value` accepts common Rust types via `Into<Value>`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use ds_parser::{FieldKey, Record, Value};
    /// let r = Record::new(".", FieldKey::vSrn, true);
    /// let r = Record::new("file.txt", FieldKey::Iloc, vec![0u8; 16]);
    /// ```
    pub fn new(name: impl Into<String>, field: FieldKey, value: impl Into<Value>) -> Self {
        Record {
            name: name.into(),
            field,
            value: value.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_ascii_fourcc() {
        assert!(FourCC::from_bytes([0xff, b'a', b'b', b'c']).is_err());
    }

    #[test]
    fn field_keys_round_trip_known_codes() {
        for &key in FieldKey::KNOWN {
            assert_eq!(FieldKey::from_fourcc(key.fourcc()), key);
        }
    }

    #[test]
    fn value_tags_round_trip() {
        for &tag in ValueTag::ALL {
            assert_eq!(ValueTag::from_fourcc(tag.fourcc()), Some(tag));
        }
    }
}
