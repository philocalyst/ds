use binrw::{
    BinRead, BinResult, BinWrite, Endian,
    io::{Read, Seek, Write},
};
use std::{error::Error, fmt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FourCC(pub [u8; 4]);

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
    pub const fn from_ascii_unchecked(bytes: [u8; 4]) -> Self {
        FourCC(bytes)
    }

    pub fn from_bytes(bytes: [u8; 4]) -> Result<Self, FourCcError> {
        if bytes.is_ascii() {
            Ok(FourCC(bytes))
        } else {
            Err(FourCcError { bytes })
        }
    }

    pub const fn bytes(self) -> [u8; 4] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }

    pub fn as_str_lossy(&self) -> String {
        self.to_string()
    }
}

impl TryFrom<[u8; 4]> for FourCC {
    type Error = FourCcError;

    fn try_from(value: [u8; 4]) -> Result<Self, Self::Error> {
        Self::from_bytes(value)
    }
}

impl BinRead for FourCC {
    type Args<'a> = ();

    fn read_options<R: Read + Seek>(
        reader: &mut R,
        _endian: Endian,
        (): Self::Args<'_>,
    ) -> BinResult<Self> {
        let pos = reader.stream_position()?;
        let mut bytes = [0; 4];
        reader.read_exact(&mut bytes)?;
        FourCC::from_bytes(bytes).map_err(|err| binrw::Error::AssertFail {
            pos,
            message: format!("invalid FourCC bytes: {:?}", err.bytes),
        })
    }
}

impl BinWrite for FourCC {
    type Args<'a> = ();

    fn write_options<W: Write + Seek>(
        &self,
        writer: &mut W,
        _endian: Endian,
        (): Self::Args<'_>,
    ) -> BinResult<()> {
        writer.write_all(&self.0)?;
        Ok(())
    }
}

impl fmt::Display for FourCC {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            match byte {
                b' '..=b'~' => write!(f, "{}", byte as char)?,
                _ => write!(f, "\\x{byte:02x}")?,
            }
        }
        Ok(())
    }
}

const fn same_fourcc(left: [u8; 4], right: [u8; 4]) -> bool {
    left[0] == right[0] && left[1] == right[1] && left[2] == right[2] && left[3] == right[3]
}

macro_rules! field_key_enum {
    ($($variant:ident = $bytes:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        #[allow(non_camel_case_types)]
        pub enum FieldKey {
            $($variant,)+
            Unknown(FourCC),
        }

        impl FieldKey {
            #[cfg(test)]
            const KNOWN: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn from_fourcc(code: FourCC) -> Self {
                $(if same_fourcc(code.0, *$bytes) {
                    return Self::$variant;
                })+
                Self::Unknown(code)
            }

            pub const fn fourcc(&self) -> FourCC {
                match self {
                    $(Self::$variant => FourCC(*$bytes),)+
                    Self::Unknown(code) => *code,
                }
            }
        }
    };
}

field_key_enum! {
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
}

impl From<FourCC> for FieldKey {
    fn from(value: FourCC) -> Self {
        Self::from_fourcc(value)
    }
}

impl From<&FieldKey> for FourCC {
    fn from(value: &FieldKey) -> Self {
        value.fourcc()
    }
}

macro_rules! value_tag_enum {
    ($($variant:ident = $bytes:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        pub enum ValueTag {
            $($variant,)+
        }

        impl ValueTag {
            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn from_fourcc(code: FourCC) -> Option<Self> {
                $(if same_fourcc(code.0, *$bytes) {
                    return Some(Self::$variant);
                })+
                None
            }

            pub const fn fourcc(self) -> FourCC {
                match self {
                    $(Self::$variant => FourCC(*$bytes),)+
                }
            }
        }
    };
}

value_tag_enum! {
    Bool = b"bool",
    Shor = b"shor",
    Long = b"long",
    Comp = b"comp",
    Dutc = b"dutc",
    Type = b"type",
    Blob = b"blob",
    Ustr = b"ustr",
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Record {
    pub name: String,
    pub field: FieldKey,
    pub value: Value,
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
