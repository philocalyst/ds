use binrw::binrw;
use std::{error::Error, fmt};

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    pub const fn from_array(bytes: [u8; 4]) -> Self {
        FourCC(bytes[0], bytes[1], bytes[2], bytes[3])
    }

    pub fn from_bytes(bytes: [u8; 4]) -> Result<Self, FourCcError> {
        if bytes.is_ascii() {
            Ok(FourCC::from_array(bytes))
        } else {
            Err(FourCcError { bytes })
        }
    }

    pub const fn bytes(self) -> [u8; 4] {
        [self.0, self.1, self.2, self.3]
    }
}

impl TryFrom<[u8; 4]> for FourCC {
    type Error = FourCcError;

    fn try_from(value: [u8; 4]) -> Result<Self, Self::Error> {
        Self::from_bytes(value)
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
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        pub enum $name {
            $($variant,)+
        }

        impl $name {
            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn from_fourcc(code: FourCC) -> Option<Self> {
                $(if code.0 == $bytes[0] && code.1 == $bytes[1] && code.2 == $bytes[2] && code.3 == $bytes[3] { return Some(Self::$variant); })+
                None
            }

            pub const fn fourcc(self) -> FourCC {
                match self {
                    $(Self::$variant => FourCC::from_array(*$bytes),)+
                }
            }
        }
    };
    (pub enum $name:ident with_unknown {
        $($variant:ident = $bytes:literal),+ $(,)?
    }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        #[allow(non_camel_case_types)]
        pub enum $name {
            $($variant,)+
            Unknown(FourCC),
        }

        impl $name {
            #[cfg(test)]
            const KNOWN: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn from_fourcc(code: FourCC) -> Self {
                $(if code.0 == $bytes[0] && code.1 == $bytes[1] && code.2 == $bytes[2] && code.3 == $bytes[3] { return Self::$variant; })+
                Self::Unknown(code)
            }

            pub const fn fourcc(&self) -> FourCC {
                match self {
                    $(Self::$variant => FourCC::from_array(*$bytes),)+
                    Self::Unknown(code) => *code,
                }
            }
        }
    };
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
