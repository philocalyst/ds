use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FourCC(pub [u8; 4]);

impl FourCC {
    pub fn from_bytes(bytes: [u8; 4]) -> Result<Self, ()> {
        if bytes.iter().all(|b| b.is_ascii()) {
            Ok(FourCC(bytes))
        } else {
            Err(())
        }
    }
    pub fn as_str_lossy(&self) -> String {
        self.0.iter().map(|&b| b as char).collect()
    }
}

impl fmt::Display for FourCC {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s: String = self.0.iter().map(|&b| b as char).collect();
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum FieldKey {
    Bkgd,
    Grp0,
    Icvo,
    ICVO,
    Iloc,
    LSVO,
    dscl,
    bwsp,
    cmmt,
    dilc,
    extn,
    fwi0,
    fwsw,
    fwvh,
    icgo,
    icsp,
    icvp,
    info,
    logS,
    lg1S,
    lssp,
    lsvC,
    lsvP,
    lsvo,
    lsvp,
    lsvt,
    moDD,
    modD,
    phyS,
    ph1S,
    pict,
    vSrn,
    vstl,
    Unknown(FourCC),
}

impl FieldKey {
    pub fn from_fourcc(cc: FourCC) -> Self {
        match cc.as_str_lossy().as_str() {
            "BKGD" => FieldKey::Bkgd,
            "GRP0" => FieldKey::Grp0,
            "icvo" => FieldKey::Icvo,
            "ICVO" => FieldKey::ICVO,
            "Iloc" => FieldKey::Iloc,
            "LSVO" => FieldKey::LSVO,
            "dscl" => FieldKey::dscl,
            "bwsp" => FieldKey::bwsp,
            "cmmt" => FieldKey::cmmt,
            "dilc" => FieldKey::dilc,
            "extn" => FieldKey::extn,
            "fwi0" => FieldKey::fwi0,
            "fwsw" => FieldKey::fwsw,
            "fwvh" => FieldKey::fwvh,
            "icgo" => FieldKey::icgo,
            "icsp" => FieldKey::icsp,
            "icvp" => FieldKey::icvp,
            "info" => FieldKey::info,
            "logS" => FieldKey::logS,
            "lg1S" => FieldKey::lg1S,
            "lssp" => FieldKey::lssp,
            "lsvC" => FieldKey::lsvC,
            "lsvP" => FieldKey::lsvP,
            "lsvo" => FieldKey::lsvo,
            "lsvp" => FieldKey::lsvp,
            "lsvt" => FieldKey::lsvt,
            "moDD" => FieldKey::moDD,
            "modD" => FieldKey::modD,
            "phyS" => FieldKey::phyS,
            "ph1S" => FieldKey::ph1S,
            "pict" => FieldKey::pict,
            "vSrn" => FieldKey::vSrn,
            "vstl" => FieldKey::vstl,
            _ => FieldKey::Unknown(cc),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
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

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Record {
    pub name: String,
    pub field: FieldKey,
    pub value: Value,
}
