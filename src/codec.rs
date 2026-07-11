use crate::{
    DSError,
    types::{FieldKey, FourCC, Record, Value, ValueTag},
};
use binrw::{
    BinReaderExt, BinResult, BinWrite, BinWriterExt, PosValue, binrw,
    io::{Cursor, Read, Seek},
};
use std::io::ErrorKind;

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskRecord {
    #[br(temp)]
    #[bw(calc = name.encode_utf16().count() as u32)]
    name_unit_count: u32,
    #[br(count = name_unit_count, try_map = |chars: Vec<u16>| String::from_utf16(&chars).map_err(|_| binrw::Error::AssertFail { pos: u64::MAX, message: "invalid UTF-16BE in name".into() }))]
    #[bw(map = |name: &String| name.encode_utf16().collect::<Vec<u16>>())]
    name: String,
    #[br(map = FieldKey::from_fourcc)]
    #[bw(map = |k: &FieldKey| k.fourcc())]
    field: FieldKey,
    #[br(parse_with = read_value)]
    #[bw(write_with = write_value)]
    value: Value,
}

pub(crate) fn read_record<R: Read + Seek>(reader: &mut R) -> Result<Record, DSError> {
    let DiskRecord { name, field, value } = reader.read_be().map_err(DSError::from_binrw)?;
    Ok(Record { name, field, value })
}

pub(crate) fn write_record(out: &mut Vec<u8>, record: &Record) -> Result<(), DSError> {
    let position = out.len() as u64;
    let mut writer = Cursor::new(out);
    writer.set_position(position);

    let disk_record = DiskRecord {
        name: record.name.clone(),
        field: record.field,
        value: record.value.clone(),
    };

    writer.write_be(&disk_record).map_err(DSError::from_binrw)?;
    Ok(())
}

pub(crate) fn write_bin_to_vec<T>(value: &T) -> Result<Vec<u8>, DSError>
where
    T: BinWrite,
    for<'a> T::Args<'a>: binrw::__private::Required,
{
    let mut writer = Cursor::new(Vec::new());
    writer.write_be(value).map_err(DSError::from_binrw)?;
    Ok(writer.into_inner())
}

pub(crate) fn checked_u32_len(what: &'static str, len: usize) -> Result<u32, DSError> {
    u32::try_from(len).map_err(|_| DSError::CountTooLarge { what, count: len })
}

// --- Custom Parsers & Writers --- //

#[binrw::parser(reader, endian)]
fn read_value() -> BinResult<Value> {
    let tag: PosValue<FourCC> = reader.read_type(endian)?;

    let tag = ValueTag::from_fourcc(tag.val).ok_or_else(|| {
        assert_err(tag.pos, &format!("unknown DS_Store data type tag: {}", tag.val))
    })?;

    match tag {
        ValueTag::Bool => Ok(Value::Bool((reader.read_type::<u8>(endian)? & 0x01) != 0)),
        ValueTag::Shor => Ok(Value::Shor(reader.read_type(endian)?)),
        ValueTag::Long => Ok(Value::Long(reader.read_type(endian)?)),
        ValueTag::Comp => Ok(Value::Comp(reader.read_type(endian)?)),
        ValueTag::Dutc => Ok(Value::Dutc(reader.read_type(endian)?)),
        ValueTag::Type => Ok(Value::Type(reader.read_type(endian)?)),
        ValueTag::Ustr => {
            let unit_count: u32 = reader.read_type(endian)?;
            let pos = reader.stream_position().unwrap_or(0);
            let mut chars = Vec::with_capacity(unit_count as usize);
            for _ in 0..unit_count {
                chars.push(reader.read_type::<u16>(endian)?);
            }
            let s = String::from_utf16(&chars).map_err(|_| binrw::Error::AssertFail {
                pos,
                message: "invalid UTF-16BE string".into(),
            })?;
            Ok(Value::Ustr(s))
        }
        ValueTag::Blob => {
            let len: u32 = reader.read_type(endian)?;
            let mut bytes = vec![0; len as usize];
            reader.read_exact(&mut bytes)?;
            Ok(Value::Blob(bytes))
        }
    }
}

#[binrw::writer(writer, endian)]
fn write_value(value: &Value) -> BinResult<()> {
    writer.write_type(&value.tag().fourcc(), endian)?;

    match value {
        Value::Bool(flag) => writer.write_type(&u8::from(*flag), endian)?,
        Value::Shor(number) | Value::Long(number) => writer.write_type(number, endian)?,
        Value::Comp(number) | Value::Dutc(number) => writer.write_type(number, endian)?,
        Value::Type(code) => writer.write_type(code, endian)?,
        Value::Ustr(text) => {
            let unit_count = text.encode_utf16().count() as u32;
            writer.write_type(&unit_count, endian)?;
            for unit in text.encode_utf16() {
                writer.write_type(&unit, endian)?;
            }
        }
        Value::Blob(bytes) => {
            let pos = writer.stream_position().unwrap_or(0);
            let len = u32::try_from(bytes.len()).map_err(|e| custom_err(pos, e))?;

            writer.write_type(&len, endian)?;
            writer.write_all(bytes)?;
        }
    }
    Ok(())
}

// --- Helpers --- //

pub(crate) fn span(offset: usize, len: usize) -> crate::error::Span {
    (offset, len)
}

#[inline(always)]
fn assert_err(pos: u64, message: &str) -> binrw::Error {
    binrw::Error::AssertFail {
        pos,
        message: message.to_string(),
    }
}

#[inline(always)]
fn custom_err<E: std::error::Error + Send + Sync + 'static>(pos: u64, err: E) -> binrw::Error {
    binrw::Error::Custom {
        pos,
        err: Box::new(err),
    }
}

impl DSError {
    pub(crate) fn from_binrw(error: binrw::Error) -> Self {
        match error {
            binrw::Error::Io(error) if error.kind() == ErrorKind::UnexpectedEof => DSError::Eof,
            binrw::Error::Io(error) => DSError::Binrw {
                context: error.to_string(),
            },
            binrw::Error::AssertFail { message, .. } => DSError::Binrw { context: message },
            binrw::Error::BadMagic { pos, found } => DSError::Binrw {
                context: format!("bad magic at 0x{pos:x}: {found:?}"),
            },
            other => DSError::Binrw {
                context: other.to_string(),
            },
        }
    }
}

// --- Tests --- //

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_record_symmetrically() {
        let record = Record {
            name: "héllo".into(),
            field: FieldKey::cmmt,
            value: Value::Ustr("world".into()),
        };
        let mut bytes = Vec::new();
        write_record(&mut bytes, &record).unwrap();

        let mut cursor = Cursor::new(bytes);
        assert_eq!(read_record(&mut cursor).unwrap(), record);
    }

    #[test]
    fn rejects_unknown_value_tag() {
        let mut bytes = Cursor::new(Vec::new());
        bytes.write_be(&1u32).unwrap();
        bytes.write_be(&0x2eu16).unwrap();
        bytes.write_be(&FourCC::from_array(*b"test")).unwrap();
        bytes.write_be(&FourCC::from_array(*b"nope")).unwrap();

        bytes.set_position(0);
        assert!(matches!(
            read_record(&mut bytes),
            Err(DSError::Binrw { context }) if context.contains("unknown DS_Store data type tag")
        ));
    }

}


