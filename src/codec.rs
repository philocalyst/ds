use crate::{
    DSError,
    types::{FieldKey, FourCC, Record, Value, ValueTag},
};
use binrw::{
    BinReaderExt, BinResult, BinWrite, BinWriterExt, Endian, binrw,
    io::{Cursor, Read, Seek, Write},
};
use miette::SourceSpan;
use std::io::ErrorKind;

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskRecord {
    #[br(parse_with = read_utf16be_string)]
    #[bw(write_with = write_utf16be_string)]
    name: String,

    #[br(parse_with = read_field_key)]
    #[bw(write_with = write_field_key)]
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

fn read_field_key<R: Read + Seek>(reader: &mut R, endian: Endian, (): ()) -> BinResult<FieldKey> {
    let code: FourCC = reader.read_type(endian)?;
    Ok(FieldKey::from_fourcc(code))
}

fn write_field_key<W: Write + Seek>(
    field: &FieldKey,
    writer: &mut W,
    endian: Endian,
    (): (),
) -> BinResult<()> {
    writer.write_type(&field.fourcc(), endian)
}

fn read_value<R: Read + Seek>(reader: &mut R, endian: Endian, (): ()) -> BinResult<Value> {
    let tag_pos = reader.stream_position()?;
    let tag_code: FourCC = reader.read_type(endian)?;

    let tag = ValueTag::from_fourcc(tag_code).ok_or_else(|| {
        assert_err(
            tag_pos,
            &format!("unknown DS_Store data type tag: {tag_code}"),
        )
    })?;

    match tag {
        ValueTag::Bool => Ok(Value::Bool((reader.read_type::<u8>(endian)? & 0x01) != 0)),
        ValueTag::Shor => Ok(Value::Shor(reader.read_type(endian)?)),
        ValueTag::Long => Ok(Value::Long(reader.read_type(endian)?)),
        ValueTag::Comp => Ok(Value::Comp(reader.read_type(endian)?)),
        ValueTag::Dutc => Ok(Value::Dutc(reader.read_type(endian)?)),
        ValueTag::Type => Ok(Value::Type(reader.read_type(endian)?)),
        ValueTag::Ustr => Ok(Value::Ustr(read_utf16be_string(reader, endian, ())?)),
        ValueTag::Blob => {
            let len: u32 = reader.read_type(endian)?;
            let mut bytes = vec![0; len as usize];
            reader.read_exact(&mut bytes)?;
            Ok(Value::Blob(bytes))
        }
    }
}

fn write_value<W: Write + Seek>(
    value: &Value,
    writer: &mut W,
    endian: Endian,
    (): (),
) -> BinResult<()> {
    writer.write_type(&value.tag().fourcc(), endian)?;

    match value {
        Value::Bool(flag) => writer.write_type(&u8::from(*flag), endian)?,
        Value::Shor(number) | Value::Long(number) => writer.write_type(number, endian)?,
        Value::Comp(number) | Value::Dutc(number) => writer.write_type(number, endian)?,
        Value::Type(code) => writer.write_type(code, endian)?,
        Value::Ustr(text) => write_utf16be_string(text, writer, endian, ())?,
        Value::Blob(bytes) => {
            let pos = writer.stream_position().unwrap_or(0);
            let len = u32::try_from(bytes.len()).map_err(|e| custom_err(pos, e))?;

            writer.write_type(&len, endian)?;
            writer.write_all(bytes)?;
        }
    }
    Ok(())
}

fn read_utf16be_string<R: Read + Seek>(
    reader: &mut R,
    endian: Endian,
    (): (),
) -> BinResult<String> {
    let unit_count: u32 = reader.read_type(endian)?;
    let byte_count = (unit_count as usize).checked_mul(2).ok_or_else(|| {
        assert_err(
            reader.stream_position().unwrap_or(0),
            "UTF-16BE byte length overflow",
        )
    })?;

    let mut bytes = vec![0; byte_count];
    reader.read_exact(&mut bytes)?;

    let string_pos = reader.stream_position()?.saturating_sub(byte_count as u64);
    decode_utf16be_bytes(&bytes, string_pos)
}

#[allow(clippy::ptr_arg)]
fn write_utf16be_string<W: Write + Seek>(
    text: &String,
    writer: &mut W,
    endian: Endian,
    (): (),
) -> BinResult<()> {
    // Avoids vector allocation by consuming the fast iter twice
    let pos = writer.stream_position().unwrap_or(0);
    let unit_count = u32::try_from(text.encode_utf16().count()).map_err(|e| custom_err(pos, e))?;

    writer.write_type(&unit_count, endian)?;
    for unit in text.encode_utf16() {
        writer.write_type(&unit, endian)?;
    }

    Ok(())
}

fn decode_utf16be_bytes(bytes: &[u8], pos: u64) -> BinResult<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(assert_err(pos, "invalid odd-length UTF-16BE string"));
    }

    let units = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]));

    std::char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| assert_err(pos, "invalid UTF-16BE string"))
}

// --- Helpers --- //

pub(crate) fn span(offset: usize, len: usize) -> SourceSpan {
    (offset..offset.saturating_add(len)).into()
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
        bytes.write_be(&FourCC(*b"test")).unwrap();
        bytes.write_be(&FourCC(*b"nope")).unwrap();

        bytes.set_position(0);
        assert!(matches!(
            read_record(&mut bytes),
            Err(DSError::Binrw { context }) if context.contains("unknown DS_Store data type tag")
        ));
    }

    #[test]
    fn utf16_rejects_odd_byte_count() {
        assert!(decode_utf16be_bytes(&[0], 0).is_err());
    }
}
