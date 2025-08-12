use crate::error::{DSError, ValidationWarning};
use crate::types::{FieldKey, FourCC, Record, Value};
use miette::NamedSource;
use nom::bytes::complete::take;
use nom::error::Error as NomError;
use nom::number::complete::{be_u8, be_u32, be_u64};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
struct Header {
    allocator_offset_file: usize,
    allocator_length: u32,
}

#[derive(Debug, Clone)]
struct Allocator {
    offsets: Vec<u32>,
    toc: BTreeMap<String, u32>,
    freelist_buckets: Vec<Vec<u32>>,
}

#[derive(Debug, Clone)]
struct Ctx<'a> {
    // complete file content
    file: &'a [u8],
    // source for diagnostics
    src: NamedSource<String>,
    // collected warnings
    warnings: Vec<ValidationWarning>,
    // strict mode for promoting warnings to errors
    strict: bool,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DSStore {
    pub records: Vec<Record>,
    pub warnings: Vec<ValidationWarning>,
}

pub fn parse_dsstore(input: &[u8]) -> Result<DSStore, DSError> {
    parse_dsstore_with_strict(input, false)
}

pub fn parse_dsstore_with_strict(input: &[u8], strict: bool) -> Result<DSStore, DSError> {
    if input.len() < 36 {
        return Err(DSError::TooShort);
    }
    let src = NamedSource::new("DS_Store", String::from_utf8_lossy(input).into());
    let mut ctx = Ctx {
        file: input,
        src,
        warnings: Vec::new(),
        strict,
    };

    let header = parse_header(&mut ctx)?;
    let alloc = parse_allocator(&mut ctx, &header)?;
    let master_id = *alloc
        .toc
        .get("DSDB")
        .ok_or_else(|| DSError::TocMissingDsdb {
            src: ctx.src.clone(),
            span: ((header.allocator_offset_file + 0x408)
                ..(header.allocator_offset_file + 0x408 + 4))
                .into(),
        })?;

    let mut records = Vec::new();
    parse_btree_master(&mut ctx, &alloc, master_id, &mut records)?;
    Ok(DSStore {
        records,
        warnings: ctx.warnings,
    })
}

fn parse_header(ctx: &mut Ctx<'_>) -> Result<Header, DSError> {
    // Alignment (4) and magic (4)
    let mut slice = ctx.file;
    let (rest, align) = be_u32::<_, NomError<_>>(slice).map_err(|_| DSError::eof())?;
    let align_off = 0usize;
    let (rest, magic) = be_u32::<_, NomError<_>>(rest).map_err(|_| DSError::eof())?;
    let magic_off = 4usize;

    if align != 0x0000_0001 {
        let err = DSError::BadAlignment {
            found: align,
            src: ctx.src.clone(),
            span: (align_off..align_off + 4).into(),
        };
        if ctx.strict {
            return Err(err);
        } else {
            ctx.warnings.push(ValidationWarning {
                offset: align_off,
                message: format!("alignment int {:08x} unexpected", align),
                suggestion: Some("File may not be a DS_Store, or created by old tool.".to_string()),
            });
        }
    }

    if magic != 0x4275_6431 {
        return Err(DSError::BadMagic {
            found: magic,
            src: ctx.src.clone(),
            span: (magic_off..magic_off + 4).into(),
        });
    }

    // allocator offset & size & repeated offset
    let (rest, alloc_rel) = be_u32::<_, NomError<_>>(rest).map_err(|_| DSError::eof())?;
    let (rest, alloc_len) = be_u32::<_, NomError<_>>(rest).map_err(|_| DSError::eof())?;
    let (rest, alloc_rel2) = be_u32::<_, NomError<_>>(rest).map_err(|_| DSError::eof())?;
    // skip 16 bytes unknown
    let (rest, _) = take::<_, _, NomError<_>>(16usize)(rest).map_err(|_| DSError::eof())?;

    if alloc_rel != alloc_rel2 {
        return Err(DSError::AllocatorOffsetMismatch {
            first: alloc_rel,
            second: alloc_rel2,
            src: ctx.src.clone(),
            span_first: (8..12).into(),
            span_second: (16..20).into(),
        });
    }

    let allocator_offset_file = 4usize + alloc_rel as usize;
    let header = Header {
        allocator_offset_file,
        allocator_length: alloc_len,
    };
    Ok(header)
}

fn parse_allocator(ctx: &mut Ctx<'_>, header: &Header) -> Result<Allocator, DSError> {
    let base = header.allocator_offset_file;
    if ctx.file.len() < base + 8 {
        return Err(DSError::Eof);
    }
    let alloc_slice = &ctx.file[base..];
    let (mut r, count) = be_u32::<_, NomError<_>>(alloc_slice).map_err(|_| DSError::eof())?;
    // second is expected zero
    let (mut r, second) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
    if second != 0 {
        ctx.warnings.push(ValidationWarning {
            offset: base + 4,
            message: format!("second allocator header int {:08x} not zero", second),
            suggestion: Some(
                "Non-zero might indicate tool-generated or corrupted file.".to_string(),
            ),
        });
    }

    let mut offsets = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (rest, addr) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
        r = rest;
        offsets.push(addr);
    }

    // ToC is at base + 0x408
    let toc_pos = base + 0x408;
    if ctx.file.len() < toc_pos + 4 {
        return Err(DSError::Eof);
    }
    let toc_slice = &ctx.file[toc_pos..];
    let (mut r_toc, toc_count) = be_u32::<_, NomError<_>>(toc_slice).map_err(|_| DSError::eof())?;
    let mut toc = BTreeMap::new();
    for _ in 0..toc_count {
        let (rest, name_len) = be_u8::<_, NomError<_>>(r_toc).map_err(|_| DSError::eof())?;
        r_toc = rest;
        let (rest, name_bytes) =
            take::<_, _, NomError<_>>(name_len as usize)(r_toc).map_err(|_| DSError::eof())?;
        r_toc = rest;
        let (rest, block_id) = be_u32::<_, NomError<_>>(r_toc).map_err(|_| DSError::eof())?;
        r_toc = rest;
        let name = String::from_utf8_lossy(name_bytes).to_string();
        toc.insert(name, block_id);
    }

    // Freelist follows ToC region
    let mut freelist = Vec::with_capacity(32);
    for i in 0..32usize {
        let (rest, len) = be_u32::<_, NomError<_>>(r_toc).map_err(|_| DSError::eof())?;
        r_toc = rest;
        let mut bucket = Vec::with_capacity(len as usize);
        for _ in 0..len {
            let (rest, off) = be_u32::<_, NomError<_>>(r_toc).map_err(|_| DSError::eof())?;
            r_toc = rest;
            bucket.push(off);
        }
        freelist.push(bucket);
        // just to keep lints about unused var in spirit
        let _ = i;
    }

    Ok(Allocator {
        offsets,
        toc,
        freelist_buckets: freelist,
    })
}

fn compute_block_slice<'a>(
    ctx: &Ctx<'a>,
    alloc: &Allocator,
    block_id: u32,
) -> Result<&'a [u8], DSError> {
    let bid = block_id as usize;
    if bid >= alloc.offsets.len() {
        return Err(DSError::BlockIdOutOfRange {
            block_id: bid,
            len: alloc.offsets.len(),
        });
    }
    let addr = alloc.offsets[bid];
    // convert encoded address to file offset and size
    let offset = ((addr as usize) >> 5) << 5;
    let size = 1usize << ((addr & 0x1f) as usize);
    let start = 4 + offset; // +4 to account for initial alignment int
    let end = start + size;
    if ctx.file.len() < end {
        return Err(DSError::Eof);
    }
    Ok(&ctx.file[start..end])
}

fn parse_btree_master(
    ctx: &mut Ctx<'_>,
    alloc: &Allocator,
    master_id: u32,
    out: &mut Vec<Record>,
) -> Result<(), DSError> {
    let slice = compute_block_slice(ctx, alloc, master_id)?;
    let (mut r, root_id) = be_u32::<_, NomError<_>>(slice).map_err(|_| DSError::eof())?;
    let (r2, _height) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
    r = r2;
    let (r2, _num_records) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
    r = r2;
    let (r2, _num_nodes) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
    r = r2;
    let (r2, page_size) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
    r = r2;

    if page_size != 0x0000_1000 {
        let warn = ValidationWarning {
            offset: (slice.as_ptr() as usize).saturating_sub(ctx.file.as_ptr() as usize)
                + (r.as_ptr() as usize).saturating_sub(slice.as_ptr() as usize)
                - 4,
            message: format!("unexpected B-tree master page size {:#x}", page_size),
            suggestion: Some("Non-standard page size; tool-generated?".into()),
        };
        if ctx.strict {
            return Err(DSError::UnexpectedPageSize {
                found: page_size,
                src: ctx.src.clone(),
                span: (0..0).into(),
            });
        } else {
            ctx.warnings.push(warn);
        }
    }

    parse_btree_node(ctx, alloc, root_id, out)
}

fn parse_btree_node(
    ctx: &mut Ctx<'_>,
    alloc: &Allocator,
    node_id: u32,
    out: &mut Vec<Record>,
) -> Result<(), DSError> {
    let slice = compute_block_slice(ctx, alloc, node_id)?;
    let (mut r, next_id) = be_u32::<_, NomError<_>>(slice).map_err(|_| DSError::eof())?;
    let (mut r, count) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;

    if next_id != 0 {
        // internal node with children
        for _ in 0..count {
            let (rest, child_id) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
            r = rest;
            // recurse into child
            parse_btree_node(ctx, alloc, child_id, out)?;
            // then read one record in current node
            let (rest, rec) = parse_record(ctx, r)?;
            r = rest;
            out.push(rec);
        }
        // traverse the rightmost pointer
        parse_btree_node(ctx, alloc, next_id, out)?;
    } else {
        // leaf node: just records
        for _ in 0..count {
            let (rest, rec) = parse_record(ctx, r)?;
            r = rest;
            out.push(rec);
        }
    }
    Ok(())
}

fn parse_record<'a>(ctx: &Ctx<'a>, input: &'a [u8]) -> Result<(&'a [u8], Record), DSError> {
    let (r, name_len_chars) = be_u32::<_, NomError<_>>(input).map_err(|_| DSError::eof())?;
    let name_bytes_len = name_len_chars as usize * 2;
    let (r, name_bytes) =
        take::<_, _, NomError<_>>(name_bytes_len)(r).map_err(|_| DSError::eof())?;
    let name = decode_utf16be(ctx, name_bytes)?;

    let (r, field_cc_bytes) = take::<_, _, NomError<_>>(4usize)(r).map_err(|_| DSError::eof())?;
    let field_cc = {
        let mut a = [0u8; 4];
        a.copy_from_slice(field_cc_bytes);
        FourCC::from_bytes(a).map_err(|_| DSError::InvalidFourCC { bytes: a })?
    };
    let field = FieldKey::from_fourcc(field_cc);

    let (r, value, _) = parse_value(ctx, r)?;
    Ok((r, Record { name, field, value }))
}

fn parse_value<'a>(ctx: &Ctx<'a>, input: &'a [u8]) -> Result<(&'a [u8], Value, FourCC), DSError> {
    let (mut r, type_cc_bytes) =
        take::<_, _, NomError<_>>(4usize)(input).map_err(|_| DSError::eof())?;
    let type_cc = {
        let mut a = [0u8; 4];
        a.copy_from_slice(type_cc_bytes);
        FourCC::from_bytes(a).map_err(|_| DSError::InvalidFourCC { bytes: a })?
    };
    let tag = type_cc.as_str_lossy();

    let val = match tag.as_str() {
        "bool" => {
            let (rest, b) = be_u8::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
            r = rest;
            Value::Bool((b & 0x01) != 0)
        }
        "shor" | "long" => {
            let (rest, v) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
            r = rest;
            if tag == "shor" {
                Value::Shor(v)
            } else {
                Value::Long(v)
            }
        }
        "comp" | "dutc" => {
            let (rest, v) = be_u64::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
            r = rest;
            if tag == "comp" {
                Value::Comp(v)
            } else {
                Value::Dutc(v)
            }
        }
        "type" => {
            let (rest, vbytes) =
                take::<_, _, NomError<_>>(4usize)(r).map_err(|_| DSError::eof())?;
            r = rest;
            let mut a = [0u8; 4];
            a.copy_from_slice(vbytes);
            let cc = FourCC::from_bytes(a).map_err(|_| DSError::InvalidFourCC { bytes: a })?;
            Value::Type(cc)
        }
        "blob" => {
            let (rest, len) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
            let (rest, bytes) =
                take::<_, _, NomError<_>>(len as usize)(rest).map_err(|_| DSError::eof())?;
            r = rest;
            Value::Blob(bytes.to_vec())
        }
        "ustr" => {
            let (rest, len_chars) = be_u32::<_, NomError<_>>(r).map_err(|_| DSError::eof())?;
            let (rest, bytes) = take::<_, _, NomError<_>>(len_chars as usize * 2)(rest)
                .map_err(|_| DSError::eof())?;
            r = rest;
            let s = decode_utf16be(ctx, bytes)?;
            Value::Ustr(s)
        }
        other => {
            let off = offset_of(ctx.file, input);
            return Err(DSError::UnknownDataType {
                tag: other.to_string(),
                src: ctx.src.clone(),
                span: (off..off + 4).into(),
            });
        }
    };
    Ok((r, val, type_cc))
}

fn decode_utf16be(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<String, DSError> {
    if bytes.len() % 2 != 0 {
        return Err(DSError::Utf16Decode {
            src: ctx.src.clone(),
            span: (offset_of(ctx.file, bytes)..offset_of(ctx.file, bytes) + bytes.len()).into(),
        });
    }
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks(2) {
        let v = u16::from_be_bytes([chunk[0], chunk[1]]);
        u16s.push(v);
    }
    let decoded = std::char::decode_utf16(u16s.into_iter())
        .map(|r| r.map_err(|_| ()))
        .collect::<Result<String, ()>>()
        .map_err(|_| DSError::Utf16Decode {
            src: ctx.src.clone(),
            span: (offset_of(ctx.file, bytes)..offset_of(ctx.file, bytes) + bytes.len()).into(),
        })?;
    Ok(decoded)
}

fn offset_of<'a>(whole: &'a [u8], subslice: &'a [u8]) -> usize {
    let base = whole.as_ptr() as usize;
    let ptr = subslice.as_ptr() as usize;
    ptr.saturating_sub(base)
}
