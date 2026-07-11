use crate::{
    codec::{read_record, span},
    error::{DSError, ValidationWarning},
    layout::{
        AllocatorOffsetTable, BTreeMaster, BTreeNodeHeader, BlockId, DsStoreHeader, EncodedAddress,
        TableOfContents,
    },
};
use binrw::{BinReaderExt, io::Cursor};
use miette::NamedSource;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
struct Allocator {
    offsets: Vec<EncodedAddress>,
    table_of_contents: BTreeMap<String, BlockId>,
}

impl Allocator {
    fn address(&self, block_id: BlockId) -> Result<EncodedAddress, DSError> {
        self.offsets
            .get(block_id.as_usize())
            .copied()
            .ok_or(DSError::BlockIdOutOfRange {
                block_id: block_id.as_usize(),
                len: self.offsets.len(),
            })
    }
}

#[derive(Debug, Clone)]
struct ParseContext<'a> {
    file: &'a [u8],
    source: NamedSource<String>,
    warnings: Vec<ValidationWarning>,
    strict: bool,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DSStore {
    pub records: Vec<crate::Record>,
    pub warnings: Vec<ValidationWarning>,
}

pub fn parse_dsstore(input: &[u8]) -> Result<DSStore, DSError> {
    parse_dsstore_with_strict(input, false)
}

pub fn parse_dsstore_with_strict(input: &[u8], strict: bool) -> Result<DSStore, DSError> {
    if input.len() < DsStoreHeader::LEN {
        return Err(DSError::TooShort);
    }

    let mut context = ParseContext {
        file: input,
        source: NamedSource::new("DS_Store", String::from_utf8_lossy(input).into_owned()),
        warnings: Vec::new(),
        strict,
    };

    let header = parse_header(&mut context)?;
    let allocator = parse_allocator(&mut context, &header)?;
    let master_id =
        *allocator
            .table_of_contents
            .get(TableOfContents::DSDB)
            .ok_or_else(|| DSError::TocMissingDsdb {
                src: context.source.clone(),
                span: span(
                    header.allocator_offset.file_index().unwrap_or_default()
                        + AllocatorOffsetTable::TOC_OFFSET,
                    4,
                ),
            })?;

    let mut records = Vec::new();
    parse_btree_master(&mut context, &allocator, master_id, &mut records)?;
    Ok(DSStore {
        records,
        warnings: context.warnings,
    })
}

fn parse_header(context: &mut ParseContext<'_>) -> Result<DsStoreHeader, DSError> {
    let mut cursor = Cursor::new(context.file);
    let header: DsStoreHeader = cursor.read_be().map_err(DSError::from_binrw)?;

    if header.alignment != DsStoreHeader::ALIGNMENT {
        let err = DSError::BadAlignment {
            found: header.alignment,
            src: context.source.clone(),
            span: span(0, 4),
        };
        if context.strict {
            return Err(err);
        }
        context.warnings.push(ValidationWarning {
            offset: 0,
            message: format!("alignment int {:08x} unexpected", header.alignment),
            suggestion: Some("File may not be a DS_Store, or created by old tool.".to_string()),
        });
    }

    if header.magic != DsStoreHeader::MAGIC {
        return Err(DSError::BadMagic {
            found: u32::from_be_bytes(header.magic.bytes()),
            src: context.source.clone(),
            span: span(4, 4),
        });
    }

    if header.allocator_offset != header.repeated_allocator_offset {
        return Err(DSError::AllocatorOffsetMismatch {
            first: header.allocator_offset.get(),
            second: header.repeated_allocator_offset.get(),
            src: context.source.clone(),
            span_first: span(8, 4),
            span_second: span(16, 4),
        });
    }

    Ok(header)
}

fn parse_allocator(
    context: &mut ParseContext<'_>,
    header: &DsStoreHeader,
) -> Result<Allocator, DSError> {
    let base = header.allocator_offset.file_index()?;
    let mut cursor = Cursor::new(context.file);
    cursor.set_position(u64::try_from(base).map_err(|_| DSError::IntegerOverflow {
        context: "allocator cursor position",
    })?);

    let offset_table: AllocatorOffsetTable = cursor.read_be().map_err(DSError::from_binrw)?;
    if offset_table.second_header_word != 0 {
        context.warnings.push(ValidationWarning {
            offset: base + 4,
            message: format!(
                "second allocator header int {:08x} not zero",
                offset_table.second_header_word
            ),
            suggestion: Some(
                "Non-zero might indicate tool-generated or corrupted file.".to_string(),
            ),
        });
    }

    let toc_pos =
        base.checked_add(AllocatorOffsetTable::TOC_OFFSET)
            .ok_or(DSError::IntegerOverflow {
                context: "allocator ToC offset",
            })?;
    cursor.set_position(
        u64::try_from(toc_pos).map_err(|_| DSError::IntegerOverflow {
            context: "allocator ToC cursor position",
        })?,
    );
    let table_of_contents: TableOfContents = cursor.read_be().map_err(DSError::from_binrw)?;
    let table_of_contents = table_of_contents
        .entries
        .into_iter()
        .map(|entry| (entry.name, entry.block_id))
        .collect();

    Ok(Allocator {
        offsets: offset_table.addresses,
        table_of_contents,
    })
}

fn parse_btree_master(
    context: &mut ParseContext<'_>,
    allocator: &Allocator,
    master_id: BlockId,
    out: &mut Vec<crate::Record>,
) -> Result<(), DSError> {
    let master_address = allocator.address(master_id)?;
    let master_range = master_address.file_range()?;
    let slice = context.file.get(master_range.clone()).ok_or(DSError::Eof)?;
    let mut cursor = Cursor::new(slice);
    let master: BTreeMaster = cursor.read_be().map_err(DSError::from_binrw)?;

    if master.page_size != BTreeMaster::PAGE_SIZE.bytes() {
        let page_size_offset = master_range.start + BTreeMaster::DISK_LEN - 4;
        let warning = ValidationWarning {
            offset: page_size_offset,
            message: format!("unexpected B-tree master page size {:#x}", master.page_size),
            suggestion: Some("Non-standard page size; tool-generated?".into()),
        };
        if context.strict {
            return Err(DSError::UnexpectedPageSize {
                found: master.page_size,
                src: context.source.clone(),
                span: span(page_size_offset, 4),
            });
        }
        context.warnings.push(warning);
    }

    parse_btree_node(context.file, allocator, master.root_id, out)
}

fn parse_btree_node(
    file: &[u8],
    allocator: &Allocator,
    node_id: BlockId,
    out: &mut Vec<crate::Record>,
) -> Result<(), DSError> {
    let range = allocator.address(node_id)?.file_range()?;
    let slice = file.get(range).ok_or(DSError::Eof)?;
    let mut cursor = Cursor::new(slice);
    let node: BTreeNodeHeader = cursor.read_be().map_err(DSError::from_binrw)?;

    if !node.next_id.is_null() {
        for _ in 0..node.record_count {
            let child_id: BlockId = cursor.read_be().map_err(DSError::from_binrw)?;
            parse_btree_node(file, allocator, child_id, out)?;
            out.push(read_record(&mut cursor)?);
        }
        parse_btree_node(file, allocator, node.next_id, out)?;
    } else {
        for _ in 0..node.record_count {
            out.push(read_record(&mut cursor)?);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldKey, Record, Value, write_dsstore};

    fn records() -> Vec<Record> {
        vec![Record {
            name: ".".into(),
            field: FieldKey::vSrn,
            value: Value::Long(1),
        }]
    }

    #[test]
    fn strict_mode_promotes_bad_alignment_warning() {
        let mut bytes = write_dsstore(&records()).unwrap();
        bytes[0..4].copy_from_slice(&2u32.to_be_bytes());

        let loose = parse_dsstore_with_strict(&bytes, false).unwrap();
        assert_eq!(loose.warnings.len(), 1);
        assert!(matches!(
            parse_dsstore_with_strict(&bytes, true),
            Err(DSError::BadAlignment { .. })
        ));
    }

    #[test]
    fn rejects_too_short_input() {
        assert!(matches!(
            parse_dsstore(&[0; DsStoreHeader::LEN - 1]),
            Err(DSError::TooShort)
        ));
    }

    #[test]
    fn rejects_allocator_offset_mismatch() {
        let mut bytes = write_dsstore(&records()).unwrap();
        bytes[16..20].copy_from_slice(&999u32.to_be_bytes());
        assert!(matches!(
            parse_dsstore(&bytes),
            Err(DSError::AllocatorOffsetMismatch { .. })
        ));
    }
}
