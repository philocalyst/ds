use crate::{
    codec::{read_record, span},
    error::{DSError, ValidationWarning},
    layout::{
        AllocatorOffsetTable, BTreeMaster, BTreeNodeHeader, BlockId, BuddyOffset, DsStoreHeader,
        EncodedAddress, TableOfContents,
    },
};
use binrw::{
    BinReaderExt, binrw,
    io::{Cursor, SeekFrom},
};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
struct Allocator {
    block_addresses: Vec<EncodedAddress>,
    table_of_contents: BTreeMap<String, BlockId>,
}

impl Allocator {
    fn get_address(&self, block_identifier: BlockId) -> Result<EncodedAddress, DSError> {
        self.block_addresses
            .get(block_identifier.as_usize())
            .copied()
            .ok_or(DSError::BlockIdOutOfRange {
                block_id: block_identifier.as_usize(),
                len: self.block_addresses.len(),
            })
    }
}

#[derive(Debug, Clone)]
struct ParseContext<'a> {
    file_buffer: &'a [u8],
    validation_warnings: Vec<ValidationWarning>,
}

impl<'a> ParseContext<'a> {
    fn new(file_buffer: &'a [u8]) -> Self {
        Self {
            file_buffer,
            validation_warnings: Vec::new(),
        }
    }

    /// Records a validation issue as a warning instead of failing the parse.
    fn report_warning(&mut self, warning: ValidationWarning) {
        self.validation_warnings.push(warning);
    }
}

/// The result of parsing a `.DS_Store` file: extracted records and any warnings.
#[derive(Debug, Clone)]
pub struct DSStore {
    pub records: Vec<crate::Record>,
    pub warnings: Vec<ValidationWarning>,
}

impl From<Vec<crate::Record>> for DSStore {
    fn from(records: Vec<crate::Record>) -> Self {
        DSStore {
            records,
            warnings: Vec::new(),
        }
    }
}

impl From<DSStore> for Vec<crate::Record> {
    fn from(store: DSStore) -> Self {
        store.records
    }
}

impl TryFrom<&[u8]> for DSStore {
    type Error = DSError;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        parse_dsstore(buf)
    }
}

/// Parse a `.DS_Store` file from a byte slice.
///
/// Returns the extracted records plus any non-fatal validation warnings.
/// The file is expected to be a valid Apple `.DS_Store` binary (little-endian
/// buddy allocator with a B-tree of records).
pub fn parse_dsstore(input_buffer: &[u8]) -> Result<DSStore, DSError> {
    if input_buffer.len() < DsStoreHeader::LEN {
        return Err(DSError::TooShort);
    }

    let mut context = ParseContext::new(input_buffer);

    let header = parse_header(&mut context)?;
    let allocator = parse_allocator(&mut context, &header)?;
    let master_identifier = extract_master_identifier(&context, &allocator, &header)?;

    let mut parsed_records = Vec::new();
    parse_btree_master(
        &mut context,
        &allocator,
        master_identifier,
        &mut parsed_records,
    )?;

    Ok(DSStore {
        records: parsed_records,
        warnings: context.validation_warnings,
    })
}

// --- Header Parsing & Validation --- //

fn parse_header(context: &mut ParseContext<'_>) -> Result<DsStoreHeader, DSError> {
    let mut cursor = Cursor::new(context.file_buffer);
    let header: DsStoreHeader = cursor.read_be()?;

    if header.repeated_allocator_offset != header.allocator_offset {
        return Err(DSError::AllocatorOffsetMismatch {
            first: header.allocator_offset.get(),
            second: header.repeated_allocator_offset.get(),
        });
    }

    validate_header_alignment(context, &header)?;

    Ok(header)
}

fn validate_header_alignment(
    context: &mut ParseContext<'_>,
    header: &DsStoreHeader,
) -> Result<(), DSError> {
    if header.alignment == DsStoreHeader::ALIGNMENT {
        return Ok(());
    }

    context.report_warning(ValidationWarning {
        offset: 0,
        message: format!("alignment int {:08x} unexpected", header.alignment),
        suggestion: Some("File may not be a DS_Store, or created by old tool.".to_string()),
    });
    Ok(())
}

// --- Allocator Parsing --- //

#[binrw]
#[brw(big)]
#[br(import(allocator_offset: BuddyOffset))]
struct BookkeepingBlock {
    #[br(seek_before(
        SeekFrom::Start(allocator_offset.get() as u64 + BuddyOffset::FILE_CONTENT_OFFSET as u64)
    ))]
    pub offset_table: AllocatorOffsetTable,
    pub table_of_contents: TableOfContents,
}

fn parse_allocator(
    context: &mut ParseContext<'_>,
    header: &DsStoreHeader,
) -> Result<Allocator, DSError> {
    let allocator_offset = header.allocator_offset;
    let mut cursor = Cursor::new(context.file_buffer);
    let block: BookkeepingBlock = cursor.read_be_args((allocator_offset,))?;

    if block.offset_table.second_header_word != 0 {
        let file_index = BuddyOffset::FILE_CONTENT_OFFSET + allocator_offset.get() as usize;
        context.validation_warnings.push(ValidationWarning {
            offset: file_index + 4,
            message: format!(
                "second allocator header int {:08x} not zero",
                block.offset_table.second_header_word
            ),
            suggestion: Some(
                "Non-zero might indicate tool-generated or corrupted file.".to_string(),
            ),
        });
    }

    let directory_map = block
        .table_of_contents
        .entries
        .into_iter()
        .map(|entry| (entry.name, entry.block_id))
        .collect();

    Ok(Allocator {
        block_addresses: block.offset_table.addresses,
        table_of_contents: directory_map,
    })
}

fn extract_master_identifier(
    _context: &ParseContext<'_>,
    allocator: &Allocator,
    header: &DsStoreHeader,
) -> Result<BlockId, DSError> {
    allocator
        .table_of_contents
        .get(TableOfContents::DSDB)
        .copied()
        .ok_or_else(|| {
            let start_position = header.allocator_offset.file_index().unwrap_or_default()
                + AllocatorOffsetTable::TOC_OFFSET;

            DSError::TocMissingDsdb {
                span: span(start_position, 4),
            }
        })
}

fn parse_btree_master(
    context: &mut ParseContext<'_>,
    allocator: &Allocator,
    master_identifier: BlockId,
    records_accumulator: &mut Vec<crate::Record>,
) -> Result<(), DSError> {
    let master_address = allocator.get_address(master_identifier)?;
    let master_range = master_address.file_range()?;
    let buffer_slice = context
        .file_buffer
        .get(master_range.clone())
        .ok_or(DSError::Eof)?;

    let mut cursor = Cursor::new(buffer_slice);
    let master_node: BTreeMaster = cursor.read_be()?;

    validate_btree_page_size(context, &master_node, master_range.start)?;

    parse_btree_node(
        context.file_buffer,
        allocator,
        master_node.root_id,
        records_accumulator,
    )
}

fn validate_btree_page_size(
    context: &mut ParseContext<'_>,
    master_node: &BTreeMaster,
    range_start: usize,
) -> Result<(), DSError> {
    if master_node.page_size == BTreeMaster::PAGE_SIZE.bytes() {
        return Ok(());
    }

    let page_size_offset = range_start + BTreeMaster::DISK_LEN as usize - 4;

    context.report_warning(ValidationWarning {
        offset: page_size_offset,
        message: format!(
            "unexpected B-tree master page size {:#x}",
            master_node.page_size
        ),
        suggestion: Some("Non-standard page size; tool-generated?".into()),
    });
    Ok(())
}

fn parse_btree_node(
    file_buffer: &[u8],
    allocator: &Allocator,
    node_identifier: BlockId,
    records_accumulator: &mut Vec<crate::Record>,
) -> Result<(), DSError> {
    let file_range = allocator.get_address(node_identifier)?.file_range()?;
    let buffer_slice = file_buffer.get(file_range).ok_or(DSError::Eof)?;

    let mut cursor = Cursor::new(buffer_slice);
    let node_header: BTreeNodeHeader = cursor.read_be()?;

    let is_internal_node = !node_header.next_id.is_null();

    for _ in 0..node_header.record_count {
        if is_internal_node {
            let child_identifier: BlockId = cursor.read_be()?;
            parse_btree_node(
                file_buffer,
                allocator,
                child_identifier,
                records_accumulator,
            )?;
        }
        records_accumulator.push(read_record(&mut cursor)?);
    }

    // Process the final child pointer if this node is an internal branch
    if is_internal_node {
        parse_btree_node(
            file_buffer,
            allocator,
            node_header.next_id,
            records_accumulator,
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldKey, Record, write_dsstore};

    fn records() -> Vec<Record> {
        vec![Record::new(".", FieldKey::vSrn, 1u32)]
    }

    #[test]
    fn bad_alignment_is_reported_as_warning() {
        let mut bytes = write_dsstore(&records()).unwrap();
        bytes[0..4].copy_from_slice(&2u32.to_be_bytes());

        let store = parse_dsstore(&bytes).unwrap();
        assert_eq!(store.warnings.len(), 1);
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
