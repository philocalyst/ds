//! Serialization support: build a `.DS_Store` file from a set of records.
//!
//! The layout produced is the minimal well-formed shape Finder writes for
//! small stores: a buddy allocator managing the file, a table of contents
//! with a single `DSDB` entry pointing at the B-tree master block, and a
//! single leaf node holding every record.

use crate::{
    DSError, Record,
    codec::{write_bin_to_vec, write_record},
    layout::{
        AllocatorOffsetTable, BTreeMaster, BTreeNodeHeader, BlockId, BlockSize, BuddyOffset,
        DsStoreHeader, EncodedAddress, FreeListBucket, TableOfContents,
    },
};

/// Serialize `records` into a complete `.DS_Store` file image.
///
/// Records are sorted into the order the B-tree requires (case-insensitive
/// filename, then structure id), so callers may pass them in any order.
pub fn write_dsstore(records: &[Record]) -> Result<Vec<u8>, DSError> {
    let (leaf_node_buffer, record_count) = create_btree_leaf_node(records)?;

    let mut allocator = BuddyAllocator::new();

    let bookkeeping_offset = allocator.allocate(AllocatorOffsetTable::BLOCK_SIZE)?;
    let master_node_offset = allocator.allocate(BTreeMaster::BLOCK_SIZE)?;
    let leaf_node_offset = allocator.allocate(BTreeMaster::PAGE_SIZE)?;

    let encoded_addresses = vec![
        EncodedAddress::pack(bookkeeping_offset, AllocatorOffsetTable::BLOCK_SIZE),
        EncodedAddress::pack(master_node_offset, BTreeMaster::BLOCK_SIZE),
        EncodedAddress::pack(leaf_node_offset, BTreeMaster::PAGE_SIZE),
    ];

    let master_block_identifier = BlockId::new(1);
    let leaf_block_identifier = BlockId::new(2);

    let master_node_buffer = write_bin_to_vec(&BTreeMaster::single_leaf(
        leaf_block_identifier,
        record_count,
    ))?;
    let bookkeeping_buffer =
        build_bookkeeping_structures(&allocator, encoded_addresses, master_block_identifier)?;

    assemble_final_file(
        &allocator,
        bookkeeping_offset,
        &bookkeeping_buffer,
        master_node_offset,
        &master_node_buffer,
        leaf_node_offset,
        &leaf_node_buffer,
    )
}

/// Sorts records and serializes them into a single B-Tree leaf node.
fn create_btree_leaf_node(records: &[Record]) -> Result<(Vec<u8>, u32), DSError> {
    let mut sorted_records: Vec<_> = records.iter().collect();
    sorted_records
        .sort_by_cached_key(|record| (record.name.to_lowercase(), record.field.fourcc().bytes()));

    let record_count =
        u32::try_from(sorted_records.len()).map_err(|e| DSError::RecordCountTooLarge {
            count: sorted_records.len(),
            source: e,
        })?;
    let mut leaf_node_buffer = write_bin_to_vec(&BTreeNodeHeader::leaf(record_count))?;

    for record in sorted_records {
        write_record(&mut leaf_node_buffer, record)?;
    }

    if leaf_node_buffer.len() > BTreeMaster::PAGE_SIZE.as_usize() {
        return Err(DSError::RecordsTooLarge {
            needed: leaf_node_buffer.len(),
            page_size: BTreeMaster::PAGE_SIZE.as_usize(),
        });
    }

    Ok((leaf_node_buffer, record_count))
}

/// Constructs the Allocator Offset Table and Table of Contents.
fn build_bookkeeping_structures(
    allocator: &BuddyAllocator,
    encoded_addresses: Vec<EncodedAddress>,
    master_block_identifier: BlockId,
) -> Result<Vec<u8>, DSError> {
    let mut bookkeeping_buffer = write_bin_to_vec(&AllocatorOffsetTable::new(encoded_addresses))?;
    let table_of_contents =
        TableOfContents::dsdb(master_block_identifier, allocator.free_list_buckets());

    bookkeeping_buffer.extend_from_slice(&write_bin_to_vec(&table_of_contents)?);

    Ok(bookkeeping_buffer)
}

/// Creates the file buffer, writes the header, and places all allocated blocks into their offsets.
fn assemble_final_file(
    allocator: &BuddyAllocator,
    bookkeeping_offset: BuddyOffset,
    bookkeeping_buffer: &[u8],
    master_node_offset: BuddyOffset,
    master_node_buffer: &[u8],
    leaf_node_offset: BuddyOffset,
    leaf_node_buffer: &[u8],
) -> Result<Vec<u8>, DSError> {
    let total_file_length = BuddyOffset::FILE_CONTENT_OFFSET
        .checked_add(allocator.highest_allocated_offset() as usize)
        .ok_or(DSError::FileLengthOverflow)?;

    let mut file_buffer = vec![0u8; total_file_length];

    let file_header = write_bin_to_vec(&DsStoreHeader::new(
        bookkeeping_offset,
        AllocatorOffsetTable::BLOCK_SIZE.bytes(),
    ))?;

    file_buffer[0..file_header.len()].copy_from_slice(&file_header);

    write_block_to_file(&mut file_buffer, bookkeeping_offset, bookkeeping_buffer)?;
    write_block_to_file(&mut file_buffer, master_node_offset, master_node_buffer)?;
    write_block_to_file(&mut file_buffer, leaf_node_offset, leaf_node_buffer)?;

    Ok(file_buffer)
}

/// Copy a block's content to its buddy-space offset (file offset + 4).
fn write_block_to_file(
    file_buffer: &mut [u8],
    offset: BuddyOffset,
    content: &[u8],
) -> Result<(), DSError> {
    let start_position = offset.file_index()?;
    let end_position = start_position
        .checked_add(content.len())
        .ok_or(DSError::BlockPlacementOverflow)?;

    let target_slice = file_buffer
        .get_mut(start_position..end_position)
        .ok_or(DSError::Eof)?;
    target_slice.copy_from_slice(content);

    Ok(())
}

/// A buddy allocator over the 2^31-byte space following the 4-byte magic
/// prefix. The first 32 bytes are reserved for the file header, matching
/// the layout Finder produces.
struct BuddyAllocator {
    free_blocks: [Vec<BuddyOffset>; TableOfContents::FREELIST_BUCKETS],
    highest_allocated_offset: u32,
}

impl BuddyAllocator {
    fn new() -> Self {
        let mut free_blocks = std::array::from_fn(|_| Vec::new());

        // The space minus the reserved 32-byte header decomposes into one
        // free buddy of each power of two, sitting at its own size's offset.
        for bucket_index in BlockSize::MINIMUM_LOG2..BlockSize::MAXIMUM_LOG2 {
            free_blocks[bucket_index as usize].push(BuddyOffset::new(1 << bucket_index));
        }

        BuddyAllocator {
            free_blocks,
            highest_allocated_offset: BuddyOffset::RESERVED_HEADER_LEN,
        }
    }

    fn free_list_buckets(&self) -> Vec<FreeListBucket> {
        self.free_blocks
            .iter()
            .cloned()
            .map(FreeListBucket::new)
            .collect()
    }

    fn highest_allocated_offset(&self) -> u32 {
        self.highest_allocated_offset
    }

    fn allocate(&mut self, size: BlockSize) -> Result<BuddyOffset, DSError> {
        let wanted_bucket_index = size.log2().max(BlockSize::MINIMUM_LOG2);

        // Find the first available bucket large enough to fulfill the request.
        let available_bucket_index = (wanted_bucket_index..BlockSize::MAXIMUM_LOG2)
            .find(|&bucket| !self.free_blocks[bucket as usize].is_empty())
            .ok_or(DSError::AllocatorExhausted {
                requested_bucket: wanted_bucket_index,
            })?;

        self.free_blocks[available_bucket_index as usize].sort_unstable();
        let allocated_offset = self.free_blocks[available_bucket_index as usize].remove(0);

        // Split the block downwards, populating the intermediate free lists until we hit the target size.
        for current_bucket_index in (wanted_bucket_index..available_bucket_index).rev() {
            let split_offset = BuddyOffset(
                allocated_offset
                    .get()
                    .checked_add(1 << current_bucket_index)
                    .ok_or(DSError::BuddySplitOverflow)?,
            );
            self.free_blocks[current_bucket_index as usize].push(split_offset);
        }

        let end_position = allocated_offset
            .get()
            .checked_add(1 << wanted_bucket_index)
            .ok_or(DSError::BuddyAllocationEndOverflow)?;

        self.highest_allocated_offset = self.highest_allocated_offset.max(end_position);

        Ok(allocated_offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldKey, FourCC, Value, parser::parse_dsstore};

    fn record(name: &str, field: FieldKey, value: Value) -> Record {
        Record {
            name: name.into(),
            field,
            value,
        }
    }

    fn sample_records() -> Vec<Record> {
        vec![
            record(".", FieldKey::vSrn, Value::Long(1)),
            record("Applications", FieldKey::Iloc, Value::Blob(vec![0; 16])),
            record("Sample.app", FieldKey::Iloc, Value::Blob(vec![1; 16])),
            record(".", FieldKey::bwsp, Value::Blob(b"fake plist".to_vec())),
        ]
    }

    #[test]
    fn round_trips_through_parser() {
        let written = write_dsstore(&sample_records()).unwrap();
        let parsed = parse_dsstore(&written).unwrap();
        assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
        assert_eq!(parsed.records.len(), 4);
        let names: Vec<&str> = parsed.records.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec![".", ".", "Applications", "Sample.app"]);
        assert_eq!(parsed.records[0].field, FieldKey::bwsp);
        assert_eq!(parsed.records[1].value, Value::Long(1));
    }

    #[test]
    fn rejects_records_beyond_one_page() {
        let oversized = vec![record("huge", FieldKey::icvp, Value::Blob(vec![0; 5000]))];
        assert!(matches!(
            write_dsstore(&oversized),
            Err(DSError::RecordsTooLarge { .. })
        ));
    }

    #[test]
    fn round_trips_every_value_type() {
        let records = vec![
            record(
                "a",
                FieldKey::Unknown(FourCC::from_array(*b"test")),
                Value::Bool(true),
            ),
            record("b", FieldKey::cmmt, Value::Ustr("héllo".into())),
            record("c", FieldKey::modD, Value::Dutc(123_456_789)),
            record("d", FieldKey::phyS, Value::Comp(42)),
            record(
                "e",
                FieldKey::vstl,
                Value::Type(FourCC::from_array(*b"icnv")),
            ),
            record("f", FieldKey::extn, Value::Shor(7)),
        ];
        let parsed = parse_dsstore(&write_dsstore(&records).unwrap()).unwrap();
        assert!(parsed.warnings.is_empty());
        for original in &records {
            let found = parsed
                .records
                .iter()
                .find(|r| r.name == original.name)
                .unwrap();
            assert_eq!(found.value, original.value);
        }
    }

    #[test]
    fn writes_expected_header_shape() {
        let written = write_dsstore(&sample_records()).unwrap();
        assert_eq!(&written[0..4], &DsStoreHeader::ALIGNMENT.to_be_bytes());
        assert_eq!(&written[4..8], DsStoreHeader::MAGIC.bytes().as_slice());
        assert_eq!(&written[20..36], &DsStoreHeader::PADDING);
    }
}
