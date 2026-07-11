//! Serialization support: build a `.DS_Store` file from a set of records.
//!
//! The layout produced is the minimal well-formed shape Finder writes for
//! small stores: a buddy allocator managing the file, a table of contents
//! with a single `DSDB` entry pointing at the B-tree master block, and a
//! single leaf node holding every record.

use crate::{
    DSError, Record,
    codec::{checked_u32_len, write_bin_to_vec, write_record},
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
    let sorted = sorted_records(records);
    let record_count = checked_u32_len("record", sorted.len())?;

    let mut leaf = write_bin_to_vec(&BTreeNodeHeader::leaf(record_count))?;
    for record in sorted {
        write_record(&mut leaf, record)?;
    }
    if leaf.len() > BTreeMaster::PAGE_SIZE.as_usize() {
        return Err(DSError::RecordsTooLarge {
            needed: leaf.len(),
            page_size: BTreeMaster::PAGE_SIZE.as_usize(),
        });
    }

    let mut allocator = BuddyAllocator::new();
    let bookkeeping_offset = allocator.allocate(AllocatorOffsetTable::BLOCK_SIZE)?;
    let master_offset = allocator.allocate(BTreeMaster::BLOCK_SIZE)?;
    let leaf_offset = allocator.allocate(BTreeMaster::PAGE_SIZE)?;
    let addresses = vec![
        EncodedAddress::pack(bookkeeping_offset, AllocatorOffsetTable::BLOCK_SIZE),
        EncodedAddress::pack(master_offset, BTreeMaster::BLOCK_SIZE),
        EncodedAddress::pack(leaf_offset, BTreeMaster::PAGE_SIZE),
    ];
    let master_id = BlockId::new(1);
    let leaf_id = BlockId::new(2);

    let master = write_bin_to_vec(&BTreeMaster::single_leaf(leaf_id, record_count))?;
    let bookkeeping = build_bookkeeping(&allocator, addresses, master_id)?;

    let file_length = BuddyOffset::FILE_CONTENT_OFFSET
        .checked_add(allocator.high_water_mark() as usize)
        .ok_or(DSError::IntegerOverflow {
            context: "writer file length",
        })?;
    let mut file = vec![0u8; file_length];
    let header = write_bin_to_vec(&DsStoreHeader::new(
        bookkeeping_offset,
        AllocatorOffsetTable::BLOCK_SIZE.bytes(),
    ))?;
    file[0..header.len()].copy_from_slice(&header);
    place(&mut file, bookkeeping_offset, &bookkeeping)?;
    place(&mut file, master_offset, &master)?;
    place(&mut file, leaf_offset, &leaf)?;
    Ok(file)
}

fn sorted_records(records: &[Record]) -> Vec<&Record> {
    let mut sorted: Vec<_> = records.iter().collect();
    sorted.sort_by_cached_key(|record| (record.name.to_lowercase(), record.field.fourcc().bytes()));
    sorted
}

fn build_bookkeeping(
    allocator: &BuddyAllocator,
    addresses: Vec<EncodedAddress>,
    master_id: BlockId,
) -> Result<Vec<u8>, DSError> {
    let mut bookkeeping = write_bin_to_vec(&AllocatorOffsetTable::new(addresses))?;
    let table_of_contents = TableOfContents::dsdb(master_id, allocator.free_list_buckets());
    bookkeeping.extend_from_slice(&write_bin_to_vec(&table_of_contents)?);
    Ok(bookkeeping)
}

/// Copy a block's content to its buddy-space offset (file offset + 4).
fn place(file: &mut [u8], offset: BuddyOffset, content: &[u8]) -> Result<(), DSError> {
    let start = offset.file_index()?;
    let end = start
        .checked_add(content.len())
        .ok_or(DSError::IntegerOverflow {
            context: "block placement",
        })?;
    let target = file.get_mut(start..end).ok_or(DSError::Eof)?;
    target.copy_from_slice(content);
    Ok(())
}

/// A buddy allocator over the 2^31-byte space following the 4-byte magic
/// prefix. The first 32 bytes are reserved for the file header, matching
/// the layout Finder produces.
struct BuddyAllocator {
    free: [Vec<BuddyOffset>; TableOfContents::FREELIST_BUCKETS],
    high_water_mark: u32,
}

impl BuddyAllocator {
    fn new() -> Self {
        let mut free = std::array::from_fn(|_| Vec::new());
        // The space minus the reserved 32-byte header decomposes into one
        // free buddy of each power of two, sitting at its own size's offset.
        for bucket in BlockSize::MINIMUM_LOG2..BlockSize::MAXIMUM_LOG2 {
            free[bucket as usize].push(BuddyOffset::new(1 << bucket));
        }
        BuddyAllocator {
            free,
            high_water_mark: BuddyOffset::RESERVED_HEADER_LEN,
        }
    }

    fn free_list_buckets(&self) -> Vec<FreeListBucket> {
        self.free.iter().cloned().map(FreeListBucket::new).collect()
    }

    fn high_water_mark(&self) -> u32 {
        self.high_water_mark
    }

    fn allocate(&mut self, size: BlockSize) -> Result<BuddyOffset, DSError> {
        let wanted = size.log2().max(BlockSize::MINIMUM_LOG2);
        let mut bucket = wanted;
        while bucket < BlockSize::MAXIMUM_LOG2 && self.free[bucket as usize].is_empty() {
            bucket += 1;
        }
        if bucket >= BlockSize::MAXIMUM_LOG2 && self.free[bucket as usize].is_empty() {
            return Err(DSError::AllocatorExhausted {
                requested_bucket: wanted,
            });
        }

        self.free[bucket as usize].sort_unstable();
        let offset = self.free[bucket as usize].remove(0);
        while bucket > wanted {
            bucket -= 1;
            self.free[bucket as usize].push(offset.checked_add(1 << bucket, "buddy split offset")?);
        }

        let end = offset
            .get()
            .checked_add(1 << wanted)
            .ok_or(DSError::IntegerOverflow {
                context: "buddy allocation end",
            })?;
        self.high_water_mark = self.high_water_mark.max(end);
        Ok(offset)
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
            record("a", FieldKey::Unknown(FourCC(*b"test")), Value::Bool(true)),
            record("b", FieldKey::cmmt, Value::Ustr("héllo".into())),
            record("c", FieldKey::modD, Value::Dutc(123_456_789)),
            record("d", FieldKey::phyS, Value::Comp(42)),
            record("e", FieldKey::vstl, Value::Type(FourCC(*b"icnv"))),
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
        assert_eq!(&written[4..8], DsStoreHeader::MAGIC.as_bytes());
        assert_eq!(&written[20..36], &DsStoreHeader::PADDING);
    }
}
