use crate::{DSError, FourCC};
use binrw::binrw;

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

impl BlockId {
    pub const NULL: Self = BlockId(0);

    pub const fn new(value: u32) -> Self {
        BlockId(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    pub fn as_usize(self) -> usize {
        self.0 as usize
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BuddyOffset(pub u32);

impl BuddyOffset {
    pub const FILE_CONTENT_OFFSET: usize = 4;
    pub const RESERVED_HEADER_LEN: u32 = 32;

    pub const fn new(value: u32) -> Self {
        BuddyOffset(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    pub fn file_index(self) -> Result<usize, DSError> {
        Self::FILE_CONTENT_OFFSET
            .checked_add(self.0 as usize)
            .ok_or(DSError::IntegerOverflow {
                context: "buddy offset to file index",
            })
    }

    pub fn checked_add(self, amount: u32, context: &'static str) -> Result<Self, DSError> {
        self.0
            .checked_add(amount)
            .map(BuddyOffset)
            .ok_or(DSError::IntegerOverflow { context })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockSize(pub u32);

impl BlockSize {
    pub const MINIMUM_LOG2: u32 = 5;
    pub const MAXIMUM_LOG2: u32 = 31;

    pub const fn new_unchecked(bytes: u32) -> Self {
        BlockSize(bytes)
    }

    pub fn new(bytes: u32) -> Result<Self, DSError> {
        if bytes != 0 && bytes.is_power_of_two() {
            Ok(BlockSize(bytes))
        } else {
            Err(DSError::InvalidBlockSize { size: bytes })
        }
    }

    pub fn from_log2(log2: u32) -> Result<Self, DSError> {
        1u32.checked_shl(log2)
            .ok_or(DSError::InvalidBlockSize { size: 0 })
            .and_then(BlockSize::new)
    }

    pub const fn bytes(self) -> u32 {
        self.0
    }

    pub fn as_usize(self) -> usize {
        self.0 as usize
    }

    pub fn log2(self) -> u32 {
        self.0.trailing_zeros()
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedAddress(pub u32);

impl EncodedAddress {
    pub const EMPTY: Self = EncodedAddress(0);

    pub const fn new(raw: u32) -> Self {
        EncodedAddress(raw)
    }

    pub fn pack(offset: BuddyOffset, size: BlockSize) -> Self {
        EncodedAddress(offset.get() | size.log2())
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    pub fn buddy_offset(self) -> BuddyOffset {
        BuddyOffset((self.0 >> BlockSize::MINIMUM_LOG2) << BlockSize::MINIMUM_LOG2)
    }

    pub fn block_size(self) -> Result<BlockSize, DSError> {
        BlockSize::from_log2(self.0 & 0x1f)
    }

    pub fn file_range(self) -> Result<std::ops::Range<usize>, DSError> {
        let start = self.buddy_offset().file_index()?;
        let end =
            start
                .checked_add(self.block_size()?.as_usize())
                .ok_or(DSError::IntegerOverflow {
                    context: "encoded address range",
                })?;
        Ok(start..end)
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy)]
pub struct DsStoreHeader {
    pub alignment: u32,
    #[br(magic = b"Bud1")]
    #[bw(magic = b"Bud1")]
    pub magic: (),
    pub allocator_offset: BuddyOffset,
    pub allocator_length: u32,
    #[br(assert(
        repeated_allocator_offset == allocator_offset,
        "allocator offset mismatch: first {:08x} != second {:08x}",
        allocator_offset.get(),
        repeated_allocator_offset.get(),
    ))]
    #[bw(assert(
        repeated_allocator_offset == allocator_offset,
        "allocator offset mismatch: first {:08x} != second {:08x}",
        allocator_offset.get(),
        repeated_allocator_offset.get(),
    ))]
    pub repeated_allocator_offset: BuddyOffset,
    pub padding: [u8; 16],
}

impl DsStoreHeader {
    pub const LEN: usize = 36;
    pub const ALIGNMENT: u32 = 1;
    pub const MAGIC: FourCC = FourCC(*b"Bud1");
    pub const PADDING: [u8; 16] = [0, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    pub const fn new(allocator_offset: BuddyOffset, allocator_length: u32) -> Self {
        DsStoreHeader {
            alignment: Self::ALIGNMENT,
            magic: (),
            allocator_offset,
            allocator_length,
            repeated_allocator_offset: allocator_offset,
            padding: Self::PADDING,
        }
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone)]
pub struct AllocatorOffsetTable {
    #[br(temp)]
    #[bw(try_calc = u32::try_from(addresses.len()))]
    address_count: u32,
    pub second_header_word: u32,
    #[br(count = address_count)]
    pub addresses: Vec<EncodedAddress>,
    #[br(count = Self::ENTRY_CAPACITY.saturating_sub(address_count as usize))]
    #[bw(calc = vec![
        EncodedAddress::EMPTY;
        Self::ENTRY_CAPACITY.saturating_sub(addresses.len())
    ])]
    _padding: Vec<EncodedAddress>,
}

impl AllocatorOffsetTable {
    pub const ENTRY_CAPACITY: usize = 256;
    pub const TOC_OFFSET: usize = 0x408;
    pub const BLOCK_SIZE: BlockSize = BlockSize::new_unchecked(2048);

    pub fn new(addresses: Vec<EncodedAddress>) -> Self {
        AllocatorOffsetTable {
            second_header_word: 0,
            addresses,
        }
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone)]
pub struct TableOfContents {
    #[br(temp)]
    #[bw(try_calc = u32::try_from(entries.len()))]
    entry_count: u32,
    #[br(count = entry_count)]
    pub entries: Vec<TocEntry>,
    #[br(count = Self::FREELIST_BUCKETS)]
    #[bw(assert(freelist_buckets.len() == Self::FREELIST_BUCKETS))]
    pub freelist_buckets: Vec<FreeListBucket>,
}

impl TableOfContents {
    pub const DSDB: &'static str = "DSDB";
    pub const FREELIST_BUCKETS: usize = 32;

    pub fn dsdb(master_id: BlockId, freelist_buckets: Vec<FreeListBucket>) -> Self {
        TableOfContents {
            entries: vec![TocEntry {
                name: Self::DSDB.to_string(),
                block_id: master_id,
            }],
            freelist_buckets,
        }
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone)]
pub struct TocEntry {
    #[br(temp)]
    #[bw(try_calc = u8::try_from(name.len()))]
    name_len: u8,
    #[br(parse_with = read_toc_name, args(name_len))]
    #[bw(write_with = write_toc_name)]
    pub name: String,
    pub block_id: BlockId,
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone)]
pub struct FreeListBucket {
    #[br(temp)]
    #[bw(try_calc = u32::try_from(offsets.len()))]
    offset_count: u32,
    #[br(count = offset_count)]
    pub offsets: Vec<BuddyOffset>,
}

impl FreeListBucket {
    pub fn new(offsets: Vec<BuddyOffset>) -> Self {
        FreeListBucket { offsets }
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy)]
pub struct BTreeMaster {
    pub root_id: BlockId,
    pub height: u32,
    pub record_count: u32,
    pub node_count: u32,
    pub page_size: u32,
}

impl BTreeMaster {
    pub const PAGE_SIZE: BlockSize = BlockSize::new_unchecked(0x1000);
    pub const BLOCK_SIZE: BlockSize = BlockSize::new_unchecked(32);
    pub const DISK_LEN: u32 = 20;

    pub const fn single_leaf(root_id: BlockId, record_count: u32) -> Self {
        BTreeMaster {
            root_id,
            height: 0,
            record_count,
            node_count: 1,
            page_size: Self::PAGE_SIZE.bytes(),
        }
    }
}

#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy)]
pub struct BTreeNodeHeader {
    pub next_id: BlockId,
    pub record_count: u32,
}

impl BTreeNodeHeader {
    pub const fn leaf(record_count: u32) -> Self {
        BTreeNodeHeader {
            next_id: BlockId::NULL,
            record_count,
        }
    }
}

#[binrw::parser(reader, endian: _endian)]
fn read_toc_name(len: u8) -> binrw::BinResult<String> {
    let mut bytes = vec![0; len as usize];
    reader.read_exact(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[binrw::writer(writer, endian: _endian)]
#[allow(clippy::ptr_arg)]
fn write_toc_name(name: &String) -> binrw::BinResult<()> {
    writer.write_all(name.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use binrw::{BinReaderExt, BinWriterExt, io::Cursor};

    #[test]
    fn encoded_addresses_round_trip_offset_and_size() {
        let offset = BuddyOffset::new(4096);
        let address = EncodedAddress::pack(offset, BTreeMaster::PAGE_SIZE);
        assert_eq!(address.buddy_offset(), offset);
        assert_eq!(
            address.block_size().unwrap().bytes(),
            BTreeMaster::PAGE_SIZE.bytes()
        );
    }

    #[test]
    fn block_size_requires_power_of_two() {
        assert!(BlockSize::new(0).is_err());
        assert!(BlockSize::new(33).is_err());
        assert_eq!(BlockSize::new(32).unwrap().log2(), BlockSize::MINIMUM_LOG2);
    }

    #[test]
    fn header_round_trips_with_embedded_format_words() {
        let header = DsStoreHeader::new(BuddyOffset::new(32), 2048);
        let mut bytes = Cursor::new(Vec::new());
        bytes.write_be(&header).unwrap();
        assert_eq!(bytes.get_ref().len(), DsStoreHeader::LEN);
        assert_eq!(&bytes.get_ref()[4..8], b"Bud1");

        bytes.set_position(0);
        let parsed: DsStoreHeader = bytes.read_be().unwrap();
        assert_eq!(parsed.alignment, DsStoreHeader::ALIGNMENT);
    }

    #[test]
    fn allocator_offset_table_writes_to_toc_boundary() {
        let table = AllocatorOffsetTable::new(vec![
            EncodedAddress::pack(BuddyOffset::new(32), BlockSize::new_unchecked(2048)),
            EncodedAddress::pack(BuddyOffset::new(2048), BlockSize::new_unchecked(32)),
        ]);
        let mut bytes = Cursor::new(Vec::new());
        bytes.write_be(&table).unwrap();
        assert_eq!(bytes.get_ref().len(), AllocatorOffsetTable::TOC_OFFSET);
    }
}
