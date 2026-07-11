use crate::{DSError, FourCC};
use binrw::binrw;

/// Identifier for a block in the buddy allocator.
#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

impl BlockId {
    /// The null block identifier (0).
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

impl From<u32> for BlockId {
    fn from(value: u32) -> Self {
        BlockId(value)
    }
}

impl From<BlockId> for u32 {
    fn from(id: BlockId) -> Self {
        id.0
    }
}

/// Offset of a block within the buddy-allocated region of the file.
#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BuddyOffset(pub u32);

impl BuddyOffset {
    /// Number of bytes before the buddy region (the 4-byte alignment word).
    pub const FILE_CONTENT_OFFSET: usize = 4;

    /// Bytes reserved for the file header (32 bytes after the alignment word).
    pub const RESERVED_HEADER_LEN: u32 = 32;

    pub const fn new(value: u32) -> Self {
        BuddyOffset(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }

    /// Convert to an absolute file index.
    pub fn file_index(self) -> Result<usize, DSError> {
        Self::FILE_CONTENT_OFFSET
            .checked_add(self.0 as usize)
            .ok_or(DSError::BuddyOffsetToFileIndexOverflow)
    }
}

impl From<u32> for BuddyOffset {
    fn from(value: u32) -> Self {
        BuddyOffset(value)
    }
}

impl From<BuddyOffset> for u32 {
    fn from(offset: BuddyOffset) -> Self {
        offset.0
    }
}

/// Size of a block in the buddy allocator. Must be a power of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockSize(pub u32);

impl BlockSize {
    /// Minimum block size exponent (2^5 = 32 bytes).
    pub const MINIMUM_LOG2: u32 = 5;

    /// Maximum block size exponent (2^31 = 2 GiB).
    pub const MAXIMUM_LOG2: u32 = 31;

    pub const fn new_unchecked(bytes: u32) -> Self {
        BlockSize(bytes)
    }

    /// Create a `BlockSize`, validating it is a non-zero power of two.
    pub fn new(bytes: u32) -> Result<Self, DSError> {
        if bytes != 0 && bytes.is_power_of_two() {
            Ok(BlockSize(bytes))
        } else {
            Err(DSError::InvalidBlockSize { size: bytes })
        }
    }

    /// Create a `BlockSize` from its base-2 exponent.
    pub fn from_log2(log2: u32) -> Result<Self, DSError> {
        1u32.checked_shl(log2)
            .ok_or(DSError::InvalidBlockSize { size: 0 })
            .and_then(BlockSize::new)
    }

    /// Return the size in bytes.
    pub const fn bytes(self) -> u32 {
        self.0
    }

    /// Return the size in bytes as `usize`.
    pub fn as_usize(self) -> usize {
        self.0 as usize
    }

    /// Return the base-2 exponent.
    pub fn log2(self) -> u32 {
        self.0.trailing_zeros()
    }
}

impl From<u32> for BlockSize {
    fn from(value: u32) -> Self {
        BlockSize(value)
    }
}

impl From<BlockSize> for u32 {
    fn from(size: BlockSize) -> Self {
        size.0
    }
}

/// A packed address encoding both buddy offset and block size.
#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedAddress(pub u32);

impl EncodedAddress {
    /// An empty/zero address.
    pub const EMPTY: Self = EncodedAddress(0);

    pub const fn new(raw: u32) -> Self {
        EncodedAddress(raw)
    }

    /// Pack a `BuddyOffset` and `BlockSize` into a single encoded address.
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

    /// Absolute byte range in the file for this address.
    pub fn file_range(self) -> Result<std::ops::Range<usize>, DSError> {
        let start = self.buddy_offset().file_index()?;
        let end = start
            .checked_add(self.block_size()?.as_usize())
            .ok_or(DSError::EncodedAddressRangeOverflow)?;
        Ok(start..end)
    }
}

impl From<(BuddyOffset, BlockSize)> for EncodedAddress {
    fn from((offset, size): (BuddyOffset, BlockSize)) -> Self {
        EncodedAddress::pack(offset, size)
    }
}

/// The 36-byte file header, starting with the alignment word and `Bud1` magic.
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
    pub repeated_allocator_offset: BuddyOffset,
    pub padding: [u8; 16],
}

impl DsStoreHeader {
    /// Total header length in bytes.
    pub const LEN: usize = 36;

    /// Expected alignment value.
    pub const ALIGNMENT: u32 = 1;

    /// The magic bytes `Bud1`.
    pub const MAGIC: FourCC = FourCC::from_array(*b"Bud1");

    /// Standard 16-byte padding written by Finder.
    pub const PADDING: [u8; 16] = [0, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// Create a new file header for a buddy allocator at `allocator_offset`.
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

/// The offset table (up to 256 entries) mapping block indices to encoded addresses.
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
    /// Maximum number of address entries.
    pub const ENTRY_CAPACITY: usize = 256;

    /// Offset of this table within the bookkeeping block.
    pub const TOC_OFFSET: usize = 0x408;

    /// Block size used for the bookkeeping block itself.
    pub const BLOCK_SIZE: BlockSize = BlockSize::new_unchecked(2048);

    /// Create a new table with the given address list.
    pub fn new(addresses: Vec<EncodedAddress>) -> Self {
        AllocatorOffsetTable {
            second_header_word: 0,
            addresses,
        }
    }
}

/// The table of contents, mapping names to block IDs, followed by free-list buckets.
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
    /// Key used for the B-tree master entry.
    pub const DSDB: &'static str = "DSDB";

    /// Number of free-list buckets (one per power-of-two block size).
    pub const FREELIST_BUCKETS: usize = 32;

    /// Create a TOC with a single `DSDB` entry and the given free-list.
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

/// A single TOC entry mapping a name to its block identifier.
#[binrw]
#[brw(big)]
#[derive(Debug, Clone)]
pub struct TocEntry {
    #[br(temp)]
    #[bw(try_calc = u8::try_from(name.len()))]
    name_len: u8,
    #[br(count = name_len, map = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned())]
    #[bw(map = |name: &String| name.as_bytes().to_vec())]
    pub name: String,
    pub block_id: BlockId,
}

/// A free-list bucket holding buddy offsets of a given block size class.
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

/// The B-tree master block (root descriptor).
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
    /// Standard page size used by Finder (4096 bytes).
    pub const PAGE_SIZE: BlockSize = BlockSize::new_unchecked(0x1000);

    /// Block size for the master node (32 bytes).
    pub const BLOCK_SIZE: BlockSize = BlockSize::new_unchecked(32);

    /// On-disk length of the master block (20 bytes).
    pub const DISK_LEN: u32 = 20;

    /// Create a master block describing a single-leaf B-tree.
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

/// Header of a B-tree node (leaf or internal).
#[binrw]
#[brw(big)]
#[derive(Debug, Clone, Copy)]
pub struct BTreeNodeHeader {
    /// For internal nodes: the final/overflow child block. For leaf nodes: null.
    pub next_id: BlockId,
    /// Number of records (or child pointers) in this node.
    pub record_count: u32,
}

impl BTreeNodeHeader {
    /// Create a leaf node header with the given record count.
    pub const fn leaf(record_count: u32) -> Self {
        BTreeNodeHeader {
            next_id: BlockId::NULL,
            record_count,
        }
    }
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
