use crate::DSError;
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
