use std::{
    cmp::{Ordering, max},
    collections::{BinaryHeap, binary_heap::PeekMut},
    mem,
};

use bytes::{Buf, Bytes, BytesMut};

use crate::range_set::RangeSet;

/// Helper to assemble unordered stream frames into an ordered stream
#[derive(Debug, Default)]
pub(super) struct Assembler {
    state: State,
    data: BinaryHeap<Buffer>,
    /// Total number of buffered bytes, including duplicates in ordered mode.
    buffered: usize,
    /// Estimated number of allocated bytes, will never be less than `buffered`.
    allocated: usize,
    /// Number of bytes read by the application. When only ordered reads have been used, this is the
    /// length of the contiguous prefix of the stream which has been consumed by the application,
    /// aka the stream offset.
    bytes_read: u64,
    end: u64,
    /// XRAY-PATCH §42: chunks pushed since the last compaction
    added: usize,
    /// XRAY-PATCH 47: the last bytes `insert_copy` took, and room for the next.
    tail: Tail,
    /// XRAY-PATCH 47: what the chunks keep of their buffers beside their bytes.
    pinned: usize,
}

/// XRAY-PATCH 47: a buffer of the stream's own its data is copied into.
#[derive(Debug, Default)]
struct Tail {
    offset: u64,
    bytes: BytesMut,
    size: usize,
}

impl Tail {
    fn end(&self) -> u64 {
        self.offset + self.bytes.len() as u64
    }

    fn room(&self) -> usize {
        self.bytes.capacity() - self.bytes.len()
    }

    fn release(&mut self) {
        *self = Self {
            offset: self.end(),
            ..Self::default()
        };
    }
}

impl Assembler {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Reset to the initial state
    pub(super) fn reinit(&mut self) {
        *self = Self::default();
    }

    pub(super) fn ensure_ordering(&mut self, ordered: bool) -> Result<(), IllegalOrderedRead> {
        if ordered && !self.state.is_ordered() {
            return Err(IllegalOrderedRead);
        } else if !ordered && self.state.is_ordered() {
            // Enter unordered mode
            self.push_tail(0);
            if !self.data.is_empty() {
                // Get rid of possible duplicates
                self.defragment();
            }
            let mut recvd = RangeSet::new();
            recvd.insert(0..self.bytes_read);
            for chunk in &self.data {
                recvd.insert(chunk.offset..chunk.offset + chunk.bytes.len() as u64);
            }
            self.state = State::Unordered { recvd };
        }
        Ok(())
    }

    /// The memory the unread data takes.
    pub(super) fn memory(&self) -> usize {
        let buffers = self.data.len() + (self.tail.size > 0) as usize;
        let chunks = self.data.capacity() * mem::size_of::<Buffer>() + buffers * SHARED;
        self.buffered + self.pinned + self.tail.size + chunks
    }

    fn starts_with_a_chunk(&self) -> bool {
        self.data.peek().is_some_and(|chunk| {
            let end = chunk.offset + chunk.bytes.len() as u64;
            chunk.offset <= self.bytes_read && self.bytes_read < end
        })
    }

    pub(super) fn has_next(&self) -> bool {
        let tail = (!self.tail.bytes.is_empty()).then_some(self.tail.offset);
        let first = self.data.peek().map(|chunk| chunk.offset);
        (first.into_iter().chain(tail)).any(|offset| offset <= self.bytes_read)
    }

    /// Get the the next chunk
    pub(super) fn read(&mut self, max_length: usize, ordered: bool) -> Option<Chunk> {
        if !ordered || self.tail.offset <= self.bytes_read && !self.starts_with_a_chunk() {
            self.push_tail(0);
        }
        if self.data.is_empty() && self.tail.bytes.is_empty() {
            self.tail.release();
            self.data.shrink_to(KEPT_EMPTY);
        }
        loop {
            let mut chunk = self.data.peek_mut()?;

            if ordered {
                if chunk.offset > self.bytes_read {
                    // Next chunk is after current read index
                    return None;
                } else if (chunk.offset + chunk.bytes.len() as u64) <= self.bytes_read {
                    // Next chunk is useless as the read index is beyond its end
                    self.buffered -= chunk.bytes.len();
                    self.allocated -= chunk.allocation_size;
                    self.pinned -= chunk.pinned as usize;
                    PeekMut::pop(chunk);
                    continue;
                }

                // Determine `start` and `len` of the slice of useful data in chunk
                let start = (self.bytes_read - chunk.offset) as usize;
                if start > 0 {
                    chunk.bytes.advance(start);
                    chunk.offset += start as u64;
                    chunk.pinned += start as u32;
                    self.buffered -= start;
                    self.pinned += start;
                }
            }

            return Some(if max_length < chunk.bytes.len() {
                self.bytes_read += max_length as u64;
                let offset = chunk.offset;
                chunk.offset += max_length as u64;
                chunk.pinned += max_length as u32;
                self.buffered -= max_length;
                self.pinned += max_length;
                Chunk::new(offset, chunk.bytes.split_to(max_length))
            } else {
                self.bytes_read += chunk.bytes.len() as u64;
                self.buffered -= chunk.bytes.len();
                self.allocated -= chunk.allocation_size;
                self.pinned -= chunk.pinned as usize;
                let chunk = PeekMut::pop(chunk);
                Chunk::new(chunk.offset, chunk.bytes)
            });
        }
    }

    /// Copy fragmented chunk data to new chunks backed by a single buffer
    ///
    /// This makes sure we're not unnecessarily holding on to many larger allocations.
    /// We merge contiguous chunks in the process of doing so.
    fn defragment(&mut self) {
        // Chunks smaller than min_chunk_size are merged regardless of fragmentation
        let min_chunk_size = max(self.buffered.div_ceil(MAX_CHUNKS), MIN_RETAINED_CHUNK_SIZE);
        let new = BinaryHeap::with_capacity(self.data.len());
        let old = mem::replace(&mut self.data, new);
        let mut buffers = old.into_sorted_vec();
        self.buffered = 0;
        self.pinned = 0;
        let mut offset = 0;
        for chunk in buffers.iter_mut().rev() {
            chunk.try_mark_defragment(offset);
            let size = chunk.bytes.len();
            offset = chunk.offset + size as u64;
            self.buffered += size;
        }
        self.allocated = self.buffered;
        // XRAY-PATCH 47: each span has a buffer of its own, not to keep that of the others.
        let mut span: Vec<Buffer> = Vec::new();
        let mut size = 0;
        let merge = |span: &mut Vec<Buffer>, size: &mut usize| {
            let first = span.first()?.offset;
            let mut buffer = BytesMut::with_capacity(mem::take(size));
            for chunk in span.drain(..) {
                buffer.extend_from_slice(&chunk.bytes);
            }
            Some(Buffer::new_defragmented(first, buffer.freeze()))
        };
        for chunk in buffers.into_iter().rev() {
            // bytes might be empty after try_mark_defragment
            if chunk.bytes.is_empty() {
                continue;
            }
            if chunk.defragmented && chunk.bytes.len() >= min_chunk_size {
                self.pinned += chunk.pinned as usize;
                self.data.push(chunk);
                continue;
            }
            // Overlap is resolved by try_mark_defragment
            let follows = |last: &Buffer| last.offset + last.bytes.len() as u64 == chunk.offset;
            if !span.last().is_some_and(follows) {
                self.data.extend(merge(&mut span, &mut size));
            }
            size += chunk.bytes.len();
            span.push(chunk);
        }
        self.data.extend(merge(&mut span, &mut size));
    }

    // Note: If a packet contains many frames from the same stream, the estimated over-allocation
    // will be much higher because we are counting the same allocation multiple times.
    pub(super) fn insert(
        &mut self,
        mut offset: u64,
        mut bytes: Bytes,
        allocation_size: usize,
    ) -> Result<(), TooManyChunks> {
        debug_assert!(
            bytes.len() <= allocation_size,
            "allocation_size less than bytes.len(): {:?} < {:?}",
            allocation_size,
            bytes.len()
        );
        self.end = self.end.max(offset + bytes.len() as u64);
        if let State::Unordered { ref mut recvd } = self.state {
            // Discard duplicate data
            for duplicate in recvd.replace(offset..offset + bytes.len() as u64) {
                if duplicate.start > offset {
                    let buffer = Buffer::new(
                        offset,
                        bytes.split_to((duplicate.start - offset) as usize),
                        allocation_size,
                    );
                    self.buffered += buffer.bytes.len();
                    self.allocated += buffer.allocation_size;
                    self.data.push(buffer);
                    self.added += 1;
                    offset = duplicate.start;
                }
                bytes.advance((duplicate.end - offset) as usize);
                offset = duplicate.end;
            }
        } else if offset < self.bytes_read {
            if (offset + bytes.len() as u64) <= self.bytes_read {
                return Ok(());
            } else {
                let diff = self.bytes_read - offset;
                offset += diff;
                bytes.advance(diff as usize);
            }
        }

        // No early return when empty: the dedup loop above may already have pushed chunks.
        if !bytes.is_empty() {
            let buffer = Buffer::new(offset, bytes, allocation_size);
            self.buffered += buffer.bytes.len();
            self.allocated += buffer.allocation_size;
            self.data.push(buffer);
            self.added += 1;
        }
        self.compact(3, 2)
    }

    /// XRAY-PATCH 47: `insert` of a copy, into the stream's own buffers.
    pub(super) fn insert_copy(&mut self, offset: u64, bytes: &[u8]) -> Result<(), TooManyChunks> {
        if let State::Unordered { .. } = self.state {
            return self.insert(offset, Bytes::copy_from_slice(bytes), bytes.len());
        }
        self.end = self.end.max(offset + bytes.len() as u64);
        let read = self.bytes_read.saturating_sub(offset) as usize;
        let bytes = bytes.get(read..).unwrap_or_default();
        if bytes.is_empty() {
            return Ok(());
        }
        let offset = offset + read as u64;
        let follows = offset == self.tail.end();
        if !follows || self.tail.room() < bytes.len() {
            let size = match follows {
                true => (2 * self.tail.size).clamp(bytes.len(), MAX_TAIL.max(bytes.len())),
                false => bytes.len(),
            };
            self.push_tail(self.tail.size - self.tail.bytes.len());
            self.tail = Tail {
                offset,
                bytes: BytesMut::with_capacity(size),
                size,
            };
        }
        self.tail.bytes.extend_from_slice(bytes);
        self.compact(1, 5)
    }

    /// XRAY-PATCH 47: `insert_copy` for a short stream that no account counts.
    pub(super) fn insert_uncounted(&mut self, at: u64, bytes: &[u8]) -> Result<(), TooManyChunks> {
        self.insert_copy(at, bytes)?;
        if self.data.len() > 2 * MAX_UNCOUNTED_CHUNKS {
            self.defragment();
            if self.data.len() > MAX_UNCOUNTED_CHUNKS {
                return Err(TooManyChunks);
            }
        }
        Ok(())
    }

    fn push_tail(&mut self, pinned: usize) {
        if self.tail.bytes.is_empty() {
            return;
        }
        let bytes = self.tail.bytes.split().freeze();
        let offset = self.tail.offset;
        self.tail.offset += bytes.len() as u64;
        self.buffered += bytes.len();
        let allocated = bytes.len() + mem::size_of::<Buffer>();
        self.allocated += allocated;
        let mut buffer = Buffer::new(offset, bytes, allocated);
        buffer.pinned = pinned as u32;
        self.pinned += pinned;
        self.data.push(buffer);
        self.added += 1;
    }

    /// Defragments once more than `most / of` of the buffered bytes is allocated
    /// beside them.
    fn compact(&mut self, most: usize, of: usize) -> Result<(), TooManyChunks> {
        // `self.buffered` also counts duplicate bytes, therefore we use
        // `self.end - self.bytes_read` as an upper bound of buffered unique
        // bytes. This will cause a defragmentation if the amount of duplicate
        // bytes exceedes a proportion of the receive window size.
        let buffered = self.buffered.min((self.end - self.bytes_read) as usize);
        let over_allocation = self.allocated - buffered;
        // Rationale: on the one hand, we want to defragment rarely, ideally never
        // in non-pathological scenarios. However, a pathological or malicious
        // peer could send us one-byte frames, and since we use reference-counted
        // buffers in order to prevent copying, this could result in keeping a lot
        // of memory allocated. This limits over-allocation in proportion to the
        // buffered data. The constants are chosen somewhat arbitrarily and try to
        // balance between defragmentation overhead and over-allocation.
        let threshold = 32768.max(buffered / of * most);
        // Small gapped frames hold over-allocation below the threshold, so bound the count too.
        // XRAY-PATCH §42: a compaction costs as much as there are chunks, so it waits for a
        // share of them to be new.
        let worthwhile = self.added >= self.data.len() / 8;
        if over_allocation > threshold && worthwhile || self.data.len() > COMPACT_THRESHOLD {
            self.defragment();
            self.added = 0;
            if self.data.len() > MAX_CHUNKS {
                return Err(TooManyChunks);
            }
        }

        Ok(())
    }

    /// Number of bytes consumed by the application
    pub(super) fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Discard all buffered data
    pub(super) fn clear(&mut self) {
        self.data = BinaryHeap::new();
        if let State::Unordered { recvd } = &mut self.state {
            *recvd = RangeSet::new();
        }
        self.tail.release();
        self.buffered = 0;
        self.allocated = 0;
        self.pinned = 0;
    }
}

/// A chunk of data from the receive stream
#[derive(Debug, PartialEq, Eq)]
pub struct Chunk {
    /// The offset in the stream
    pub offset: u64,
    /// The contents of the chunk
    pub bytes: Bytes,
}

impl Chunk {
    fn new(offset: u64, bytes: Bytes) -> Self {
        Self { offset, bytes }
    }
}

#[derive(Debug, Eq)]
struct Buffer {
    offset: u64,
    bytes: Bytes,
    /// Size of the allocation behind `bytes`, if `defragmented == false`.
    /// Otherwise this will be set to `bytes.len()` by `try_mark_defragment`.
    /// Will never be less than `bytes.len()`.
    allocation_size: usize,
    defragmented: bool,
    /// XRAY-PATCH 47: what the buffer of `bytes` has beside them.
    pinned: u32,
}

impl Buffer {
    /// Constructs a new fragmented Buffer
    fn new(offset: u64, bytes: Bytes, allocation_size: usize) -> Self {
        Self {
            offset,
            bytes,
            allocation_size,
            defragmented: false,
            pinned: 0,
        }
    }

    /// Constructs a new defragmented Buffer
    fn new_defragmented(offset: u64, bytes: Bytes) -> Self {
        let allocation_size = bytes.len();
        Self {
            offset,
            bytes,
            allocation_size,
            defragmented: true,
            pinned: 0,
        }
    }

    /// Discards data before `offset` and flags `self` as defragmented if it has good utilization
    fn try_mark_defragment(&mut self, offset: u64) {
        let duplicate = offset.saturating_sub(self.offset) as usize;
        self.offset = self.offset.max(offset);
        if duplicate >= self.bytes.len() {
            // All bytes are duplicate
            self.bytes = Bytes::new();
            self.defragmented = true;
            self.allocation_size = 0;
            return;
        }
        self.bytes.advance(duplicate);
        self.pinned += duplicate as u32;
        // Make sure that fragmented buffers with high utilization become defragmented and
        // defragmented buffers remain defragmented
        self.defragmented = self.defragmented || self.bytes.len() * 6 / 5 >= self.allocation_size;
        // XRAY-PATCH 47: one cut again and again is copied before it keeps more than its bytes.
        self.defragmented &= self.pinned as usize <= self.bytes.len();
        if self.defragmented {
            // Make sure that defragmented buffers do not contribute to over-allocation
            self.allocation_size = self.bytes.len();
        }
    }
}

impl Ord for Buffer {
    // Invert ordering based on offset (max-heap, min offset first),
    // prioritize longer chunks at the same offset.
    fn cmp(&self, other: &Self) -> Ordering {
        self.offset
            .cmp(&other.offset)
            .reverse()
            .then(self.bytes.len().cmp(&other.bytes.len()))
    }
}

impl PartialOrd for Buffer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Buffer {
    fn eq(&self, other: &Self) -> bool {
        (self.offset, self.bytes.len()) == (other.offset, other.bytes.len())
    }
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Ordered,
    Unordered {
        /// The set of offsets that have been received from the peer, including portions not yet
        /// read by the application.
        recvd: RangeSet,
    },
}

impl State {
    fn is_ordered(&self) -> bool {
        matches!(self, Self::Ordered)
    }
}

/// Error indicating that an ordered read was performed on a stream after an unordered read
#[derive(Debug)]
pub struct IllegalOrderedRead;

/// Error indicating that too many chunks are buffered due to maliciously small/gapped frames
#[derive(Debug)]
pub(crate) struct TooManyChunks;

/// Bound on the number of distinct spans kept for a stream
///
/// Independent of how much memory those spans over-allocate. A frame is rejected only
/// if compaction cannot get the count back down to this.
const MAX_CHUNKS: usize = 16 * 1024;

/// XRAY-PATCH 47: the most distinct spans of a stream that no account counts.
const MAX_UNCOUNTED_CHUNKS: usize = 256;

/// XRAY-PATCH 47: what `Bytes` keeps on the heap beside a buffer.
const SHARED: usize = 48;

/// XRAY-PATCH 47: for how many chunks a stream with nothing unread keeps room.
const KEPT_EMPTY: usize = 64;

/// XRAY-PATCH 47: the most a buffer of a stream's own holds.
const MAX_TAIL: usize = 32 * 1024;

/// Minimum size of a defragmented chunk that is retained without coalescing.
///
/// Chunks below this size will be copied on every compaction. 128 bytes balances
/// being cheap to copy while reducing the overhead of many small buffer nodes.
const MIN_RETAINED_CHUNK_SIZE: usize = 128;

/// Chunk count past which `insert` compacts before deciding whether to reject
///
/// Above `MAX_CHUNKS` so a flood of mergeable frames cannot force a defragmentation
/// per frame.
const COMPACT_THRESHOLD: usize = 2 * MAX_CHUNKS;

#[cfg(test)]
mod test {
    use super::*;
    use assert_matches::assert_matches;
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    use std::alloc::{GlobalAlloc, Layout, System};

    #[test]
    fn assemble_ordered() {
        let mut x = Assembler::new();
        assert_matches!(next(&mut x, 32), None);
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        assert_matches!(next(&mut x, 1), Some(ref y) if &y[..] == b"1");
        assert_matches!(next(&mut x, 3), Some(ref y) if &y[..] == b"23");
        x.insert(3, Bytes::from_static(b"456"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"456");
        x.insert(6, Bytes::from_static(b"789"), 3).unwrap();
        x.insert(9, Bytes::from_static(b"10"), 2).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"789");
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"10");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_unordered() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        x.insert(3, Bytes::from_static(b"456"), 3).unwrap();
        assert_matches!(next(&mut x, 32), None);
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"456");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_duplicate() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_duplicate_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contained() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contained_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contains() {
        let mut x = Assembler::new();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_contains_compact() {
        let mut x = Assembler::new();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"12345"), 5).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"12345");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_overlapping() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 3).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 3).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123");
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"4");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_overlapping_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"123"), 4).unwrap();
        x.insert(1, Bytes::from_static(b"234"), 4).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"1234");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_complex() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"1"), 1).unwrap();
        x.insert(2, Bytes::from_static(b"3"), 1).unwrap();
        x.insert(4, Bytes::from_static(b"5"), 1).unwrap();
        x.insert(0, Bytes::from_static(b"123456"), 6).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123456");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_complex_compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"1"), 1).unwrap();
        x.insert(2, Bytes::from_static(b"3"), 1).unwrap();
        x.insert(4, Bytes::from_static(b"5"), 1).unwrap();
        x.insert(0, Bytes::from_static(b"123456"), 6).unwrap();
        x.defragment();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"123456");
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn assemble_old() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"1234"), 4).unwrap();
        assert_matches!(next(&mut x, 32), Some(ref y) if &y[..] == b"1234");
        x.insert(0, Bytes::from_static(b"1234"), 4).unwrap();
        assert_matches!(next(&mut x, 32), None);
    }

    #[test]
    fn compact() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"abc"), 4).unwrap();
        x.insert(3, Bytes::from_static(b"def"), 4).unwrap();
        x.insert(9, Bytes::from_static(b"jkl"), 4).unwrap();
        x.insert(12, Bytes::from_static(b"mno"), 4).unwrap();
        x.defragment();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(0, Bytes::from_static(b"abcdef"))
        );
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(9, Bytes::from_static(b"jklmno"))
        );
    }

    #[test]
    fn defrag_with_missing_prefix() {
        let mut x = Assembler::new();
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        x.defragment();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(3, Bytes::from_static(b"def"))
        );
    }

    #[test]
    fn defrag_read_chunk() {
        let mut x = Assembler::new();
        x.insert(3, Bytes::from_static(b"def"), 4).unwrap();
        x.insert(0, Bytes::from_static(b"abc"), 4).unwrap();
        x.insert(7, Bytes::from_static(b"hij"), 4).unwrap();
        x.insert(11, Bytes::from_static(b"lmn"), 4).unwrap();
        x.defragment();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"abcdef");
        x.insert(5, Bytes::from_static(b"fghijklmn"), 9).unwrap();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"ghijklmn");
        x.insert(13, Bytes::from_static(b"nopq"), 4).unwrap();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"opq");
        x.insert(15, Bytes::from_static(b"pqrs"), 4).unwrap();
        assert_matches!(x.read(usize::MAX, true), Some(ref y) if &y.bytes[..] == b"rs");
        assert_matches!(x.read(usize::MAX, true), None);
    }

    #[test]
    fn unordered_happy_path() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(0, Bytes::from_static(b"abc"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(3, Bytes::from_static(b"def"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
    }

    #[test]
    fn unordered_dedup() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(3, Bytes::from_static(b"def"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(0, Bytes::from_static(b"a"), 1).unwrap();
        x.insert(0, Bytes::from_static(b"abcdefghi"), 9).unwrap();
        x.insert(0, Bytes::from_static(b"abcd"), 4).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(0, Bytes::from_static(b"a"))
        );
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(1, Bytes::from_static(b"bc"))
        );
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(6, Bytes::from_static(b"ghi"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(8, Bytes::from_static(b"ijkl"), 4).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(9, Bytes::from_static(b"jkl"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(12, Bytes::from_static(b"mno"), 3).unwrap();
        assert_eq!(
            next_unordered(&mut x),
            Chunk::new(12, Bytes::from_static(b"mno"))
        );
        assert_eq!(x.read(usize::MAX, false), None);
        x.insert(2, Bytes::from_static(b"cde"), 3).unwrap();
        assert_eq!(x.read(usize::MAX, false), None);
    }

    #[test]
    fn chunks_dedup() {
        let mut x = Assembler::new();
        x.insert(3, Bytes::from_static(b"def"), 3).unwrap();
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(0, Bytes::from_static(b"a"), 1).unwrap();
        x.insert(1, Bytes::from_static(b"bcdefghi"), 9).unwrap();
        x.insert(0, Bytes::from_static(b"abcd"), 4).unwrap();
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(0, Bytes::from_static(b"abcd")))
        );
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(4, Bytes::from_static(b"efghi")))
        );
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(8, Bytes::from_static(b"ijkl"), 4).unwrap();
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(9, Bytes::from_static(b"jkl")))
        );
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(12, Bytes::from_static(b"mno"), 3).unwrap();
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(12, Bytes::from_static(b"mno")))
        );
        assert_eq!(x.read(usize::MAX, true), None);
        x.insert(2, Bytes::from_static(b"cde"), 3).unwrap();
        assert_eq!(x.read(usize::MAX, true), None);
    }

    #[test]
    fn ordered_eager_discard() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        assert_eq!(x.data.len(), 1);
        assert_eq!(
            x.read(usize::MAX, true),
            Some(Chunk::new(0, Bytes::from_static(b"abc")))
        );
        x.insert(0, Bytes::from_static(b"ab"), 2).unwrap();
        assert_eq!(x.data.len(), 0);
        x.insert(2, Bytes::from_static(b"cd"), 2).unwrap();
        assert_eq!(
            x.data.peek(),
            Some(&Buffer::new(3, Bytes::from_static(b"d"), 2))
        );
    }

    #[test]
    fn ordered_insert_unordered_read() {
        let mut x = Assembler::new();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        x.insert(0, Bytes::from_static(b"abc"), 3).unwrap();
        x.ensure_ordering(false).unwrap();
        assert_eq!(
            x.read(3, false),
            Some(Chunk::new(0, Bytes::from_static(b"abc")))
        );
        assert_eq!(x.read(3, false), None);
    }

    #[test]
    fn ordered_lossless_stream_is_not_rejected() {
        const FRAME_LEN: usize = 32;

        let mut x = Assembler::new();
        let data = Bytes::from(vec![0; FRAME_LEN]);
        let mut offset = 0u64;
        while offset < (2 * COMPACT_THRESHOLD * FRAME_LEN) as u64 {
            x.insert(offset, data.clone(), FRAME_LEN)
                .expect("contiguous lossless data must not be rejected");
            offset += FRAME_LEN as u64;
        }
    }

    #[test]
    fn defrag_respects_max_chunks_at_rounding_boundary() {
        let mut x = Assembler::new();
        let data = Bytes::from(vec![0; MIN_RETAINED_CHUNK_SIZE]);
        let mut offset = 0;
        // Fill with minimium sized chunks.
        for _ in 0..MAX_CHUNKS {
            x.insert(offset, data.clone(), data.len()).unwrap();
            offset += data.len() as u64;
        }
        // Add 1 extra chunk, defragment must coalesce the previous
        // chunks to stay within MAX_CHUNKS
        x.insert(offset, Bytes::from_static(b"x"), 1).unwrap();
        x.defragment();
        assert!(x.data.len() <= MAX_CHUNKS);
    }

    #[test]
    fn every_other_packet_of_a_window_lost_is_not_rejected() {
        const PACKET: usize = 1200;
        const WINDOW: usize = 16 << 20;
        let mut x = Assembler::new();
        let data = Bytes::from(vec![0; PACKET]);
        for offset in (PACKET..WINDOW).step_by(2 * PACKET) {
            x.insert(offset as u64, data.clone(), PACKET).unwrap();
        }
        for offset in (0..WINDOW).step_by(2 * PACKET) {
            x.insert(offset as u64, data.clone(), PACKET).unwrap();
        }
        let mut read = 0;
        while let Some(bytes) = next(&mut x, usize::MAX) {
            read += bytes.len();
        }
        assert!(read >= WINDOW);
    }

    #[test]
    fn tiny_frames_do_not_compact_a_full_buffer_every_few_packets() {
        let mut x = Assembler::new();
        for i in 0..MAX_CHUNKS as u64 - 1 {
            x.insert(1 + i * 4, Bytes::from_static(b"abc"), 3).unwrap();
        }
        let (mut compactions, frames) = (0, MAX_CHUNKS);
        for _ in 0..frames {
            let allocated = x.allocated;
            x.insert(1, Bytes::from_static(b"a"), 1200).unwrap();
            compactions += usize::from(x.allocated < allocated);
        }
        assert!((1..=8).contains(&compactions), "{compactions} compactions");
        assert!(x.allocated - x.buffered <= (x.data.len() / 8 + 1) * 1200);
    }

    #[test]
    fn bounded_chunks_under_low_over_allocation() {
        // Gapped frames whose `allocation_size` equals their length hold
        // `over_allocation` at zero, so that trigger never fires.
        let mut x = Assembler::new();
        // Withhold offset 0 so an ordered reader can never drain anything.
        let mut offset = 1u64;
        let mut result = Ok(());
        for _ in 0..(MAX_CHUNKS * 8) {
            result = x.insert(offset, Bytes::from_static(b"gap"), 3);
            if result.is_err() {
                break;
            }
            offset += 3 + 1; // 3 data bytes, 1 byte gap
        }
        assert_matches!(result, Err(TooManyChunks));
        assert!(
            x.data.len() <= COMPACT_THRESHOLD + 1,
            "chunk count {} exceeded the bound",
            x.data.len()
        );
    }

    #[test]
    fn bounded_chunks_unordered_overlap_flood() {
        // Overlapping frames whose tail is already received: the dedup loop pushes
        // the fresh head byte and leaves `bytes` empty, and `end` never rises, so
        // the flood costs the peer no flow control.
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        let top = 1_000_000u64;
        x.insert(top, Bytes::from_static(b"ab"), 2).unwrap();
        for k in 0..(4 * MAX_CHUNKS as u64) {
            x.insert(top - k - 1, Bytes::from_static(b"ab"), 2).unwrap();
            assert!(
                x.data.len() <= COMPACT_THRESHOLD + 1,
                "chunk count {} exceeded the bound at k={k}",
                x.data.len()
            );
        }
    }

    #[test]
    fn bounded_chunks_duplicate_flood() {
        // Duplicates against a stream already at the cap. Ordered mode does not dedup,
        // so each one pushes a chunk; they must not be rejected, or compact every frame.
        let mut x = Assembler::new();
        // Withhold offset 0 so nothing can be drained.
        for i in 0..MAX_CHUNKS as u64 {
            x.insert(1 + i * 4, Bytes::from_static(b"abc"), 3).unwrap();
        }
        let mut max_len = x.data.len();
        for _ in 0..(3 * MAX_CHUNKS) {
            x.insert(1, Bytes::from_static(b"abc"), 3)
                .expect("duplicate flood must not be rejected");
            max_len = max_len.max(x.data.len());
            assert!(
                x.data.len() <= COMPACT_THRESHOLD + 1,
                "chunk count {} exceeded the bound",
                x.data.len()
            );
        }
        // Compacting on every frame would pin the count at `MAX_CHUNKS`.
        assert!(
            max_len > MAX_CHUNKS,
            "buffer compacted on every frame (max observed len {max_len})"
        );
    }

    fn next_unordered(x: &mut Assembler) -> Chunk {
        x.read(usize::MAX, false).unwrap()
    }

    fn next(x: &mut Assembler, size: usize) -> Option<Bytes> {
        x.read(size, true).map(|chunk| chunk.bytes)
    }

    #[test]
    fn copied_data_is_read_in_order_and_holds_little_more_than_its_size() {
        let source: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
        for (most, order) in [(1200, 1), (1200, 7), (3, 1), (3, 64)] {
            let mut x = Assembler::new();
            let batches: Vec<_> = (0..source.len()).step_by(most).collect();
            let mut read = Vec::new();
            for group in batches.chunks(order) {
                for &at in group.iter().rev() {
                    let end = source.len().min(at + most);
                    x.insert_copy(at as u64, &source[at..end]).unwrap();
                }
                let held: usize = x.data.iter().map(|b| b.allocation_size).sum();
                let held = held + x.tail.bytes.capacity();
                let unread = x.end - x.bytes_read;
                assert!(
                    held <= unread as usize * 6 / 5 + 64 * 1024,
                    "{held} {unread}"
                );
                while x.end > 200_000 {
                    let Some(chunk) = x.read(50_000, true) else {
                        break;
                    };
                    read.extend_from_slice(&chunk.bytes);
                }
            }
            assert!(read == source, "{most} {order}");
            assert_eq!(
                (x.buffered, x.allocated, x.tail.bytes.capacity()),
                (0, 0, 0)
            );
        }
    }

    #[test]
    fn slices_and_copies_of_one_stream_mix() {
        let source: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        for order in 1..5 {
            for copied in 0..64u32 {
                let mut x = Assembler::new();
                let mut read = Vec::new();
                let frames: Vec<usize> = (0..source.len()).step_by(1000).collect();
                for (group, frames) in frames.chunks(order).enumerate() {
                    for &at in frames.iter().rev().chain(&frames[..1]) {
                        let bytes = &source[at.saturating_sub(100)..at + 1000];
                        let offset = at.saturating_sub(100) as u64;
                        match copied >> ((at / 1000) % 6) & 1 {
                            1 => x.insert_copy(offset, bytes).unwrap(),
                            _ => (x.insert(offset, Bytes::copy_from_slice(bytes), bytes.len()))
                                .unwrap(),
                        }
                    }
                    if group % 3 == 0 {
                        while let Some(chunk) = x.read(700, true) {
                            read.extend_from_slice(&chunk.bytes);
                        }
                    }
                }
                while let Some(chunk) = x.read(usize::MAX, true) {
                    read.extend_from_slice(&chunk.bytes);
                }
                assert!(read == source, "{order} {copied:b}");
                assert_eq!((x.buffered, x.allocated), (0, 0));
            }
        }
    }

    #[test]
    fn a_read_without_a_tail_allocates_nothing() {
        let mut x = Assembler::new();
        for n in 0..8 {
            x.insert(3 * n, Bytes::from_static(b"123"), 3).unwrap();
        }
        let before = ALLOCATED.get();
        for _ in 0..8 {
            assert!(x.read(3, true).is_some());
        }
        assert!(x.read(3, true).is_none());
        assert_eq!(ALLOCATED.get() - before, 0);
    }

    #[test]
    fn memory_is_what_the_buffers_take() {
        const HOLE: u64 = 60;
        let bytes = [7; 2000];
        for (size, lost, late, twice) in [
            (1180, 0, 0, 0),
            (1180, 10, 6, 10),
            (1180, 100, 1, 0),
            (590, 3, 2, 1),
            (2, 50, u64::MAX, 0),
        ] {
            let mut rng = StdRng::seed_from_u64(7);
            let mut x = Assembler::new();
            let mut missing = std::collections::VecDeque::with_capacity(6000);
            let before = HEAP.get();
            let mut most = 0;
            for k in 0..6000 {
                let at = k * size;
                if k != HOLE && rng.random_range(0..100) < lost {
                    missing.push_back(at);
                } else if k != HOLE {
                    x.insert_copy(at, &bytes[..size as usize]).unwrap();
                }
                if rng.random_range(0..100) < twice {
                    let again = at.saturating_sub(3 * size + 5);
                    x.insert_copy(again, &bytes[..size as usize + 200]).unwrap();
                }
                if missing.len() as u64 > late {
                    let at = missing.pop_front().unwrap();
                    x.insert_copy(at, &bytes[..size as usize]).unwrap();
                }
                if rng.random_range(0..3) == 0 {
                    while x.read(usize::MAX, true).is_some() {}
                }
                let (heap, memory) = ((HEAP.get() - before) as usize, x.memory());
                assert!(heap <= memory, "{size}: {heap} {memory}");
                assert!(memory <= heap * 2 + 2048, "{size}: {heap} {memory}");
                most = most.max(memory);
            }
            assert!(most > 100 << 10, "{size}: {most}");
            x.clear();
            assert_eq!(x.memory(), 0);
        }
    }

    #[test]
    fn a_piece_cut_by_those_before_it_does_not_keep_its_buffer_uncounted() {
        const PIECE: u64 = 32 << 10;
        const LEFT: u64 = 200;
        let bytes = vec![7; PIECE as usize];
        let mut x = Assembler::new();
        let before = HEAP.get();
        let start = 400 * LEFT;
        for piece in 0..300 {
            x.insert_copy(start - piece * LEFT, &bytes).unwrap();
        }
        let (heap, memory) = ((HEAP.get() - before) as usize, x.memory());
        assert!(heap <= memory, "{heap} {memory}");
        assert!(heap < 1 << 20, "{heap}");
    }

    #[test]
    fn small_spans_left_by_a_compaction_do_not_keep_a_buffer_uncounted() {
        let before = HEAP.get();
        let streams: Vec<_> = (0..50)
            .map(|_| {
                let mut x = Assembler::new();
                for _ in 0..3000 {
                    x.insert_copy(1, &[7; 100]).unwrap();
                }
                x.defragment();
                x
            })
            .collect();
        let heap = (HEAP.get() - before) as usize;
        let own = streams.capacity() * mem::size_of::<Assembler>();
        let memory: usize = streams.iter().map(Assembler::memory).sum();
        assert!(heap <= memory + own, "{heap} {memory} {own}");
    }

    #[test]
    fn what_is_dropped_takes_no_memory() {
        let filled = || {
            let mut x = Assembler::new();
            for piece in 0..16_000 {
                x.insert_copy(1 + 2 * piece, &[7]).unwrap();
            }
            x
        };
        for (what, drop) in [
            ("clear", Assembler::clear as fn(&mut Assembler)),
            ("reinit", Assembler::reinit),
        ] {
            let before = HEAP.get();
            let mut x = filled();
            drop(&mut x);
            assert_eq!((HEAP.get() - before, x.memory()), (0, 0), "{what}");
        }
        let before = HEAP.get();
        let mut x = filled();
        x.ensure_ordering(false).unwrap();
        x.clear();
        assert_eq!(HEAP.get() - before, 0, "unordered");
    }

    #[test]
    fn what_no_account_counts_takes_little_whatever_its_gaps() {
        const LEN: u64 = 16 << 10;
        let before = HEAP.get();
        let mut most = 0;
        let mut fill = |gap: u64| {
            let mut x = Assembler::new();
            for k in 0..3 * LEN {
                let at = 1 + (LEN - 1 - k % LEN) / gap * gap;
                x.insert_uncounted(at, &[7])?;
                most = most.max(HEAP.get() - before);
            }
            x.insert_uncounted(0, &[7])?;
            let chunks = std::iter::from_fn(|| x.read(usize::MAX, true));
            Ok::<_, TooManyChunks>(chunks.map(|chunk| chunk.bytes.len()).sum::<usize>())
        };
        assert_matches!(fill(2), Err(TooManyChunks));
        assert_matches!(fill(100), Ok(2));
        assert_matches!(fill(1), Ok(len) if len as u64 == LEN + 1);
        assert!(most < 128 << 10, "{most}");
    }

    #[test]
    fn a_span_that_compactions_keep_does_not_keep_the_buffers_of_others() {
        let mut x = Assembler::new();
        let before = HEAP.get();
        let start = |span: u64| 100 + 200 * span;
        for span in 0..5000 {
            x.insert_copy(start(span), &[7; 100]).unwrap();
        }
        for span in 0..30 {
            x.insert_copy(start(span) + 100, &[7; 50]).unwrap();
            for again in 0..5000 {
                x.insert_copy(start(again) + 1, &[7]).unwrap();
            }
        }
        let (heap, memory) = ((HEAP.get() - before) as usize, x.memory());
        assert!(heap <= memory, "{heap} {memory}");
    }

    thread_local! {
        static ALLOCATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static HEAP: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    }

    struct Counting;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCATED.set(ALLOCATED.get() + 1);
            HEAP.set(HEAP.get() + layout.size() as isize);
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            HEAP.set(HEAP.get() - layout.size() as isize);
            unsafe { System.dealloc(at, layout) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;
}
