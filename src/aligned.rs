use std::ops::{Deref, DerefMut};

/// Bytes that end at a multiple of 32, because vectors that cross cache lines are slow on x86_64.
///
/// Aligning the end aligns the last part of the secret key, which is the one that matters the most.
#[derive(Debug)]
pub struct AlignedBytes {
    buffer: Vec<u8>,
    start: usize,
}

impl AlignedBytes {
    /// The parts, then zeros up to `len` bytes.
    pub fn new(len: usize, parts: &[&[u8]]) -> Self {
        let mut buffer = Vec::<u8>::with_capacity(len + 31);
        let start = buffer.as_ptr().wrapping_add(len).align_offset(32);
        buffer.resize(start, 0);
        parts.iter().for_each(|part| buffer.extend_from_slice(part));
        buffer.resize(start + len, 0);
        Self { buffer, start }
    }
}

impl Deref for AlignedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buffer[self.start..]
    }
}

impl DerefMut for AlignedBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buffer[self.start..]
    }
}

impl Clone for AlignedBytes {
    fn clone(&self) -> Self {
        Self::new(self.len(), &[self])
    }
}

impl PartialEq for AlignedBytes {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for AlignedBytes {}
