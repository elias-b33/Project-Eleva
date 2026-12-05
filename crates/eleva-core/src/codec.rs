use crate::error::CoreError;

/// Deterministic writer for **ELEVA Canonical Binary Encoding (ECBE)**.
#[derive(Debug, Default, Clone)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Writes a `u32` little-endian byte length followed by raw bytes.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| CoreError::Encoding("byte slice exceeds u32 length".into()))?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// Strict bounds-checked reader for **ELEVA Canonical Binary Encoding (ECBE)**.
///
/// Always checks declared lengths against protocol maximums *before* allocating memory,
/// and rejects unconsumed trailing bytes via [`Decoder::finish`].
pub struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    pub fn read_u8(&mut self, field: &'static str) -> Result<u8, CoreError> {
        if self.remaining() < 1 {
            return Err(CoreError::UnexpectedEof(field));
        }
        let v = self.input[self.offset];
        self.offset += 1;
        Ok(v)
    }

    pub fn read_u32(&mut self, field: &'static str) -> Result<u32, CoreError> {
        let bytes = self.read_fixed::<4>(field)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64(&mut self, field: &'static str) -> Result<u64, CoreError> {
        let bytes = self.read_fixed::<8>(field)?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_fixed<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], CoreError> {
        if self.remaining() < N {
            return Err(CoreError::UnexpectedEof(field));
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.input[self.offset..self.offset + N]);
        self.offset += N;
        Ok(out)
    }

    /// Reads a `u32`-length-prefixed byte vector, strictly enforcing `len <= max_len`
    /// before checking availability or allocating.
    pub fn read_bytes(
        &mut self,
        field: &'static str,
        max_len: usize,
    ) -> Result<Vec<u8>, CoreError> {
        let len = self.read_u32(field)? as usize;
        if len > max_len {
            return Err(CoreError::SizeLimitExceeded {
                field,
                actual: len,
                max: max_len,
            });
        }
        if self.remaining() < len {
            return Err(CoreError::UnexpectedEof(field));
        }
        let out = self.input[self.offset..self.offset + len].to_vec();
        self.offset += len;
        Ok(out)
    }

    /// Ensures all bytes have been consumed with zero trailing garbage.
    pub fn finish(self) -> Result<(), CoreError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(CoreError::TrailingBytes(rem));
        }
        Ok(())
    }
}

/// Trait implemented by all canonically serializable Eleva protocol structures.
pub trait CanonicalCodec: Sized {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError>;
    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError>;

    fn encode_canonical(&self) -> Result<Vec<u8>, CoreError> {
        let mut enc = Encoder::new();
        self.encode_to(&mut enc)?;
        Ok(enc.into_bytes())
    }

    fn decode_canonical(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut dec = Decoder::new(bytes);
        let value = Self::decode_from(&mut dec)?;
        dec.finish()?;
        Ok(value)
    }
}
