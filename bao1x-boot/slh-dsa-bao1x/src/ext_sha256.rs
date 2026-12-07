//! SHA-256 whose compression function can be replaced at run time.
//!
//! The hasher keeps its chaining value in software, so it is `Clone` (which the SLH-DSA hash suite
//! needs for its cached prefix state) and several hashers can be alive at once. Only the
//! compression function is delegated: a platform registers one with [`set_compress`], for example
//! a hardware SHA-256 engine. Until one is registered the software implementation of the `sha2`
//! crate is used, so the result is the same either way.

use core::fmt;
use core::sync::atomic::{AtomicPtr, Ordering};

use digest::{
    HashMarker, InvalidOutputSize, Output,
    array::Array,
    block_api::{
        AlgorithmName, Block, BlockSizeUser, Buffer, BufferKindUser, CtOutWrapper, Eager, OutputSizeUser,
        TruncSide, UpdateCore, VariableOutputCore,
    },
    typenum::{U32, U64, Unsigned},
};

/// A SHA-256 compression function: updates `state` with every 64-byte block of `blocks`, in order.
pub type Compress = fn(state: &mut [u32; 8], blocks: &[[u8; 64]]);

/// Initial chaining value of SHA-256 (FIPS 180-4, section 5.3.3).
const H0: [u32; 8] =
    [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

static COMPRESS: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Registers the compression function every hasher of this module uses from now on.
///
/// `compress` must compute exactly the SHA-256 compression function; callers are expected to check
/// it against [`software_compress`] before registering it.
pub fn set_compress(compress: Compress) { COMPRESS.store(compress as *mut (), Ordering::Release); }

/// The compression function of the `sha2` crate, as a reference for platform self-tests.
pub fn software_compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    sha2::block_api::compress256(state, blocks);
}

fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    let registered = COMPRESS.load(Ordering::Acquire);
    if registered.is_null() {
        software_compress(state, blocks);
    } else {
        // SAFETY: the only non-null value ever stored is a `Compress` function pointer, in
        // `set_compress`.
        let registered: Compress = unsafe { core::mem::transmute::<*mut (), Compress>(registered) };
        registered(state, blocks);
    }
}

/// Block-level SHA-256 state: the chaining value and the number of blocks absorbed.
#[derive(Clone)]
pub struct Sha256VarCore {
    state: [u32; 8],
    block_len: u64,
}

impl HashMarker for Sha256VarCore {}

impl BlockSizeUser for Sha256VarCore {
    type BlockSize = U64;
}

impl BufferKindUser for Sha256VarCore {
    type BufferKind = Eager;
}

impl UpdateCore for Sha256VarCore {
    #[inline]
    fn update_blocks(&mut self, blocks: &[Block<Self>]) {
        self.block_len += blocks.len() as u64;
        compress(&mut self.state, Array::cast_slice_to_core(blocks));
    }
}

impl OutputSizeUser for Sha256VarCore {
    type OutputSize = U32;
}

impl VariableOutputCore for Sha256VarCore {
    const TRUNC_SIDE: TruncSide = TruncSide::Left;

    #[inline]
    fn new(output_size: usize) -> Result<Self, InvalidOutputSize> {
        if output_size != 32 {
            return Err(InvalidOutputSize);
        }
        Ok(Self { state: H0, block_len: 0 })
    }

    #[inline]
    fn finalize_variable_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
        let bit_len = 8 * (buffer.get_pos() as u64 + Self::BlockSize::U64 * self.block_len);
        let state = &mut self.state;
        buffer.len64_padding_be(bit_len, |block| compress(state, &[block.0]));
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
    }
}

impl AlgorithmName for Sha256VarCore {
    #[inline]
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("Sha256") }
}

impl fmt::Debug for Sha256VarCore {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("Sha256VarCore { ... }") }
}

digest::buffer_fixed!(
    /// SHA-256 hasher with a replaceable compression function.
    pub struct Sha256(CtOutWrapper<Sha256VarCore, U32>);
    oid: "2.16.840.1.101.3.4.2.1";
    impl: BaseFixedTraits AlgorithmName Default Clone HashMarker Reset FixedOutputReset;
);

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use digest::Digest;

    use super::*;

    static BLOCKS: AtomicUsize = AtomicUsize::new(0);

    fn counting_compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        BLOCKS.fetch_add(blocks.len(), Ordering::Relaxed);
        software_compress(state, blocks);
    }

    /// Lengths around the block and padding boundaries, hashed in one piece and in two.
    #[test]
    fn matches_sha2_with_and_without_a_registered_function() {
        let data: [u8; 200] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        for registered in [false, true] {
            if registered {
                set_compress(counting_compress);
            }
            for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 200] {
                let expected = sha2::Sha256::digest(&data[..len]);
                assert_eq!(Sha256::digest(&data[..len]), expected, "one piece, {len} bytes");
                let mut split = Sha256::new();
                split.update(&data[..len / 3]);
                let mut copy = split.clone();
                copy.update(&data[len / 3..len]);
                assert_eq!(copy.finalize(), expected, "cloned and split, {len} bytes");
            }
        }
        assert!(BLOCKS.load(Ordering::Relaxed) > 0, "the registered function was never called");
    }
}
