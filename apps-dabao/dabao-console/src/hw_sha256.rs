//! SHA-256 compression on the chip's hash engine (SCE COMBOHASH), for SLH-DSA.
//!
//! The engine keeps its chaining value in the `HOUT` segment of the SCE memory and reloads it from
//! there at the start of every run that is not flagged as the first one. So a run can continue from
//! any chaining value: write it to `HOUT`, run over the message blocks, read `HOUT` back. That
//! makes the engine usable as a plain compression function, with the hasher state held in
//! software, which SLH-DSA needs (it clones a prefix state for every hash).
//!
//! This process maps the engine's register page and the SCE memory page itself. Nothing else in
//! the Dabao image uses the hash engine once Xous runs; a second user would need a service in
//! front of it. All access goes through one mutex, because the shell and the token service sign
//! from different threads.

use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use bao1x_api::sce::combohash::{HashFunction, Opt3SwapEndian};
use slh_dsa::ext_sha256;
use utralib::{CSR, utra};

/// Initial chaining value of SHA-256 (FIPS 180-4, section 5.3.3).
const H0: [u32; 8] =
    [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];
const PAGE: usize = 4096;
const BLOCK: usize = 64;
/// Blocks the `MSG` segment holds, and so the most one run can take.
const MSG_BLOCKS: usize = utralib::HW_SEG_MSG_MEM_LEN / BLOCK;
/// The SCE memory starts at the `LKEY` segment; `MSG` and `HOUT` are in its first page.
const SEG_PAGE_BASE: usize = utralib::HW_SEG_LKEY_MEM;
const MSG_OFFSET: usize = utralib::HW_SEG_MSG_MEM - SEG_PAGE_BASE;
const HOUT_OFFSET: usize = utralib::HW_SEG_HOUT_MEM - SEG_PAGE_BASE;

struct Engine {
    csr: CSR<u32>,
    segments: *mut u8,
}

// SAFETY: the pointers refer to pages mapped for the life of the process, and an `Engine` is only
// reached through the mutex in `ENGINE`.
unsafe impl Send for Engine {}

static ENGINE: OnceLock<Mutex<Engine>> = OnceLock::new();
static BLOCKS: AtomicU32 = AtomicU32::new(0);

/// Why the hash engine is not in use.
#[derive(Debug)]
pub enum InitError {
    /// A page of the engine could not be mapped (another process may hold it).
    Map(xous::Error),
    /// The engine's output differed from the software compression function.
    SelfTest,
}

/// SHA-256 blocks compressed on the hash engine since start-up (wraps at 2^32).
pub fn blocks() -> u32 { BLOCKS.load(Ordering::Relaxed) }

/// Whether SLH-DSA's SHA-256 runs on the hash engine.
pub fn active() -> bool { ENGINE.get().is_some() }

fn map(physical: usize) -> Result<*mut u8, InitError> {
    xous::map_memory(
        xous::MemoryAddress::new(physical),
        None,
        PAGE,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .map(|range| range.as_mut_ptr())
    .map_err(InitError::Map)
}

impl Engine {
    fn map() -> Result<Self, InitError> {
        let csr = CSR::new(map(utra::combohash::HW_COMBOHASH_BASE)?.cast::<u32>());
        Ok(Self { csr, segments: map(SEG_PAGE_BASE)? })
    }

    /// Runs the engine over `blocks` (at most `MSG_BLOCKS`), continuing from `state`.
    fn run(&mut self, state: &mut [u32; 8], blocks: &[[u8; BLOCK]]) { self.run_with(state, blocks, false) }

    /// As `run`; with `first` the engine starts from its own initial value instead of `state`.
    fn run_with(&mut self, state: &mut [u32; 8], blocks: &[[u8; BLOCK]], first: bool) {
        // SAFETY: both offsets and lengths lie inside the mapped SCE memory page, which is
        // word-aligned; the accesses are volatile because the engine reads and writes this memory
        // on its own. The memory takes 32-bit writes only: a byte write fills the whole word.
        unsafe {
            let hout = self.segments.add(HOUT_OFFSET).cast::<u32>();
            for (index, word) in state.iter().enumerate() {
                hout.add(index).write_volatile(u32::from_le_bytes(word.to_be_bytes()));
            }
            let msg = self.segments.add(MSG_OFFSET).cast::<u32>();
            for (index, word) in blocks.iter().flat_map(|block| block.chunks_exact(4)).enumerate() {
                msg.add(index).write_volatile(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
            }
        }
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_MSG, 0);
        self.csr.wo(utra::combohash::SFR_SEGPTR_SEGID_HOUT, 0);
        self.csr.wo(utra::combohash::SFR_OPT1, blocks.len() as u32 - 1);
        self.csr.wfo(utra::combohash::SFR_CRFUNC_CR_FUNC, HashFunction::Sha256 as u32);
        self.csr.wo(
            utra::combohash::SFR_OPT3,
            Opt3SwapEndian::default()
                .with_seg_hout(true)
                .with_seg_msg(true)
                .with_seg_result(true)
                .raw_value(),
        );
        // not the first block of a message: the engine loads its chaining value from `HOUT`
        self.csr.wfo(utra::combohash::SFR_OPT2_CR_OPT_IFSTART, u32::from(first));
        self.csr.wo(utra::combohash::SFR_FR, 0xf);
        self.csr.wo(utra::combohash::SFR_AR, 0x5a);
        while self.csr.rf(utra::combohash::SFR_FR_MFSM_DONE) == 0 {}
        self.csr.rmwf(utra::combohash::SFR_FR_MFSM_DONE, 1);
        // SAFETY: as above.
        unsafe {
            let hout = self.segments.add(HOUT_OFFSET);
            for (index, word) in state.iter_mut().enumerate() {
                let mut bytes = [0u8; 4];
                for (byte_index, byte) in bytes.iter_mut().enumerate() {
                    *byte = hout.add(index * 4 + byte_index).read_volatile();
                }
                *word = u32::from_be_bytes(bytes);
            }
        }
    }

    fn compress(&mut self, state: &mut [u32; 8], blocks: &[[u8; BLOCK]]) {
        for chunk in blocks.chunks(MSG_BLOCKS) {
            self.run(state, chunk);
        }
    }

    /// Compares the engine with the software compression function: single blocks, a run that
    /// fills the `MSG` segment, one that needs two runs, and chaining values that are not the
    /// initial one.
    fn self_test(&mut self) -> bool {
        let mut blocks = [[0u8; BLOCK]; MSG_BLOCKS + 3];
        let mut seed = 0x9e37_79b9u32;
        for byte in blocks.iter_mut().flatten() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (seed >> 24) as u8;
        }
        let mut hardware = H0;
        let mut software = hardware;
        for count in [1, 1, 2, MSG_BLOCKS, MSG_BLOCKS + 3] {
            self.compress(&mut hardware, &blocks[..count]);
            ext_sha256::software_compress(&mut software, &blocks[..count]);
            if hardware != software {
                return false;
            }
        }
        true
    }
}

fn compress(state: &mut [u32; 8], blocks: &[[u8; BLOCK]]) {
    let Some(engine) = ENGINE.get() else {
        // registered only after `ENGINE` is set, so this cannot happen; stay correct anyway
        return ext_sha256::software_compress(state, blocks);
    };
    BLOCKS.fetch_add(blocks.len() as u32, Ordering::Relaxed);
    engine.lock().unwrap_or_else(std::sync::PoisonError::into_inner).compress(state, blocks);
}

/// Maps the hash engine, checks it against software, and makes SLH-DSA use it.
///
/// On any error SLH-DSA stays on the software compression function.
pub fn init() -> Result<(), InitError> {
    let mut engine = Engine::map()?;
    if !engine.self_test() {
        return Err(InitError::SelfTest);
    }
    if ENGINE.set(Mutex::new(engine)).is_ok() {
        ext_sha256::set_compress(compress);
    }
    Ok(())
}
