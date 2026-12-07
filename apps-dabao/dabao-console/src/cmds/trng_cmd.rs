use core::fmt::Write;

use String;
use bao1x_hal_service::trng::Trng;

use crate::{CommonEnv, ShellCmdApi};

/// Raw samples printed per `TR` line.
const LINE_BYTES: usize = 32;
/// Window of the adaptive proportion statistic, the size NIST SP 800-90B section 4.4.2 gives for
/// non-binary samples.
const APT_WINDOW: usize = 512;
/// Largest capture one command accepts, in KiB.
const MAX_KIB: usize = 16384;

/// Running statistics over raw 8-bit samples, the inputs of the two NIST SP 800-90B section 4.4
/// health tests. The cutoffs depend on the assessed entropy, so the host applies them.
#[derive(Default)]
struct Health {
    bytes: usize,
    last: Option<u8>,
    run: usize,
    /// Longest run of one value: the repetition count statistic.
    max_run: usize,
    apt_first: u8,
    apt_seen: usize,
    apt_count: usize,
    /// Most occurrences of a window's first value inside that window: the adaptive proportion
    /// statistic.
    apt_max: usize,
    windows: usize,
}
impl Health {
    fn update(&mut self, sample: u8) {
        self.bytes += 1;
        if self.last == Some(sample) {
            self.run += 1;
        } else {
            self.last = Some(sample);
            self.run = 1;
        }
        self.max_run = self.max_run.max(self.run);

        if self.apt_seen == 0 {
            self.apt_first = sample;
            self.apt_count = 0;
        }
        if sample == self.apt_first {
            self.apt_count += 1;
        }
        self.apt_seen += 1;
        if self.apt_seen == APT_WINDOW {
            self.apt_max = self.apt_max.max(self.apt_count);
            self.windows += 1;
            self.apt_seen = 0;
        }
    }
}

/// Reads `kib` KiB of raw TRNG samples, 2048 at a time, and hands each block to `sink`.
fn for_each_raw_block(trng: &mut Trng, kib: usize, mut sink: impl FnMut(&[u8])) -> Result<(), xous::Error> {
    let total = kib * 1024;
    let mut done = 0;
    while done < total {
        let block = trng.get_test_data()?;
        let take = block.len().min(total - done);
        sink(&block[..take]);
        done += take;
    }
    Ok(())
}

/// Prints `kib` KiB of raw samples as `TR <offset> <hex>` lines between a begin and an end marker.
/// The offsets let the host place a repeated line and notice a missing one; the end marker
/// carries the CRC-32 of all the bytes.
fn dump_raw(trng: &mut Trng, kib: usize) -> Result<(), xous::Error> {
    let mut crc = crc32fast::Hasher::new();
    let mut offset = 0;
    log::info!("TRNG-RAW-BEGIN bytes={}", kib * 1024);
    for_each_raw_block(trng, kib, |block| {
        crc.update(block);
        for line in block.chunks(LINE_BYTES) {
            let mut hex = String::with_capacity(LINE_BYTES * 2);
            for byte in line {
                write!(hex, "{:02x}", byte).ok();
            }
            log::info!("TR {:06x} {}", offset, hex);
            offset += line.len();
        }
    })?;
    log::info!("TRNG-RAW-END bytes={} crc32={:08x}", kib * 1024, crc.finalize());
    Ok(())
}

/// Runs the health statistics over `kib` KiB of raw samples without printing the samples.
fn health(trng: &mut Trng, kib: usize) -> Result<Health, xous::Error> {
    let mut stats = Health::default();
    for_each_raw_block(trng, kib, |block| {
        for &sample in block {
            stats.update(sample);
        }
    })?;
    Ok(stats)
}

#[derive(Debug)]
pub struct TrngCmd {}
impl TrngCmd {
    pub fn new() -> Self { TrngCmd {} }
}

impl<'a> ShellCmdApi<'a> for TrngCmd {
    cmd_api!(trng);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut ret = String::new();
        let helpstring = "trng [pump] [raw <KiB>] [health <KiB>]";

        let mut tokens = args.split(' ');
        let sub_cmd = tokens.next().unwrap_or("");
        let kib = tokens.next().and_then(|t| t.parse::<usize>().ok()).filter(|k| (1..=MAX_KIB).contains(k));

        match (sub_cmd, kib) {
            ("pump", _) => {
                const ROUNDS: usize = 16;
                for i in 0..ROUNDS {
                    log::info!("pump round {}", i);
                    let mut buf: [u32; 1020] = [0; 1020];
                    env.trng.fill_buf(&mut buf).unwrap();
                    log::info!("pump samples: {:x}, {:x}, {:x}", buf[0], buf[512], buf[1019]);
                }
                write!(ret, "Pumped {}x1k values out of the engine", ROUNDS).unwrap();
            }
            ("raw", Some(kib)) => {
                dump_raw(&mut env.trng, kib)?;
                write!(ret, "Dumped {} KiB of raw TRNG samples", kib).unwrap();
            }
            ("health", Some(kib)) => {
                let stats = health(&mut env.trng, kib)?;
                write!(
                    ret,
                    "TRNG-HEALTH bytes={} max_run={} apt_window={} apt_windows={} apt_max={}",
                    stats.bytes, stats.max_run, APT_WINDOW, stats.windows, stats.apt_max
                )
                .unwrap();
            }
            _ => {
                write!(ret, "{}", helpstring).unwrap();
            }
        }
        Ok(Some(ret))
    }
}
