use core::fmt::Write;
use std::time::{Duration, Instant};

use String;
use bao1x_hal_service::trng::Trng;
use holodi_p11_wire::Algorithm;

use crate::pqc;
use crate::{CommonEnv, ShellCmdApi};

/// Most runs one command accepts.
const MAX_RUNS: u32 = 100_000;
/// Length of the message each run signs, in bytes.
const MESSAGE_BYTES: usize = 32;
/// Progress lines printed over one benchmark.
const PROGRESS_STEPS: u32 = 10;

fn parse_algorithm(token: &str) -> Option<Algorithm> {
    match token {
        "44" => Some(Algorithm::MlDsa44),
        "65" => Some(Algorithm::MlDsa65),
        "87" => Some(Algorithm::MlDsa87),
        "128f" => Some(Algorithm::SlhDsaSha2_128f),
        "128s" => Some(Algorithm::SlhDsaSha2_128s),
        _ => None,
    }
}

fn name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::MlDsa44 => "ML-DSA-44",
        Algorithm::MlDsa65 => "ML-DSA-65",
        Algorithm::MlDsa87 => "ML-DSA-87",
        Algorithm::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
        Algorithm::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
    }
}

/// `N` bytes from the TRNG service (the conditioned output).
fn entropy<const N: usize>(trng: &Trng) -> Result<[u8; N], xous::Error> {
    let mut words = [0u32; 16];
    trng.fill_buf(&mut words[..N.div_ceil(4)])?;
    let mut bytes = [0u8; N];
    for (chunk, word) in bytes.chunks_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
    }
    Ok(bytes)
}

/// Total, shortest and longest duration of one operation over a benchmark.
struct Timing {
    total: Duration,
    min: Duration,
    max: Duration,
}
impl Timing {
    fn new() -> Self { Timing { total: Duration::ZERO, min: Duration::MAX, max: Duration::ZERO } }

    fn add(&mut self, sample: Duration) {
        self.total += sample;
        self.min = self.min.min(sample);
        self.max = self.max.max(sample);
    }

    /// `mean_us=… min_ms=… max_ms=…` over `runs` samples.
    fn report(&self, runs: u32) -> String {
        format!(
            "mean_us={} min_ms={} max_ms={}",
            self.total.as_micros() / u128::from(runs.max(1)),
            self.min.as_millis(),
            self.max.as_millis()
        )
    }
}

/// What one benchmark measured.
struct Outcome {
    keygen: Duration,
    sign: Timing,
    verify: Timing,
    /// Runs whose signature was not produced or did not verify.
    failures: u32,
    signature_bytes: usize,
}

/// One key pair, then `runs` times: a fresh random message, a hedged signature with an empty
/// context, and its verification. Signing is timed as the token service does it, so for ML-DSA
/// it includes expanding the private key from its seed.
fn bench(algorithm: Algorithm, runs: u32) -> Result<Outcome, xous::Error> {
    let trng = Trng::new(&xous_names::XousNames::new()?)?;
    let start = Instant::now();
    let (private_key, public_key) = pqc::generate(algorithm, &entropy(&trng)?);
    let mut outcome = Outcome {
        keygen: start.elapsed(),
        sign: Timing::new(),
        verify: Timing::new(),
        failures: 0,
        signature_bytes: 0,
    };
    for run in 1..=runs {
        let message: [u8; MESSAGE_BYTES] = entropy(&trng)?;
        let randomness: [u8; pqc::SIGN_ENTROPY] = entropy(&trng)?;
        let start = Instant::now();
        let signature = pqc::sign(&private_key, &message, &[], Some(&randomness));
        outcome.sign.add(start.elapsed());
        let signature = signature.unwrap_or_default();
        let start = Instant::now();
        let valid = pqc::verify(algorithm, &public_key, &message, &[], &signature);
        outcome.verify.add(start.elapsed());
        if !valid {
            outcome.failures += 1;
        }
        outcome.signature_bytes = signature.len();
        if run % (runs / PROGRESS_STEPS).max(1) == 0 {
            // Carries the statistics so far, so a run that is cut short still leaves a result.
            log::info!(
                "PQCBENCH-PROGRESS set={} run={}/{} failures={} sign: {} verify: {}",
                name(algorithm),
                run,
                runs,
                outcome.failures,
                outcome.sign.report(run),
                outcome.verify.report(run)
            );
        }
    }
    Ok(outcome)
}

/// `pqcbench`: times signing and verification over many runs on the chip.
pub struct PqcBench {}

impl<'a> ShellCmdApi<'a> for PqcBench {
    cmd_api!(pqcbench);

    fn process(&mut self, args: String, _env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut ret = String::new();
        let mut tokens = args.split_whitespace();
        let algorithm = tokens.next().and_then(parse_algorithm);
        let runs = tokens.next().and_then(|token| token.parse::<u32>().ok());
        let (Some(algorithm), Some(runs @ 1..=MAX_RUNS)) = (algorithm, runs) else {
            write!(ret, "pqcbench <44|65|87|128f|128s> <runs 1..={}>", MAX_RUNS).ok();
            return Ok(Some(ret));
        };
        #[cfg(feature = "hw-sha256")]
        let blocks_before = crate::hw_sha256::blocks();
        let outcome = std::thread::Builder::new()
            .stack_size(pqc::STACK)
            .spawn(move || bench(algorithm, runs))
            .map_err(|_| xous::Error::OutOfMemory)?
            .join()
            .map_err(|_| xous::Error::InternalError)??;
        write!(
            ret,
            "PQCBENCH set={} runs={} failures={} keygen_ms={} sig_bytes={} sign: {} verify: {}",
            name(algorithm),
            runs,
            outcome.failures,
            outcome.keygen.as_millis(),
            outcome.signature_bytes,
            outcome.sign.report(runs),
            outcome.verify.report(runs)
        )
        .ok();
        // which SHA-256 SLH-DSA used, and how many blocks went through the hash engine (ML-DSA
        // uses SHAKE, which stays in software, so its count is 0)
        #[cfg(feature = "hw-sha256")]
        write!(
            ret,
            " sha256={} sha256_blocks={}",
            if crate::hw_sha256::active() { "hardware" } else { "software" },
            crate::hw_sha256::blocks().wrapping_sub(blocks_before)
        )
        .ok();
        Ok(Some(ret))
    }
}
