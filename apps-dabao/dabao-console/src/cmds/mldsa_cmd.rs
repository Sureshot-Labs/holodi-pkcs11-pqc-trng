use core::fmt::Write;
use std::time::Instant;

use String;
use bao1x_hal_service::trng::Trng;
use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Signature, SigningKey,
    VerifyingKey,
};

use crate::{CommonEnv, ShellCmdApi};

/// Bytes printed per `ML` line of a signature dump.
const LINE_BYTES: usize = 32;
/// Stack of the thread that runs ML-DSA; the crate's own stack test uses this size for all
/// three parameter sets when its `alloc` feature moves the large values to the heap.
const WORKER_STACK: usize = 512 * 1024;
/// Length of the key seed and of the per-signature randomness `rnd`, in bytes.
const SEED_BYTES: usize = 32;
/// FIPS 204 algorithm 2 prefix of the signed message for the pure variant with an empty context
/// string: domain separator 0, context length 0.
const EMPTY_CONTEXT_PREFIX: [u8; 2] = [0, 0];

/// The FIPS 204 parameter sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Set {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}
impl Set {
    fn parse(token: &str) -> Option<Self> {
        match token {
            "44" => Some(Set::MlDsa44),
            "65" => Some(Set::MlDsa65),
            "87" => Some(Set::MlDsa87),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Set::MlDsa44 => "ML-DSA-44",
            Set::MlDsa65 => "ML-DSA-65",
            Set::MlDsa87 => "ML-DSA-87",
        }
    }
}

/// Runs `$body` with `$P` bound to the parameter-set type of `$set`.
macro_rules! with_set {
    ($set:expr, $P:ident => $body:expr) => {
        match $set {
            Set::MlDsa44 => {
                type $P = MlDsa44;
                $body
            }
            Set::MlDsa65 => {
                type $P = MlDsa65;
                $body
            }
            Set::MlDsa87 => {
                type $P = MlDsa87;
                $body
            }
        }
    };
}

/// A key pair: the 32-byte seed the private key expands from, and the encoded public key.
#[derive(Clone)]
struct KeyPair {
    set: Set,
    seed: [u8; SEED_BYTES],
    pk: Vec<u8>,
}

/// ML-DSA.KeyGen_internal (FIPS 204 algorithm 6) from a seed. Returns the key pair and the
/// milliseconds the operation took.
fn keygen(set: Set, seed: [u8; SEED_BYTES]) -> (KeyPair, u128) {
    with_set!(set, P => {
        let start = Instant::now();
        let sk = SigningKey::<P>::from_seed(&B32::from(seed));
        let pk = sk.expanded_key().verifying_key().encode().to_vec();
        (KeyPair { set, seed, pk }, start.elapsed().as_millis())
    })
}

/// ML-DSA.Sign (FIPS 204 algorithm 2), hedged variant with fresh `rnd` and an empty context
/// string. Returns the encoded signature and the milliseconds signing took, key expansion
/// excluded.
fn sign(key: &KeyPair, msg: &[u8], rnd: [u8; SEED_BYTES]) -> (Vec<u8>, u128) {
    with_set!(key.set, P => {
        let sk = SigningKey::<P>::from_seed(&B32::from(key.seed));
        let start = Instant::now();
        let sig = sk.expanded_key().sign_internal(&[&EMPTY_CONTEXT_PREFIX, msg], &B32::from(rnd));
        let ms = start.elapsed().as_millis();
        (sig.encode().to_vec(), ms)
    })
}

/// ML-DSA.Verify (FIPS 204 algorithm 3) with an empty context string. Returns the verdict and
/// the milliseconds verification took, key decoding excluded.
fn verify(key: &KeyPair, msg: &[u8], sig: &[u8]) -> (bool, u128) {
    with_set!(key.set, P => {
        let Ok(pk) = EncodedVerifyingKey::<P>::try_from(key.pk.as_slice()) else { return (false, 0) };
        let Ok(sig) = EncodedSignature::<P>::try_from(sig) else { return (false, 0) };
        let pk = VerifyingKey::<P>::decode(&pk);
        let Some(sig) = Signature::<P>::decode(&sig) else { return (false, 0) };
        let start = Instant::now();
        let valid = pk.verify_with_context(msg, &[], &sig);
        (valid, start.elapsed().as_millis())
    })
}

/// Runs `work` on a thread with a stack large enough for ML-DSA and returns its result.
fn on_worker<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, xous::Error> {
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(work)
        .map_err(|_| xous::Error::OutOfMemory)?
        .join()
        .map_err(|_| xous::Error::InternalError)
}

/// 32 bytes from the TRNG service (the conditioned output, not the raw samples).
fn random_seed(trng: &Trng) -> Result<[u8; SEED_BYTES], xous::Error> {
    let mut words = [0u32; SEED_BYTES / 4];
    trng.fill_buf(&mut words)?;
    let mut bytes = [0u8; SEED_BYTES];
    for (chunk, word) in bytes.chunks_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

fn hex_string(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{:02x}", byte).ok();
    }
    text
}

/// Prints `data` as `ML <offset> <hex>` lines between a begin and an end marker that carries
/// the CRC-32, the framing `trng raw` uses for its samples.
fn dump(kind: &str, name: &str, data: &[u8]) {
    log::info!("MLDSA-{}-BEGIN set={} bytes={}", kind, name, data.len());
    for (index, line) in data.chunks(LINE_BYTES).enumerate() {
        log::info!("ML {:06x} {}", index * LINE_BYTES, hex_string(line));
    }
    log::info!("MLDSA-{}-END bytes={} crc32={:08x}", kind, data.len(), crc32fast::hash(data));
}

/// `mldsa`: ML-DSA (FIPS 204) key generation, signing and verification in software on the chip.
/// The key pair lives in RAM only and is lost at reset.
#[derive(Default)]
pub struct MlDsaCmd {
    key: Option<KeyPair>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}
impl MlDsaCmd {
    pub fn new() -> Self { Self::default() }

    fn keygen(&mut self, set: Set, env: &mut CommonEnv, ret: &mut String) -> Result<(), xous::Error> {
        let seed = random_seed(&env.trng)?;
        let (key, ms) = on_worker(move || keygen(set, seed))?;
        dump("PK", set.name(), &key.pk);
        write!(ret, "MLDSA-KEYGEN set={} ms={} pk_bytes={}", set.name(), ms, key.pk.len()).ok();
        self.key = Some(key);
        self.sig.clear();
        Ok(())
    }

    fn sign(&mut self, msg: &str, env: &mut CommonEnv, ret: &mut String) -> Result<(), xous::Error> {
        let Some(key) = self.key.clone() else {
            write!(ret, "no key: run mldsa keygen first").ok();
            return Ok(());
        };
        let name = key.set.name();
        let rnd = random_seed(&env.trng)?;
        let text = msg.as_bytes().to_vec();
        let (sig, ms) = on_worker(move || sign(&key, &text, rnd))?;
        dump("SIG", name, &sig);
        write!(ret, "MLDSA-SIGN set={} ms={} msg_bytes={} sig_bytes={}", name, ms, msg.len(), sig.len()).ok();
        self.msg = msg.as_bytes().to_vec();
        self.sig = sig;
        Ok(())
    }

    fn verify(&mut self, ret: &mut String) -> Result<(), xous::Error> {
        let Some(key) = self.key.clone() else {
            write!(ret, "no key: run mldsa keygen first").ok();
            return Ok(());
        };
        let name = key.set.name();
        let (msg, sig) = (self.msg.clone(), self.sig.clone());
        let (valid, ms) = on_worker(move || verify(&key, &msg, &sig))?;
        write!(ret, "MLDSA-VERIFY set={} ms={} valid={}", name, ms, valid).ok();
        Ok(())
    }
}

impl<'a> ShellCmdApi<'a> for MlDsaCmd {
    cmd_api!(mldsa);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut ret = String::new();
        let (sub_cmd, rest) = args.split_once(' ').unwrap_or((args.as_str(), ""));
        match (sub_cmd, Set::parse(rest.trim())) {
            ("keygen", Some(set)) => self.keygen(set, env, &mut ret)?,
            ("sign", _) => self.sign(rest, env, &mut ret)?,
            ("verify", _) => self.verify(&mut ret)?,
            ("tamper", _) => match self.sig.last_mut() {
                Some(byte) => {
                    *byte ^= 1;
                    write!(ret, "flipped one bit of the stored signature").ok();
                }
                None => {
                    write!(ret, "no signature: run mldsa sign first").ok();
                }
            },
            _ => {
                write!(ret, "mldsa [keygen 44|65|87] [sign <text>] [verify] [tamper]").ok();
            }
        }
        Ok(Some(ret))
    }
}
