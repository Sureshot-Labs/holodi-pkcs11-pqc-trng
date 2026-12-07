use core::fmt::Write;

use String;
use bao1x_hal_service::trng::Trng;
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s, Signature, SigningKey, VerifyingKey};

use crate::{CommonEnv, ShellCmdApi};

/// Bytes printed per `SL` line of a signature dump.
const LINE_BYTES: usize = 32;
/// Stack of the thread that runs SLH-DSA: the crate keeps whole signatures (up to 17088 bytes for
/// the sets here) and their intermediate trees on the stack.
const WORKER_STACK: usize = 1024 * 1024;
/// Seed and randomizer length `n` of the 128-bit sets, in bytes.
const N: usize = 16;

/// NIST ACVP sample vector, SLH-DSA-keyGen-FIPS205, vsId 53, tgId 1 (SLH-DSA-SHA2-128s), tcId 1.
const KAT_SK_SEED: [u8; N] = hex(b"2F896D61D9CD9038CA303394FADAA22A");
const KAT_SK_PRF: [u8; N] = hex(b"24AC5EC1D86A989CA2196C3C8632419C");
const KAT_PK_SEED: [u8; N] = hex(b"1A05A42FE300E87B16AEE116CB2E2363");
const KAT_PK_ROOT: [u8; N] = hex(b"58E2C3E62632C9DE03D08A535A0EB7E7");

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("not an upper-case hex digit"),
    }
}

const fn hex(text: &[u8; 2 * N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = nibble(text[2 * i]) << 4 | nibble(text[2 * i + 1]);
        i += 1;
    }
    out
}

/// The FIPS 205 parameter sets this command offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Set {
    Sha2_128f,
    Sha2_128s,
}
impl Set {
    fn parse(token: &str) -> Option<Self> {
        match token {
            "f" | "128f" => Some(Set::Sha2_128f),
            "s" | "128s" => Some(Set::Sha2_128s),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Set::Sha2_128f => Sha2_128f::NAME,
            Set::Sha2_128s => Sha2_128s::NAME,
        }
    }
}

/// Runs `$body` with `$P` bound to the parameter-set type of `$set`.
macro_rules! with_set {
    ($set:expr, $P:ident => $body:expr) => {
        match $set {
            Set::Sha2_128f => {
                type $P = Sha2_128f;
                $body
            }
            Set::Sha2_128s => {
                type $P = Sha2_128s;
                $body
            }
        }
    };
}

/// A key pair as serialized bytes: FIPS 205 private key (4n) and public key (2n).
#[derive(Clone)]
struct KeyPair {
    set: Set,
    sk: Vec<u8>,
    pk: Vec<u8>,
}

/// slh_keygen_internal (FIPS 205 algorithm 18) from three n-byte seeds.
fn keygen(set: Set, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> KeyPair {
    with_set!(set, P => {
        let sk = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
        let pk: &VerifyingKey<P> = sk.as_ref();
        KeyPair { set, sk: sk.to_vec(), pk: pk.to_vec() }
    })
}

/// slh_sign (FIPS 205 algorithm 22) with an empty context string. `rand` is the n-byte
/// `addrnd` of the hedged variant; `None` gives the deterministic variant.
fn sign(key: &KeyPair, msg: &[u8], rand: Option<&[u8]>) -> Option<Vec<u8>> {
    with_set!(key.set, P => {
        let sk = SigningKey::<P>::try_from(key.sk.as_slice()).ok()?;
        Some(sk.try_sign_with_context(msg, &[], rand).ok()?.to_vec())
    })
}

/// slh_verify (FIPS 205 algorithm 24) with an empty context string.
fn verify(key: &KeyPair, msg: &[u8], sig: &[u8]) -> bool {
    with_set!(key.set, P => {
        let Ok(pk) = VerifyingKey::<P>::try_from(key.pk.as_slice()) else { return false };
        let Ok(sig) = Signature::<P>::try_from(sig) else { return false };
        pk.try_verify_with_context(msg, &[], &sig).is_ok()
    })
}

/// Runs `work` on a thread with a stack large enough for SLH-DSA and returns its result.
fn on_worker<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, xous::Error> {
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(work)
        .map_err(|_| xous::Error::OutOfMemory)?
        .join()
        .map_err(|_| xous::Error::InternalError)
}

/// `count` bytes from the TRNG service (the conditioned output, not the raw samples).
fn random_bytes(trng: &Trng, count: usize) -> Result<Vec<u8>, xous::Error> {
    let mut words = vec![0u32; count.div_ceil(4)];
    trng.fill_buf(&mut words)?;
    let mut bytes = Vec::with_capacity(count);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.truncate(count);
    Ok(bytes)
}

fn hex_string(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{:02x}", byte).ok();
    }
    text
}

/// Prints `data` as `SL <offset> <hex>` lines between a begin and an end marker that carries the
/// CRC-32, the framing `trng raw` uses for its samples.
fn dump(name: &str, data: &[u8]) {
    log::info!("SLH-SIG-BEGIN set={} bytes={}", name, data.len());
    for (index, line) in data.chunks(LINE_BYTES).enumerate() {
        log::info!("SL {:06x} {}", index * LINE_BYTES, hex_string(line));
    }
    log::info!("SLH-SIG-END bytes={} crc32={:08x}", data.len(), crc32fast::hash(data));
}

/// `slh`: SLH-DSA (FIPS 205) key generation, signing and verification in software on the chip.
/// The key pair lives in RAM only and is lost at reset.
#[derive(Default)]
pub struct SlhCmd {
    key: Option<KeyPair>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}
impl SlhCmd {
    pub fn new() -> Self { Self::default() }

    fn keygen(&mut self, set: Set, env: &mut CommonEnv, ret: &mut String) -> Result<(), xous::Error> {
        let seeds = random_bytes(&env.trng, 3 * N)?;
        let start = env.ticktimer.elapsed_ms();
        let key = on_worker(move || keygen(set, &seeds[..N], &seeds[N..2 * N], &seeds[2 * N..]))?;
        let ms = env.ticktimer.elapsed_ms() - start;
        write!(ret, "SLH-KEYGEN set={} ms={} pk={}", set.name(), ms, hex_string(&key.pk)).ok();
        self.key = Some(key);
        self.sig.clear();
        Ok(())
    }

    fn sign(&mut self, msg: &str, env: &mut CommonEnv, ret: &mut String) -> Result<(), xous::Error> {
        let Some(key) = self.key.clone() else {
            write!(ret, "no key: run slh keygen first").ok();
            return Ok(());
        };
        let rand = random_bytes(&env.trng, N)?;
        let text = msg.as_bytes().to_vec();
        let start = env.ticktimer.elapsed_ms();
        let sig = on_worker(move || sign(&key, &text, Some(&rand)))?;
        let ms = env.ticktimer.elapsed_ms() - start;
        let Some(sig) = sig else {
            write!(ret, "SLH-SIGN failed").ok();
            return Ok(());
        };
        let name = self.key.as_ref().map_or("", |key| key.set.name());
        dump(name, &sig);
        write!(ret, "SLH-SIGN set={} ms={} msg_bytes={} sig_bytes={}", name, ms, msg.len(), sig.len()).ok();
        self.msg = msg.as_bytes().to_vec();
        self.sig = sig;
        Ok(())
    }

    fn verify(&mut self, env: &mut CommonEnv, ret: &mut String) -> Result<(), xous::Error> {
        let Some(key) = self.key.clone() else {
            write!(ret, "no key: run slh keygen first").ok();
            return Ok(());
        };
        let (msg, sig) = (self.msg.clone(), self.sig.clone());
        let name = key.set.name();
        let start = env.ticktimer.elapsed_ms();
        let valid = on_worker(move || verify(&key, &msg, &sig))?;
        let ms = env.ticktimer.elapsed_ms() - start;
        write!(ret, "SLH-VERIFY set={} ms={} valid={}", name, ms, valid).ok();
        Ok(())
    }

    fn kat(&mut self, env: &mut CommonEnv, ret: &mut String) -> Result<(), xous::Error> {
        let start = env.ticktimer.elapsed_ms();
        let key = on_worker(|| keygen(Set::Sha2_128s, &KAT_SK_SEED, &KAT_SK_PRF, &KAT_PK_SEED))?;
        let ms = env.ticktimer.elapsed_ms() - start;
        let pass = key.pk[..N] == KAT_PK_SEED && key.pk[N..] == KAT_PK_ROOT;
        write!(
            ret,
            "SLH-KAT acvp=SLH-DSA-keyGen-FIPS205 vsId=53 tgId=1 tcId=1 set={} ms={} pk={} pass={}",
            Set::Sha2_128s.name(),
            ms,
            hex_string(&key.pk),
            pass
        )
        .ok();
        Ok(())
    }
}

impl<'a> ShellCmdApi<'a> for SlhCmd {
    cmd_api!(slh);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut ret = String::new();
        let (sub_cmd, rest) = args.split_once(' ').unwrap_or((args.as_str(), ""));
        match (sub_cmd, Set::parse(rest.trim())) {
            ("keygen", Some(set)) => self.keygen(set, env, &mut ret)?,
            ("sign", _) => self.sign(rest, env, &mut ret)?,
            ("verify", _) => self.verify(env, &mut ret)?,
            ("tamper", _) => match self.sig.last_mut() {
                Some(byte) => {
                    *byte ^= 1;
                    write!(ret, "flipped one bit of the stored signature").ok();
                }
                None => {
                    write!(ret, "no signature: run slh sign first").ok();
                }
            },
            ("kat", _) => self.kat(env, &mut ret)?,
            _ => {
                write!(ret, "slh [keygen f|s] [sign <text>] [verify] [tamper] [kat]").ok();
            }
        }
        Ok(Some(ret))
    }
}
