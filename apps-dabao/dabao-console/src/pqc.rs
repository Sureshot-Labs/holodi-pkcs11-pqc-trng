//! ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in software, with context strings, for the token
//! service. Callers run these on a thread with at least [`STACK`] bytes of stack.

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use holodi_p11_wire::Algorithm;
use slh_dsa::{Sha2_128f, Sha2_128s};

/// Stack the SLH-DSA code needs: it keeps whole signatures and their trees on the stack.
pub const STACK: usize = 1024 * 1024;
/// Random bytes key generation consumes.
pub const KEYGEN_ENTROPY: usize = 48;
/// Random bytes one hedged signature consumes.
pub const SIGN_ENTROPY: usize = 32;
/// Length of the ML-DSA key seed (xi in FIPS 204).
const ML_SEED: usize = 32;
/// Seed and randomizer length of the 128-bit SLH-DSA sets.
const SLH_N: usize = 16;

/// An ML-DSA private key in the form signing uses, expanded from its seed.
enum MlDsaKey {
    MlDsa44(Box<ml_dsa_44::PrivateKey>),
    MlDsa65(Box<ml_dsa_65::PrivateKey>),
    MlDsa87(Box<ml_dsa_87::PrivateKey>),
}

/// A private key. For ML-DSA `bytes` is the 32-byte seed, the only form that is stored, and
/// `ml_dsa` the key expanded from it, kept so that signing does not expand it again; for
/// SLH-DSA `bytes` is the FIPS 205 private key encoding.
pub struct PrivateKey {
    algorithm: Algorithm,
    bytes: Vec<u8>,
    ml_dsa: Option<MlDsaKey>,
}

/// Runs `$ml` with `$m` bound to the `fips204` module of an ML-DSA set and `$wrap` to the
/// [`MlDsaKey`] variant of that set, or `$slh` with `$Q` bound to the SLH-DSA set.
macro_rules! per_set {
    ($algorithm:expr, ($m:ident, $wrap:ident) => $ml:expr, $Q:ident => $slh:expr) => {
        match $algorithm {
            Algorithm::MlDsa44 => {
                #[allow(unused_imports)]
                use {MlDsaKey::MlDsa44 as $wrap, fips204::ml_dsa_44 as $m};
                $ml
            }
            Algorithm::MlDsa65 => {
                #[allow(unused_imports)]
                use {MlDsaKey::MlDsa65 as $wrap, fips204::ml_dsa_65 as $m};
                $ml
            }
            Algorithm::MlDsa87 => {
                #[allow(unused_imports)]
                use {MlDsaKey::MlDsa87 as $wrap, fips204::ml_dsa_87 as $m};
                $ml
            }
            Algorithm::SlhDsaSha2_128s => {
                type $Q = Sha2_128s;
                $slh
            }
            Algorithm::SlhDsaSha2_128f => {
                type $Q = Sha2_128f;
                $slh
            }
        }
    };
}

/// Generates a key pair from fresh random bytes; returns the private key and the encoded
/// public key.
pub fn generate(algorithm: Algorithm, entropy: &[u8; KEYGEN_ENTROPY]) -> (PrivateKey, Vec<u8>) {
    per_set!(algorithm,
        (m, wrap) => {
            let seed: [u8; ML_SEED] = core::array::from_fn(|index| entropy[index]);
            let (public, private) = m::KG::keygen_from_seed(&seed);
            let key = PrivateKey { algorithm, bytes: seed.to_vec(), ml_dsa: Some(wrap(Box::new(private))) };
            (key, public.into_bytes().to_vec())
        },
        Q => {
            let (sk_seed, rest) = entropy.split_at(SLH_N);
            let (sk_prf, pk_seed) = rest.split_at(SLH_N);
            let key = slh_dsa::SigningKey::<Q>::slh_keygen_internal(sk_seed, sk_prf, &pk_seed[..SLH_N]);
            let public: &slh_dsa::VerifyingKey<Q> = key.as_ref();
            (PrivateKey { algorithm, bytes: key.to_vec(), ml_dsa: None }, public.to_vec())
        }
    )
}

impl PrivateKey {
    /// The bytes that [`restore`] rebuilds the key pair from.
    pub fn bytes(&self) -> &[u8] { &self.bytes }
}

/// Rebuilds a key pair from [`PrivateKey::bytes`]; returns the private key and the encoded
/// public key, or `None` when the bytes are not a private key of `algorithm`.
pub fn restore(algorithm: Algorithm, bytes: &[u8]) -> Option<(PrivateKey, Vec<u8>)> {
    per_set!(algorithm,
        (m, wrap) => {
            let seed = <[u8; ML_SEED]>::try_from(bytes).ok()?;
            let (public, private) = m::KG::keygen_from_seed(&seed);
            let key = PrivateKey { algorithm, bytes: bytes.to_vec(), ml_dsa: Some(wrap(Box::new(private))) };
            Some((key, public.into_bytes().to_vec()))
        },
        Q => {
            let key = slh_dsa::SigningKey::<Q>::try_from(bytes).ok()?;
            let public: &slh_dsa::VerifyingKey<Q> = key.as_ref();
            Some((PrivateKey { algorithm, bytes: bytes.to_vec(), ml_dsa: None }, public.to_vec()))
        }
    )
}

/// Signs `message` under `context` (at most 255 bytes). `entropy` makes the signature hedged;
/// `None` gives the deterministic variant. Returns `None` when the key or context is invalid.
pub fn sign(
    key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    entropy: Option<&[u8; SIGN_ENTROPY]>,
) -> Option<Vec<u8>> {
    if context.len() > 255 {
        return None;
    }
    if let Some(ml_dsa) = &key.ml_dsa {
        // FIPS 204 algorithm 2: rnd is fresh for the hedged variant and zero otherwise.
        let rnd = entropy.copied().unwrap_or([0u8; SIGN_ENTROPY]);
        return match ml_dsa {
            MlDsaKey::MlDsa44(key) => key.try_sign_with_seed(&rnd, message, context).ok().map(Vec::from),
            MlDsaKey::MlDsa65(key) => key.try_sign_with_seed(&rnd, message, context).ok().map(Vec::from),
            MlDsaKey::MlDsa87(key) => key.try_sign_with_seed(&rnd, message, context).ok().map(Vec::from),
        };
    }
    per_set!(key.algorithm,
        (m, wrap) => None,
        Q => {
            let signing = slh_dsa::SigningKey::<Q>::try_from(key.bytes.as_slice()).ok()?;
            let randomizer = entropy.map(|bytes| &bytes[..SLH_N]);
            Some(signing.try_sign_with_context(message, context, randomizer).ok()?.to_vec())
        }
    )
}

/// Checks `signature` over `message` under `context`; anything malformed is `false`.
pub fn verify(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    per_set!(algorithm,
        (m, wrap) => {
            let Ok(public_key) = <[u8; m::PK_LEN]>::try_from(public_key) else { return false };
            let Ok(signature) = <[u8; m::SIG_LEN]>::try_from(signature) else { return false };
            let Ok(public_key) = m::PublicKey::try_from_bytes(public_key) else { return false };
            context.len() <= 255 && public_key.verify(message, &signature, context)
        },
        Q => {
            let Ok(public_key) = slh_dsa::VerifyingKey::<Q>::try_from(public_key) else { return false };
            let Ok(signature) = slh_dsa::Signature::<Q>::try_from(signature) else { return false };
            public_key.try_verify_with_context(message, context, &signature).is_ok()
        }
    )
}

/// Known-answer-test entry points: the same code paths, with every input given by the caller
/// (seeds, private keys, randomness) so NIST ACVP vectors can be replayed. Test builds only.
#[cfg(feature = "p11-kat")]
pub mod kat {
    use super::*;

    /// A random number generator that returns the `rnd` of a test vector.
    struct Given([u8; SIGN_ENTROPY]);
    impl fips204::RngCore for Given {
        fn next_u32(&mut self) -> u32 { unimplemented!("the signing code only fills byte slices") }

        fn next_u64(&mut self) -> u64 { unimplemented!("the signing code only fills byte slices") }

        fn fill_bytes(&mut self, out: &mut [u8]) { out.copy_from_slice(&self.0[..out.len()]) }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), fips204::RngError> {
            self.fill_bytes(out);
            Ok(())
        }
    }
    impl fips204::CryptoRng for Given {}

    /// Derives a key pair from `seed`; returns the encoded public and private key. For ML-DSA
    /// the seed is xi (32 bytes) and the private key is the expanded FIPS 204 encoding; for
    /// SLH-DSA the seed is SK.seed, SK.prf, PK.seed (16 bytes each).
    pub fn keygen(algorithm: Algorithm, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        per_set!(algorithm,
            (m, wrap) => {
                let (public, private) = m::KG::keygen_from_seed(&<[u8; ML_SEED]>::try_from(seed).ok()?);
                Some((public.into_bytes().to_vec(), private.into_bytes().to_vec()))
            },
            Q => {
                if seed.len() != 3 * SLH_N {
                    return None;
                }
                let (sk_seed, rest) = seed.split_at(SLH_N);
                let (sk_prf, pk_seed) = rest.split_at(SLH_N);
                let key = slh_dsa::SigningKey::<Q>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let public: &slh_dsa::VerifyingKey<Q> = key.as_ref();
                Some((public.to_vec(), key.to_vec()))
            }
        )
    }

    /// Signs with a private key given by the caller. `internal` selects ML-DSA.Sign_internal or
    /// slh_sign_internal (no context); empty `randomness` selects the deterministic variant.
    #[allow(deprecated)] // `sign_internal` is the library's hook for exactly these vectors
    pub fn sign(
        algorithm: Algorithm,
        internal: bool,
        private_key: &[u8],
        randomness: &[u8],
        context: &[u8],
        message: &[u8],
    ) -> Option<Vec<u8>> {
        if context.len() > 255 {
            return None;
        }
        per_set!(algorithm,
            (m, wrap) => {
                let key = m::PrivateKey::try_from_bytes(<[u8; m::SK_LEN]>::try_from(private_key).ok()?).ok()?;
                let hedged = !randomness.is_empty();
                let zero = [0u8; SIGN_ENTROPY];
                let rnd = if hedged { <[u8; SIGN_ENTROPY]>::try_from(randomness).ok()? } else { zero };
                let signature = if internal {
                    key.sign_internal(&mut Given(rnd), message, hedged)
                } else {
                    key.try_sign_with_seed(&rnd, message, context)
                };
                Some(signature.ok()?.to_vec())
            },
            Q => {
                let key = slh_dsa::SigningKey::<Q>::try_from(private_key).ok()?;
                if !randomness.is_empty() && randomness.len() != SLH_N {
                    return None;
                }
                let randomizer = if randomness.is_empty() { None } else { Some(randomness) };
                let signature = if internal {
                    key.slh_sign_internal(&[message], randomizer)
                } else {
                    key.try_sign_with_context(message, context, randomizer).ok()?
                };
                Some(signature.to_vec())
            }
        )
    }

    /// Like [`super::verify`], with a choice of the internal interface (no context).
    #[allow(deprecated)] // `verify_internal` is the library's hook for exactly these vectors
    pub fn verify(
        algorithm: Algorithm,
        internal: bool,
        public_key: &[u8],
        context: &[u8],
        signature: &[u8],
        message: &[u8],
    ) -> bool {
        if !internal {
            return super::verify(algorithm, public_key, message, context, signature);
        }
        per_set!(algorithm,
            (m, wrap) => {
                let Ok(public_key) = <[u8; m::PK_LEN]>::try_from(public_key) else { return false };
                let Ok(signature) = <[u8; m::SIG_LEN]>::try_from(signature) else { return false };
                let Ok(public_key) = m::PublicKey::try_from_bytes(public_key) else { return false };
                public_key.verify_internal(message, &signature)
            },
            Q => {
                let Ok(public_key) = slh_dsa::VerifyingKey::<Q>::try_from(public_key) else { return false };
                let Ok(signature) = slh_dsa::Signature::<Q>::try_from(signature) else { return false };
                public_key.slh_verify_internal(&[message], &signature).is_ok()
            }
        )
    }
}
