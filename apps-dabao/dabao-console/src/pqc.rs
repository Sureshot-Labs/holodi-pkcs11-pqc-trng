//! ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in software, with context strings, for the token
//! service. Callers run these on a thread with at least [`STACK`] bytes of stack.

use holodi_p11_wire::Algorithm;
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87};
use slh_dsa::{Sha2_128f, Sha2_128s};

/// Stack the SLH-DSA code needs: it keeps whole signatures and their trees on the stack.
pub const STACK: usize = 1024 * 1024;
/// Random bytes key generation consumes.
pub const KEYGEN_ENTROPY: usize = 48;
/// Random bytes one hedged signature consumes.
pub const SIGN_ENTROPY: usize = 32;
/// Seed and randomizer length of the 128-bit SLH-DSA sets.
const SLH_N: usize = 16;

/// A private key. For ML-DSA it is the 32-byte seed the key expands from; for SLH-DSA the
/// FIPS 205 private key encoding.
pub struct PrivateKey {
    algorithm: Algorithm,
    bytes: Vec<u8>,
}

macro_rules! ml_dsa {
    ($algorithm:expr, $P:ident => $ml:expr, $Q:ident => $slh:expr) => {
        match $algorithm {
            Algorithm::MlDsa44 => {
                type $P = MlDsa44;
                $ml
            }
            Algorithm::MlDsa65 => {
                type $P = MlDsa65;
                $ml
            }
            Algorithm::MlDsa87 => {
                type $P = MlDsa87;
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
    ml_dsa!(algorithm,
        P => {
            let seed = &entropy[..32];
            let key = ml_dsa::SigningKey::<P>::from_seed(&B32::try_from(seed).expect("32 bytes"));
            let public = key.expanded_key().verifying_key().encode().to_vec();
            (PrivateKey { algorithm, bytes: seed.to_vec() }, public)
        },
        Q => {
            let (sk_seed, rest) = entropy.split_at(SLH_N);
            let (sk_prf, pk_seed) = rest.split_at(SLH_N);
            let key = slh_dsa::SigningKey::<Q>::slh_keygen_internal(sk_seed, sk_prf, &pk_seed[..SLH_N]);
            let public: &slh_dsa::VerifyingKey<Q> = key.as_ref();
            (PrivateKey { algorithm, bytes: key.to_vec() }, public.to_vec())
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
    let public = ml_dsa!(algorithm,
        P => {
            let key = ml_dsa::SigningKey::<P>::from_seed(&B32::try_from(bytes).ok()?);
            key.expanded_key().verifying_key().encode().to_vec()
        },
        Q => {
            let key = slh_dsa::SigningKey::<Q>::try_from(bytes).ok()?;
            let public: &slh_dsa::VerifyingKey<Q> = key.as_ref();
            public.to_vec()
        }
    );
    Some((PrivateKey { algorithm, bytes: bytes.to_vec() }, public))
}

/// Signs `message` under `context` (at most 255 bytes). `entropy` makes the signature hedged;
/// `None` gives the deterministic variant. Returns `None` when the key or context is invalid.
pub fn sign(
    key: &PrivateKey,
    message: &[u8],
    context: &[u8],
    entropy: Option<&[u8; SIGN_ENTROPY]>,
) -> Option<Vec<u8>> {
    let context_len = u8::try_from(context.len()).ok()?;
    ml_dsa!(key.algorithm,
        P => {
            let seed = B32::try_from(key.bytes.as_slice()).ok()?;
            // FIPS 204 algorithm 2: rnd is fresh for the hedged variant and zero otherwise; the
            // signed bytes are 0 || len(ctx) || ctx || M.
            let rnd = B32::from(entropy.copied().unwrap_or([0u8; SIGN_ENTROPY]));
            let signing = ml_dsa::SigningKey::<P>::from_seed(&seed);
            let prefix = [0u8, context_len];
            let signature = signing.expanded_key().sign_internal(&[&prefix, context, message], &rnd);
            Some(signature.encode().to_vec())
        },
        Q => {
            let signing = slh_dsa::SigningKey::<Q>::try_from(key.bytes.as_slice()).ok()?;
            let randomizer = entropy.map(|bytes| &bytes[..SLH_N]);
            Some(signing.try_sign_with_context(message, context, randomizer).ok()?.to_vec())
        }
    )
}

/// Checks `signature` over `message` under `context`; anything malformed is `false`.
pub fn verify(algorithm: Algorithm, public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    ml_dsa!(algorithm,
        P => {
            let Ok(public_key) = EncodedVerifyingKey::<P>::try_from(public_key) else { return false };
            let Ok(signature) = EncodedSignature::<P>::try_from(signature) else { return false };
            let Some(signature) = ml_dsa::Signature::<P>::decode(&signature) else { return false };
            context.len() <= 255
                && ml_dsa::VerifyingKey::<P>::decode(&public_key).verify_with_context(message, context, &signature)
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
    use ml_dsa::ExpandedSigningKeyBytes;

    use super::*;

    /// Derives a key pair from `seed`; returns the encoded public and private key. For ML-DSA
    /// the seed is xi (32 bytes) and the private key is the expanded FIPS 204 encoding; for
    /// SLH-DSA the seed is SK.seed, SK.prf, PK.seed (16 bytes each).
    #[allow(deprecated)] // ACVP states ML-DSA private keys in the expanded encoding
    pub fn keygen(algorithm: Algorithm, seed: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        ml_dsa!(algorithm,
            P => {
                let key = ml_dsa::SigningKey::<P>::from_seed(&B32::try_from(seed).ok()?);
                let expanded = key.expanded_key();
                Some((expanded.verifying_key().encode().to_vec(), expanded.to_expanded().to_vec()))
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
    #[allow(deprecated)]
    pub fn sign(
        algorithm: Algorithm,
        internal: bool,
        private_key: &[u8],
        randomness: &[u8],
        context: &[u8],
        message: &[u8],
    ) -> Option<Vec<u8>> {
        let context_len = u8::try_from(context.len()).ok()?;
        ml_dsa!(algorithm,
            P => {
                let encoded = ExpandedSigningKeyBytes::<P>::try_from(private_key).ok()?;
                let key = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&encoded);
                let rnd = if randomness.is_empty() { B32::default() } else { B32::try_from(randomness).ok()? };
                let prefix = [0u8, context_len];
                let signature = if internal {
                    key.sign_internal(&[message], &rnd)
                } else {
                    key.sign_internal(&[&prefix, context, message], &rnd)
                };
                Some(signature.encode().to_vec())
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
        ml_dsa!(algorithm,
            P => {
                let Ok(public_key) = EncodedVerifyingKey::<P>::try_from(public_key) else { return false };
                let Ok(signature) = EncodedSignature::<P>::try_from(signature) else { return false };
                let Some(signature) = ml_dsa::Signature::<P>::decode(&signature) else { return false };
                ml_dsa::VerifyingKey::<P>::decode(&public_key).verify_internal(message, &signature)
            },
            Q => {
                let Ok(public_key) = slh_dsa::VerifyingKey::<Q>::try_from(public_key) else { return false };
                let Ok(signature) = slh_dsa::Signature::<Q>::try_from(signature) else { return false };
                public_key.slh_verify_internal(&[message], &signature).is_ok()
            }
        )
    }
}
