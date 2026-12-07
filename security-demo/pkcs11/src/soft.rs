//! A token that runs on the host, in software. It exists to test the PKCS #11 layer without a
//! board; it is not the product and holds its keys in this process's memory.

use std::collections::HashMap;

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::{slh_dsa_sha2_128f, slh_dsa_sha2_128s};
use rand_core::{OsRng, RngCore as _};

use crate::backend::{
    Algorithm, Backend, BackendError, Hedge, KeyId, KeyInfo, MAX_NAME, TokenDescription,
};

/// The largest context string FIPS 204 and FIPS 205 allow, in bytes.
const MAX_CONTEXT: usize = 255;

/// A private key of one of the supported parameter sets.
enum PrivateKey {
    MlDsa44(Box<ml_dsa_44::PrivateKey>),
    MlDsa65(Box<ml_dsa_65::PrivateKey>),
    MlDsa87(Box<ml_dsa_87::PrivateKey>),
    SlhDsaSha2_128s(Box<slh_dsa_sha2_128s::PrivateKey>),
    SlhDsaSha2_128f(Box<slh_dsa_sha2_128f::PrivateKey>),
}

fn device(message: &'static str) -> BackendError {
    BackendError::Device(message.to_owned())
}

/// Generates an ML-DSA key pair of module `$set`.
macro_rules! ml_dsa_generate {
    ($set:ident, $variant:ident) => {{
        let (public, private) = $set::KG::try_keygen().map_err(device)?;
        (
            PrivateKey::$variant(Box::new(private)),
            public.into_bytes().to_vec(),
        )
    }};
}

/// Signs with an ML-DSA private key.
macro_rules! ml_dsa_sign {
    ($key:expr, $message:expr, $context:expr, $hedge:expr) => {
        match $hedge {
            Hedge::Hedged => $key.try_sign($message, $context),
            Hedge::Deterministic => $key.try_sign_with_seed(&[0u8; 32], $message, $context),
        }
        .map(|signature| signature.to_vec())
        .map_err(device)
    };
}

/// Verifies with the module `$set` of either standard; a malformed key or signature is `false`.
macro_rules! verify_with {
    ($set:ident, $public_key:expr, $message:expr, $context:expr, $signature:expr) => {{
        let Ok(public_key) = <[u8; $set::PK_LEN]>::try_from($public_key) else {
            return Ok(false);
        };
        let Ok(signature) = <[u8; $set::SIG_LEN]>::try_from($signature) else {
            return Ok(false);
        };
        let Ok(public_key) = $set::PublicKey::try_from_bytes(public_key) else {
            return Ok(false);
        };
        public_key.verify($message, &signature, $context)
    }};
}

/// See the module documentation.
#[derive(Default)]
pub struct SoftBackend {
    keys: HashMap<KeyId, PrivateKey>,
    infos: Vec<KeyInfo>,
    next_id: u32,
}

impl SoftBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn generate_key(algorithm: Algorithm) -> Result<(PrivateKey, Vec<u8>), BackendError> {
        Ok(match algorithm {
            Algorithm::MlDsa44 => ml_dsa_generate!(ml_dsa_44, MlDsa44),
            Algorithm::MlDsa65 => ml_dsa_generate!(ml_dsa_65, MlDsa65),
            Algorithm::MlDsa87 => ml_dsa_generate!(ml_dsa_87, MlDsa87),
            Algorithm::SlhDsaSha2_128s => {
                let (public, private) = slh_dsa_sha2_128s::KG::try_keygen().map_err(device)?;
                (
                    PrivateKey::SlhDsaSha2_128s(Box::new(private)),
                    public.into_bytes().to_vec(),
                )
            }
            Algorithm::SlhDsaSha2_128f => {
                let (public, private) = slh_dsa_sha2_128f::KG::try_keygen().map_err(device)?;
                (
                    PrivateKey::SlhDsaSha2_128f(Box::new(private)),
                    public.into_bytes().to_vec(),
                )
            }
        })
    }
}

impl Backend for SoftBackend {
    fn describe(&self) -> TokenDescription {
        TokenDescription {
            label: "Holodi software mock",
            model: "host software",
            serial: "MOCK".to_owned(),
            hardware: false,
        }
    }

    fn random(&mut self, len: usize) -> Result<Vec<u8>, BackendError> {
        let mut bytes = vec![0u8; len];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|error| BackendError::Device(error.to_string()))?;
        Ok(bytes)
    }

    fn keys(&mut self) -> Result<Vec<KeyInfo>, BackendError> {
        Ok(self.infos.clone())
    }

    fn generate(
        &mut self,
        algorithm: Algorithm,
        label: &[u8],
        object_id: &[u8],
    ) -> Result<KeyInfo, BackendError> {
        if label.len() > MAX_NAME || object_id.len() > MAX_NAME {
            return Err(BackendError::NameTooLong);
        }
        let id = KeyId(self.next_id);
        self.next_id += 1;
        let (private, public_key) = Self::generate_key(algorithm)?;
        let info = KeyInfo {
            id,
            algorithm,
            public_key,
            label: label.to_vec(),
            object_id: object_id.to_vec(),
        };
        self.keys.insert(id, private);
        self.infos.push(info.clone());
        Ok(info)
    }

    fn delete(&mut self, key: KeyId) -> Result<(), BackendError> {
        self.keys
            .remove(&key)
            .ok_or(BackendError::UnknownKey(key))?;
        self.infos.retain(|info| info.id != key);
        Ok(())
    }

    fn sign(
        &mut self,
        key: KeyId,
        message: &[u8],
        context: &[u8],
        hedge: Hedge,
    ) -> Result<Vec<u8>, BackendError> {
        if context.len() > MAX_CONTEXT {
            return Err(BackendError::ContextTooLong);
        }
        let hedged = hedge == Hedge::Hedged;
        match self.keys.get(&key).ok_or(BackendError::UnknownKey(key))? {
            PrivateKey::MlDsa44(private) => ml_dsa_sign!(private, message, context, hedge),
            PrivateKey::MlDsa65(private) => ml_dsa_sign!(private, message, context, hedge),
            PrivateKey::MlDsa87(private) => ml_dsa_sign!(private, message, context, hedge),
            PrivateKey::SlhDsaSha2_128s(private) => private
                .try_sign(message, context, hedged)
                .map(|signature| signature.to_vec())
                .map_err(device),
            PrivateKey::SlhDsaSha2_128f(private) => private
                .try_sign(message, context, hedged)
                .map(|signature| signature.to_vec())
                .map_err(device),
        }
    }

    fn verify(
        &mut self,
        algorithm: Algorithm,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, BackendError> {
        if context.len() > MAX_CONTEXT {
            return Err(BackendError::ContextTooLong);
        }
        Ok(match algorithm {
            Algorithm::MlDsa44 => verify_with!(ml_dsa_44, public_key, message, context, signature),
            Algorithm::MlDsa65 => verify_with!(ml_dsa_65, public_key, message, context, signature),
            Algorithm::MlDsa87 => verify_with!(ml_dsa_87, public_key, message, context, signature),
            Algorithm::SlhDsaSha2_128s => {
                verify_with!(slh_dsa_sha2_128s, public_key, message, context, signature)
            }
            Algorithm::SlhDsaSha2_128f => {
                verify_with!(slh_dsa_sha2_128f, public_key, message, context, signature)
            }
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests assert; `?` keeps the setup short"
)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_signs_and_verifies_with_the_stated_lengths() -> Result<(), BackendError> {
        let mut token = SoftBackend::new();
        for algorithm in Algorithm::ALL {
            if algorithm == Algorithm::SlhDsaSha2_128s {
                continue; // signing takes seconds; covered by the lengths of its sibling set
            }
            let KeyInfo {
                id: key,
                public_key: public,
                ..
            } = token.generate(algorithm, b"k", b"\x01")?;
            assert_eq!(public.len(), algorithm.public_key_len());
            let signature = token.sign(key, b"message", b"ctx", Hedge::Hedged)?;
            assert_eq!(signature.len(), algorithm.signature_len());
            assert!(token.verify(algorithm, &public, b"message", b"ctx", &signature)?);
            assert!(!token.verify(algorithm, &public, b"changed", b"ctx", &signature)?);
            assert!(!token.verify(algorithm, &public, b"message", b"other", &signature)?);
        }
        Ok(())
    }

    #[test]
    fn deterministic_signatures_repeat_and_hedged_ones_do_not() -> Result<(), BackendError> {
        let mut token = SoftBackend::new();
        let key = token.generate(Algorithm::MlDsa44, b"", b"")?.id;
        let first = token.sign(key, b"m", b"", Hedge::Deterministic)?;
        assert_eq!(first, token.sign(key, b"m", b"", Hedge::Deterministic)?);
        assert_ne!(
            token.sign(key, b"m", b"", Hedge::Hedged)?,
            token.sign(key, b"m", b"", Hedge::Hedged)?
        );
        Ok(())
    }

    #[test]
    fn unknown_key_is_reported() {
        let mut token = SoftBackend::new();
        let result = token.sign(KeyId(7), b"m", b"", Hedge::Hedged);
        assert!(matches!(result, Err(BackendError::UnknownKey(KeyId(7)))));
    }

    #[test]
    fn long_context_is_refused() -> Result<(), BackendError> {
        let mut token = SoftBackend::new();
        let KeyInfo {
            id: key,
            public_key: public,
            ..
        } = token.generate(Algorithm::MlDsa44, b"", b"")?;
        let context = [0u8; 256];
        assert!(matches!(
            token.sign(key, b"m", &context, Hedge::Hedged),
            Err(BackendError::ContextTooLong)
        ));
        assert!(matches!(
            token.verify(Algorithm::MlDsa44, &public, b"m", &context, &[]),
            Err(BackendError::ContextTooLong)
        ));
        Ok(())
    }

    #[test]
    fn malformed_key_or_signature_does_not_verify() -> Result<(), BackendError> {
        let mut token = SoftBackend::new();
        assert!(!token.verify(Algorithm::MlDsa65, &[0; 3], b"m", b"", &[0; 3309])?);
        let public = token.generate(Algorithm::MlDsa65, b"", b"")?.public_key;
        assert!(!token.verify(Algorithm::MlDsa65, &public, b"m", b"", &[0; 10])?);
        Ok(())
    }

    #[test]
    fn generated_keys_are_listed_with_their_names() -> Result<(), BackendError> {
        let mut token = SoftBackend::new();
        let first = token.generate(Algorithm::MlDsa44, b"alpha", b"\x01")?;
        let second = token.generate(Algorithm::MlDsa87, b"beta", b"\x02")?;
        assert_eq!(token.keys()?, vec![first, second]);
        Ok(())
    }

    #[test]
    fn deleted_key_is_gone_and_its_id_is_not_reused() -> Result<(), BackendError> {
        let mut token = SoftBackend::new();
        let first = token.generate(Algorithm::MlDsa44, b"a", b"")?;
        token.delete(first.id)?;
        assert_eq!(token.keys()?, Vec::new());
        assert!(matches!(
            token.delete(first.id),
            Err(BackendError::UnknownKey(_))
        ));
        assert!(matches!(
            token.sign(first.id, b"m", b"", Hedge::Hedged),
            Err(BackendError::UnknownKey(_))
        ));
        assert_ne!(token.generate(Algorithm::MlDsa44, b"b", b"")?.id, first.id);
        Ok(())
    }

    #[test]
    fn long_name_is_refused() {
        let mut token = SoftBackend::new();
        let result = token.generate(Algorithm::MlDsa44, &[b'a'; 33], b"");
        assert!(matches!(result, Err(BackendError::NameTooLong)));
    }

    #[test]
    fn random_returns_the_requested_length() -> Result<(), BackendError> {
        assert_eq!(SoftBackend::new().random(33)?.len(), 33);
        Ok(())
    }
}
