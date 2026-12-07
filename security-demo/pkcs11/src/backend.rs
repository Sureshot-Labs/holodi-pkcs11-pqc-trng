//! What the PKCS #11 layer needs from a token, whatever carries it out.

use thiserror::Error;

/// A signature algorithm and parameter set the token offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
    SlhDsaSha2_128f,
}

impl Algorithm {
    /// Every algorithm, in the order the mechanism list reports them.
    pub const ALL: [Self; 5] = [
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::SlhDsaSha2_128s,
        Self::SlhDsaSha2_128f,
    ];

    /// Length of the encoded public key in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => 32,
        }
    }

    /// Length of a signature in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::SlhDsaSha2_128s => 7856,
            Self::SlhDsaSha2_128f => 17088,
        }
    }
}

/// Which signing variant the caller asked for (`CK_HEDGE_TYPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hedge {
    /// Fresh randomness goes into the signature.
    Hedged,
    /// The signature depends only on the key and the message.
    Deterministic,
}

/// Names a private key held by the token; the key itself never leaves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyId(pub u32);

/// Why a token operation failed.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("the token does not hold key {0:?}")]
    UnknownKey(KeyId),
    #[error("the context string is longer than 255 bytes")]
    ContextTooLong,
    #[error("a key label or id is longer than {MAX_NAME} bytes")]
    NameTooLong,
    #[error("the token has no room for another key")]
    Full,
    #[error("the token does not offer this operation: {0}")]
    Unsupported(&'static str),
    #[error("the token failed: {0}")]
    Device(String),
}

/// A key pair on the token, as much of it as leaves the token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: KeyId,
    pub algorithm: Algorithm,
    pub public_key: Vec<u8>,
    /// `CKA_LABEL` given at generation.
    pub label: Vec<u8>,
    /// `CKA_ID` given at generation.
    pub object_id: Vec<u8>,
}

/// The longest `CKA_LABEL` or `CKA_ID` a token stores, in bytes.
pub const MAX_NAME: usize = 32;

/// Text the token reports about itself.
#[derive(Clone, Debug)]
pub struct TokenDescription {
    pub label: &'static str,
    pub model: &'static str,
    pub serial: String,
    /// Whether the keys live in a hardware device.
    pub hardware: bool,
}

/// A token: it generates and holds private keys, signs with them, verifies, and gives randomness.
pub trait Backend: Send {
    /// Describes the token.
    fn describe(&self) -> TokenDescription;

    /// Returns `len` random bytes from the token's generator.
    ///
    /// # Errors
    /// Fails when the token cannot be reached or reports an error.
    fn random(&mut self, len: usize) -> Result<Vec<u8>, BackendError>;

    /// Lists the key pairs the token holds.
    ///
    /// # Errors
    /// Fails when the token cannot be reached or reports an error.
    fn keys(&mut self) -> Result<Vec<KeyInfo>, BackendError>;

    /// Generates a key pair on the token, stored under `label` and `object_id`.
    ///
    /// # Errors
    /// Fails when a name is longer than [`MAX_NAME`], the token is full, cannot be reached or
    /// reports an error.
    fn generate(
        &mut self,
        algorithm: Algorithm,
        label: &[u8],
        object_id: &[u8],
    ) -> Result<KeyInfo, BackendError>;

    /// Removes a key pair from the token.
    ///
    /// # Errors
    /// Fails for an unknown key, or when the token cannot be reached or reports an error.
    fn delete(&mut self, key: KeyId) -> Result<(), BackendError>;

    /// Signs `message` with the private key `key` and the context string `context`.
    ///
    /// # Errors
    /// Fails for an unknown key, a context longer than 255 bytes, or a token error.
    fn sign(
        &mut self,
        key: KeyId,
        message: &[u8],
        context: &[u8],
        hedge: Hedge,
    ) -> Result<Vec<u8>, BackendError>;

    /// Checks `signature` over `message` against an encoded public key.
    ///
    /// # Errors
    /// Fails when the token cannot be reached or reports an error; a wrong signature is `Ok(false)`.
    fn verify(
        &mut self,
        algorithm: Algorithm,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, BackendError>;
}
