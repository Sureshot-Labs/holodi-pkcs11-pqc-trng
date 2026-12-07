//! Sessions, objects and operations of the provider, in safe Rust. The C entry points in `ffi`
//! only turn pointers into the values used here and back.
//!
//! Every key pair is two token objects (`CKA_TOKEN` true): the keys live on the token, not in a
//! session, so they are still there when another process opens the library.

use std::collections::HashMap;

use cryptoki_sys::{
    CK_ATTRIBUTE_TYPE, CK_KEY_TYPE, CK_MECHANISM_TYPE, CK_OBJECT_CLASS, CK_RV, CK_ULONG,
    CKA_ALWAYS_AUTHENTICATE, CKA_ALWAYS_SENSITIVE, CKA_CLASS, CKA_DECRYPT, CKA_DERIVE, CKA_ENCRYPT,
    CKA_EXTRACTABLE, CKA_ID, CKA_KEY_GEN_MECHANISM, CKA_KEY_TYPE, CKA_LABEL, CKA_LOCAL,
    CKA_MODIFIABLE, CKA_NEVER_EXTRACTABLE, CKA_PARAMETER_SET, CKA_PRIVATE, CKA_SENSITIVE, CKA_SIGN,
    CKA_SIGN_RECOVER, CKA_TOKEN, CKA_UNWRAP, CKA_VALUE, CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_WRAP,
    CKK_ML_DSA, CKK_SLH_DSA, CKM_ML_DSA, CKM_ML_DSA_KEY_PAIR_GEN, CKM_SLH_DSA,
    CKM_SLH_DSA_KEY_PAIR_GEN, CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CKP_ML_DSA_44, CKP_ML_DSA_65,
    CKP_ML_DSA_87, CKP_SLH_DSA_SHA2_128F, CKP_SLH_DSA_SHA2_128S, CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID, CKR_ATTRIBUTE_VALUE_INVALID, CKR_DEVICE_ERROR, CKR_DEVICE_MEMORY,
    CKR_KEY_HANDLE_INVALID, CKR_KEY_TYPE_INCONSISTENT, CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID, CKR_OBJECT_HANDLE_INVALID, CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED, CKR_SESSION_HANDLE_INVALID, CKR_SESSION_READ_ONLY,
    CKR_SIGNATURE_INVALID, CKR_TEMPLATE_INCOMPLETE,
};

use crate::backend::{Algorithm, Backend, BackendError, Hedge, KeyId, KeyInfo, TokenDescription};

/// A session or object handle. Zero is `CK_INVALID_HANDLE` and never handed out.
pub type Handle = CK_ULONG;

/// One attribute of a template: its type and its value bytes as the caller laid them out.
pub type Attribute = (CK_ATTRIBUTE_TYPE, Vec<u8>);

/// Which half of a key pair an object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Public,
    Private,
}

/// The signing variant and context string of a sign or verify operation
/// (`CK_SIGN_ADDITIONAL_CONTEXT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignParams {
    pub hedge: Hedge,
    pub context: Vec<u8>,
}

impl Default for SignParams {
    fn default() -> Self {
        Self {
            hedge: Hedge::Hedged,
            context: Vec::new(),
        }
    }
}

/// A sign or verify operation between its `Init` and its last call.
struct Operation {
    key: KeyInfo,
    params: SignParams,
    /// Data collected by `Update` calls.
    data: Vec<u8>,
}

#[derive(Default)]
struct Session {
    read_write: bool,
    found: Option<Vec<Handle>>,
    sign: Option<Operation>,
    verify: Option<Operation>,
}

fn ulong(value: CK_ULONG) -> Vec<u8> {
    value.to_ne_bytes().to_vec()
}

fn boolean(value: bool) -> Vec<u8> {
    vec![u8::from(value)]
}

fn key_type(algorithm: Algorithm) -> CK_KEY_TYPE {
    match algorithm {
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => CKK_ML_DSA,
        Algorithm::SlhDsaSha2_128s | Algorithm::SlhDsaSha2_128f => CKK_SLH_DSA,
    }
}

fn parameter_set(algorithm: Algorithm) -> CK_ULONG {
    match algorithm {
        Algorithm::MlDsa44 => CKP_ML_DSA_44,
        Algorithm::MlDsa65 => CKP_ML_DSA_65,
        Algorithm::MlDsa87 => CKP_ML_DSA_87,
        Algorithm::SlhDsaSha2_128s => CKP_SLH_DSA_SHA2_128S,
        Algorithm::SlhDsaSha2_128f => CKP_SLH_DSA_SHA2_128F,
    }
}

/// The key-pair generation and the signature mechanism of an algorithm's family.
fn mechanisms(algorithm: Algorithm) -> (CK_MECHANISM_TYPE, CK_MECHANISM_TYPE) {
    if key_type(algorithm) == CKK_ML_DSA {
        (CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA)
    } else {
        (CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA)
    }
}

/// The algorithm a key-pair generation mechanism and a `CKA_PARAMETER_SET` value name.
fn algorithm_for(mechanism: CK_MECHANISM_TYPE, set: CK_ULONG) -> Result<Algorithm, CK_RV> {
    if mechanism != CKM_ML_DSA_KEY_PAIR_GEN && mechanism != CKM_SLH_DSA_KEY_PAIR_GEN {
        return Err(CKR_MECHANISM_INVALID);
    }
    Algorithm::ALL
        .into_iter()
        .find(|&algorithm| mechanisms(algorithm).0 == mechanism && parameter_set(algorithm) == set)
        .ok_or(CKR_ATTRIBUTE_VALUE_INVALID)
}

fn object_handle(key: KeyId, class: Class) -> Handle {
    let half = match class {
        Class::Public => 1,
        Class::Private => 2,
    };
    Handle::from(key.0) * 2 + half
}

/// The value of attribute `kind` of one half of a key pair, or the PKCS #11 error for it.
fn attribute_of(key: &KeyInfo, class: Class, kind: CK_ATTRIBUTE_TYPE) -> Result<Vec<u8>, CK_RV> {
    let private = class == Class::Private;
    let class_value: CK_OBJECT_CLASS = if private {
        CKO_PRIVATE_KEY
    } else {
        CKO_PUBLIC_KEY
    };
    Ok(match kind {
        CKA_CLASS => ulong(class_value),
        CKA_KEY_TYPE => ulong(key_type(key.algorithm)),
        CKA_PARAMETER_SET => ulong(parameter_set(key.algorithm)),
        CKA_KEY_GEN_MECHANISM => ulong(mechanisms(key.algorithm).0),
        CKA_LABEL => key.label.clone(),
        CKA_ID => key.object_id.clone(),
        CKA_TOKEN | CKA_LOCAL => boolean(true),
        CKA_VALUE if !private => key.public_key.clone(),
        CKA_VALUE => return Err(CKR_ATTRIBUTE_SENSITIVE),
        CKA_SIGN => boolean(private),
        CKA_VERIFY => boolean(!private),
        // no login is needed to see the object, it cannot be changed, and it has no other use
        CKA_PRIVATE | CKA_MODIFIABLE | CKA_ENCRYPT | CKA_DECRYPT | CKA_WRAP | CKA_UNWRAP
        | CKA_DERIVE | CKA_SIGN_RECOVER | CKA_VERIFY_RECOVER => boolean(false),
        CKA_SENSITIVE | CKA_ALWAYS_SENSITIVE | CKA_NEVER_EXTRACTABLE if private => boolean(true),
        CKA_EXTRACTABLE | CKA_ALWAYS_AUTHENTICATE if private => boolean(false),
        _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID),
    })
}

fn template_value(template: &[Attribute], kind: CK_ATTRIBUTE_TYPE) -> Option<&[u8]> {
    template
        .iter()
        .find(|(candidate, _)| *candidate == kind)
        .map(|(_, value)| value.as_slice())
}

fn backend_error(error: &BackendError) -> CK_RV {
    match error {
        BackendError::UnknownKey(_) => CKR_KEY_HANDLE_INVALID,
        BackendError::ContextTooLong => CKR_MECHANISM_PARAM_INVALID,
        BackendError::NameTooLong => CKR_ATTRIBUTE_VALUE_INVALID,
        BackendError::Unsupported(_) => CKR_MECHANISM_INVALID,
        BackendError::Full => CKR_DEVICE_MEMORY,
        BackendError::Device(_) => CKR_DEVICE_ERROR,
    }
}

/// The provider's state between `C_Initialize` and `C_Finalize`.
pub struct Token {
    backend: Box<dyn Backend>,
    sessions: HashMap<Handle, Session>,
    next_session: Handle,
    /// Key pairs as last listed by the backend.
    keys: Vec<KeyInfo>,
}

impl Token {
    #[must_use]
    pub fn new(backend: Box<dyn Backend>) -> Self {
        Self {
            backend,
            sessions: HashMap::new(),
            next_session: 1,
            keys: Vec::new(),
        }
    }

    #[must_use]
    pub fn describe(&self) -> TokenDescription {
        self.backend.describe()
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn open_session(&mut self, read_write: bool) -> Handle {
        let handle = self.next_session;
        self.next_session += 1;
        self.sessions.insert(
            handle,
            Session {
                read_write,
                ..Session::default()
            },
        );
        handle
    }

    /// # Errors
    /// `CKR_SESSION_HANDLE_INVALID` for a handle that is not an open session.
    pub fn session_is_read_write(&self, session: Handle) -> Result<bool, CK_RV> {
        self.sessions
            .get(&session)
            .map(|session| session.read_write)
            .ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    /// # Errors
    /// `CKR_SESSION_HANDLE_INVALID` for a handle that is not an open session.
    pub fn close_session(&mut self, session: Handle) -> Result<(), CK_RV> {
        self.sessions
            .remove(&session)
            .map(|_| ())
            .ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    pub fn close_all_sessions(&mut self) {
        self.sessions.clear();
    }

    /// # Errors
    /// `CKR_SESSION_HANDLE_INVALID` for a handle that is not an open session.
    pub fn check_session(&self, session: Handle) -> Result<(), CK_RV> {
        self.sessions
            .contains_key(&session)
            .then_some(())
            .ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    fn session(&mut self, session: Handle) -> Result<&mut Session, CK_RV> {
        self.sessions
            .get_mut(&session)
            .ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    fn refresh_keys(&mut self) -> Result<(), CK_RV> {
        self.keys = self.backend.keys().map_err(|error| backend_error(&error))?;
        Ok(())
    }

    fn object(&mut self, object: Handle) -> Result<(KeyInfo, Class), CK_RV> {
        if self.keys.is_empty() {
            self.refresh_keys()?;
        }
        for class in [Class::Public, Class::Private] {
            if let Some(key) = self
                .keys
                .iter()
                .find(|key| object_handle(key.id, class) == object)
            {
                return Ok((key.clone(), class));
            }
        }
        Err(CKR_OBJECT_HANDLE_INVALID)
    }

    /// Returns `len` random bytes from the token.
    ///
    /// # Errors
    /// An invalid session, or `CKR_DEVICE_ERROR` when the token fails.
    pub fn random(&mut self, session: Handle, len: usize) -> Result<Vec<u8>, CK_RV> {
        self.check_session(session)?;
        self.backend
            .random(len)
            .map_err(|error| backend_error(&error))
    }

    /// Starts a search for the objects whose attributes equal every entry of `template`.
    ///
    /// # Errors
    /// An invalid session, a search already active, or a token failure.
    pub fn find_init(&mut self, session: Handle, template: &[Attribute]) -> Result<(), CK_RV> {
        if self.session(session)?.found.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        self.refresh_keys()?;
        let mut found = Vec::new();
        for key in &self.keys {
            for class in [Class::Public, Class::Private] {
                let matches = template.iter().all(|(kind, value)| {
                    attribute_of(key, class, *kind).is_ok_and(|actual| actual == *value)
                });
                if matches {
                    found.push(object_handle(key.id, class));
                }
            }
        }
        self.session(session)?.found = Some(found);
        Ok(())
    }

    /// Returns up to `max` more handles of the active search.
    ///
    /// # Errors
    /// An invalid session or no active search.
    pub fn find(&mut self, session: Handle, max: usize) -> Result<Vec<Handle>, CK_RV> {
        let found = self
            .session(session)?
            .found
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let take = max.min(found.len());
        Ok(found.drain(..take).collect())
    }

    /// # Errors
    /// An invalid session or no active search.
    pub fn find_final(&mut self, session: Handle) -> Result<(), CK_RV> {
        self.session(session)?
            .found
            .take()
            .map(|_| ())
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)
    }

    /// The value of one attribute of an object.
    ///
    /// # Errors
    /// An invalid session or object, `CKR_ATTRIBUTE_TYPE_INVALID` for an attribute the object
    /// does not have, `CKR_ATTRIBUTE_SENSITIVE` for the value of a private key.
    pub fn attribute(
        &mut self,
        session: Handle,
        object: Handle,
        kind: CK_ATTRIBUTE_TYPE,
    ) -> Result<Vec<u8>, CK_RV> {
        self.check_session(session)?;
        let (key, class) = self.object(object)?;
        attribute_of(&key, class, kind)
    }

    /// Removes the key pair an object belongs to from the token. Destroying either half removes
    /// both: here a public key is of no use without its private key, and the reverse.
    ///
    /// # Errors
    /// An invalid session or object, `CKR_SESSION_READ_ONLY` for a session not opened read-write,
    /// or a token failure.
    pub fn destroy_object(&mut self, session: Handle, object: Handle) -> Result<(), CK_RV> {
        if !self.session_is_read_write(session)? {
            return Err(CKR_SESSION_READ_ONLY);
        }
        let (key, _) = self.object(object)?;
        self.backend
            .delete(key.id)
            .map_err(|error| backend_error(&error))?;
        self.keys.retain(|candidate| candidate.id != key.id);
        Ok(())
    }

    /// Generates a key pair on the token; returns the public and the private object handle.
    ///
    /// # Errors
    /// An invalid session or mechanism, a missing or unknown `CKA_PARAMETER_SET`, or a token
    /// failure.
    pub fn generate_key_pair(
        &mut self,
        session: Handle,
        mechanism: CK_MECHANISM_TYPE,
        public_template: &[Attribute],
        private_template: &[Attribute],
    ) -> Result<(Handle, Handle), CK_RV> {
        self.check_session(session)?;
        let pick = |kind| {
            template_value(public_template, kind).or_else(|| template_value(private_template, kind))
        };
        let set = pick(CKA_PARAMETER_SET).ok_or(CKR_TEMPLATE_INCOMPLETE)?;
        let set = <[u8; size_of::<CK_ULONG>()]>::try_from(set)
            .map(CK_ULONG::from_ne_bytes)
            .map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
        let algorithm = algorithm_for(mechanism, set)?;
        let label = pick(CKA_LABEL).unwrap_or_default();
        let object_id = pick(CKA_ID).unwrap_or_default();
        let key = self
            .backend
            .generate(algorithm, label, object_id)
            .map_err(|error| backend_error(&error))?;
        let handles = (
            object_handle(key.id, Class::Public),
            object_handle(key.id, Class::Private),
        );
        self.keys.push(key);
        Ok(handles)
    }

    fn operation(
        &mut self,
        mechanism: CK_MECHANISM_TYPE,
        params: SignParams,
        object: Handle,
        needs: Class,
    ) -> Result<Operation, CK_RV> {
        let (key, class) = self.object(object).map_err(|_| CKR_KEY_HANDLE_INVALID)?;
        if mechanism != CKM_ML_DSA && mechanism != CKM_SLH_DSA {
            return Err(CKR_MECHANISM_INVALID);
        }
        if mechanisms(key.algorithm).1 != mechanism || class != needs {
            return Err(CKR_KEY_TYPE_INCONSISTENT);
        }
        if params.context.len() > 255 {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        Ok(Operation {
            key,
            params,
            data: Vec::new(),
        })
    }

    /// Starts a signature with a private key object.
    ///
    /// # Errors
    /// An invalid session, key or mechanism, a context over 255 bytes, or a signature already
    /// in progress.
    pub fn sign_init(
        &mut self,
        session: Handle,
        mechanism: CK_MECHANISM_TYPE,
        params: SignParams,
        key: Handle,
    ) -> Result<(), CK_RV> {
        if self.session(session)?.sign.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        let operation = self.operation(mechanism, params, key, Class::Private)?;
        self.session(session)?.sign = Some(operation);
        Ok(())
    }

    /// The length of the signature the active operation will produce.
    ///
    /// # Errors
    /// An invalid session or no signature in progress.
    pub fn signature_len(&mut self, session: Handle) -> Result<usize, CK_RV> {
        let operation = self
            .session(session)?
            .sign
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        Ok(operation.key.algorithm.signature_len())
    }

    /// Adds data to the message of the active signature.
    ///
    /// # Errors
    /// An invalid session or no signature in progress.
    pub fn sign_update(&mut self, session: Handle, data: &[u8]) -> Result<(), CK_RV> {
        let operation = self
            .session(session)?
            .sign
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        operation.data.extend_from_slice(data);
        Ok(())
    }

    /// Signs the collected data followed by `data` and ends the operation.
    ///
    /// # Errors
    /// An invalid session, no signature in progress, or a token failure.
    pub fn sign_final(&mut self, session: Handle, data: &[u8]) -> Result<Vec<u8>, CK_RV> {
        let mut operation = self
            .session(session)?
            .sign
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        operation.data.extend_from_slice(data);
        let Operation { key, params, data } = operation;
        self.backend
            .sign(key.id, &data, &params.context, params.hedge)
            .map_err(|error| backend_error(&error))
    }

    /// Starts a verification with a public key object.
    ///
    /// # Errors
    /// An invalid session, key or mechanism, a context over 255 bytes, or a verification
    /// already in progress.
    pub fn verify_init(
        &mut self,
        session: Handle,
        mechanism: CK_MECHANISM_TYPE,
        params: SignParams,
        key: Handle,
    ) -> Result<(), CK_RV> {
        if self.session(session)?.verify.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        let operation = self.operation(mechanism, params, key, Class::Public)?;
        self.session(session)?.verify = Some(operation);
        Ok(())
    }

    /// Adds data to the message of the active verification.
    ///
    /// # Errors
    /// An invalid session or no verification in progress.
    pub fn verify_update(&mut self, session: Handle, data: &[u8]) -> Result<(), CK_RV> {
        let operation = self
            .session(session)?
            .verify
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        operation.data.extend_from_slice(data);
        Ok(())
    }

    /// Checks `signature` over the collected data followed by `data` and ends the operation.
    ///
    /// # Errors
    /// `CKR_SIGNATURE_INVALID` for a wrong signature; an invalid session, no verification in
    /// progress, or a token failure.
    pub fn verify_final(
        &mut self,
        session: Handle,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CK_RV> {
        let mut operation = self
            .session(session)?
            .verify
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        operation.data.extend_from_slice(data);
        let Operation { key, params, data } = operation;
        let valid = self
            .backend
            .verify(
                key.algorithm,
                &key.public_key,
                &data,
                &params.context,
                signature,
            )
            .map_err(|error| backend_error(&error))?;
        valid.then_some(()).ok_or(CKR_SIGNATURE_INVALID)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests assert; `?` keeps the setup short"
)]
mod tests {
    use cryptoki_sys::CKM_SHA256;

    use super::*;
    use crate::soft::SoftBackend;

    fn token() -> (Token, Handle) {
        let mut token = Token::new(Box::new(SoftBackend::new()));
        let session = token.open_session(false);
        (token, session)
    }

    fn set(value: CK_ULONG) -> Vec<Attribute> {
        vec![(CKA_PARAMETER_SET, ulong(value))]
    }

    fn generate(token: &mut Token, session: Handle) -> Result<(Handle, Handle), CK_RV> {
        let public = [
            set(CKP_ML_DSA_65),
            vec![(CKA_LABEL, b"demo".to_vec()), (CKA_ID, vec![7])],
        ]
        .concat();
        token.generate_key_pair(session, CKM_ML_DSA_KEY_PAIR_GEN, &public, &[])
    }

    #[test]
    fn generated_pair_is_found_by_class_and_id() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        let (public, private) = generate(&mut token, session)?;
        token.find_init(
            session,
            &[(CKA_CLASS, ulong(CKO_PRIVATE_KEY)), (CKA_ID, vec![7])],
        )?;
        assert_eq!(token.find(session, 10)?, vec![private]);
        assert_eq!(token.find(session, 10)?, vec![]);
        token.find_final(session)?;
        token.find_init(session, &[])?;
        assert_eq!(token.find(session, 1)?, vec![public]);
        assert_eq!(token.find(session, 1)?, vec![private]);
        Ok(())
    }

    #[test]
    fn attributes_describe_the_pair() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        let (public, private) = generate(&mut token, session)?;
        assert_eq!(
            token.attribute(session, public, CKA_KEY_TYPE)?,
            ulong(CKK_ML_DSA)
        );
        assert_eq!(
            token.attribute(session, public, CKA_PARAMETER_SET)?,
            ulong(CKP_ML_DSA_65)
        );
        assert_eq!(token.attribute(session, public, CKA_VALUE)?.len(), 1952);
        assert_eq!(token.attribute(session, private, CKA_LABEL)?, b"demo");
        assert_eq!(
            token.attribute(session, private, CKA_EXTRACTABLE)?,
            boolean(false)
        );
        assert_eq!(
            token.attribute(session, private, CKA_VALUE),
            Err(CKR_ATTRIBUTE_SENSITIVE)
        );
        assert_eq!(token.attribute(session, public, CKA_SIGN)?, boolean(false));
        assert_eq!(token.attribute(session, public, CKA_WRAP)?, boolean(false));
        assert_eq!(
            token.attribute(session, public, CKA_SENSITIVE),
            Err(CKR_ATTRIBUTE_TYPE_INVALID)
        );
        assert_eq!(
            token.attribute(session, 99, CKA_CLASS),
            Err(CKR_OBJECT_HANDLE_INVALID)
        );
        Ok(())
    }

    #[test]
    fn sign_then_verify_in_one_piece_and_in_parts() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        let (public, private) = generate(&mut token, session)?;
        let params = SignParams {
            hedge: Hedge::Deterministic,
            context: b"ctx".to_vec(),
        };
        token.sign_init(session, CKM_ML_DSA, params.clone(), private)?;
        assert_eq!(token.signature_len(session)?, 3309);
        let signature = token.sign_final(session, b"hello world")?;
        token.sign_init(session, CKM_ML_DSA, params.clone(), private)?;
        token.sign_update(session, b"hello ")?;
        token.sign_update(session, b"world")?;
        assert_eq!(token.sign_final(session, &[])?, signature);

        token.verify_init(session, CKM_ML_DSA, params.clone(), public)?;
        token.verify_update(session, b"hello ")?;
        token.verify_final(session, b"world", &signature)?;
        token.verify_init(session, CKM_ML_DSA, params, public)?;
        assert_eq!(
            token.verify_final(session, b"hello", &signature),
            Err(CKR_SIGNATURE_INVALID)
        );
        token.verify_init(session, CKM_ML_DSA, SignParams::default(), public)?;
        assert_eq!(
            token.verify_final(session, b"hello world", &signature),
            Err(CKR_SIGNATURE_INVALID)
        );
        Ok(())
    }

    #[test]
    fn operations_need_init_and_end_after_final() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        let (public, private) = generate(&mut token, session)?;
        assert_eq!(
            token.sign_final(session, b"m"),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        assert_eq!(
            token.sign_update(session, b"m"),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        assert_eq!(
            token.signature_len(session),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        assert_eq!(
            token.verify_update(session, b"m"),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        assert_eq!(
            token.verify_final(session, b"m", &[]),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        assert_eq!(token.find(session, 1), Err(CKR_OPERATION_NOT_INITIALIZED));
        assert_eq!(
            token.find_final(session),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        token.sign_init(session, CKM_ML_DSA, SignParams::default(), private)?;
        assert_eq!(
            token.sign_init(session, CKM_ML_DSA, SignParams::default(), private),
            Err(CKR_OPERATION_ACTIVE)
        );
        token.sign_final(session, b"m")?;
        assert_eq!(
            token.sign_final(session, b"m"),
            Err(CKR_OPERATION_NOT_INITIALIZED)
        );
        token.verify_init(session, CKM_ML_DSA, SignParams::default(), public)?;
        assert_eq!(
            token.verify_init(session, CKM_ML_DSA, SignParams::default(), public),
            Err(CKR_OPERATION_ACTIVE)
        );
        token.find_init(session, &[])?;
        assert_eq!(token.find_init(session, &[]), Err(CKR_OPERATION_ACTIVE));
        Ok(())
    }

    #[test]
    fn wrong_key_or_mechanism_is_refused() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        let (public, private) = generate(&mut token, session)?;
        let default = SignParams::default;
        assert_eq!(
            token.sign_init(session, CKM_ML_DSA, default(), public),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            token.verify_init(session, CKM_ML_DSA, default(), private),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            token.sign_init(session, CKM_SLH_DSA, default(), private),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            token.sign_init(session, CKM_SHA256, default(), private),
            Err(CKR_MECHANISM_INVALID)
        );
        assert_eq!(
            token.sign_init(session, CKM_ML_DSA, default(), 99),
            Err(CKR_KEY_HANDLE_INVALID)
        );
        let long = SignParams {
            hedge: Hedge::Hedged,
            context: vec![0; 256],
        };
        assert_eq!(
            token.sign_init(session, CKM_ML_DSA, long, private),
            Err(CKR_MECHANISM_PARAM_INVALID)
        );
        Ok(())
    }

    #[test]
    fn key_generation_checks_its_template() {
        let (mut token, session) = token();
        let generate = |token: &mut Token, mechanism, template: &[Attribute]| {
            token.generate_key_pair(session, mechanism, template, &[])
        };
        assert_eq!(
            generate(&mut token, CKM_ML_DSA_KEY_PAIR_GEN, &[]),
            Err(CKR_TEMPLATE_INCOMPLETE)
        );
        assert_eq!(
            generate(&mut token, CKM_ML_DSA_KEY_PAIR_GEN, &set(9)),
            Err(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        assert_eq!(
            generate(
                &mut token,
                CKM_ML_DSA_KEY_PAIR_GEN,
                &[(CKA_PARAMETER_SET, vec![1])]
            ),
            Err(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        assert_eq!(
            generate(&mut token, CKM_SHA256, &set(1)),
            Err(CKR_MECHANISM_INVALID)
        );
        let long_label = [set(CKP_ML_DSA_44), vec![(CKA_LABEL, vec![b'a'; 33])]].concat();
        assert_eq!(
            generate(&mut token, CKM_ML_DSA_KEY_PAIR_GEN, &long_label),
            Err(CKR_ATTRIBUTE_VALUE_INVALID)
        );
        assert!(
            generate(
                &mut token,
                CKM_SLH_DSA_KEY_PAIR_GEN,
                &set(CKP_SLH_DSA_SHA2_128F)
            )
            .is_ok()
        );
    }

    #[test]
    fn closed_or_unknown_session_is_refused() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        token.close_session(session)?;
        assert_eq!(
            token.close_session(session),
            Err(CKR_SESSION_HANDLE_INVALID)
        );
        assert_eq!(token.random(session, 4), Err(CKR_SESSION_HANDLE_INVALID));
        assert_eq!(
            token.find_init(session, &[]),
            Err(CKR_SESSION_HANDLE_INVALID)
        );
        assert_eq!(
            token.attribute(session, 1, CKA_CLASS),
            Err(CKR_SESSION_HANDLE_INVALID)
        );
        let again = token.open_session(true);
        assert_ne!(again, session);
        assert_eq!(token.session_is_read_write(again), Ok(true));
        assert_eq!(
            token.session_is_read_write(session),
            Err(CKR_SESSION_HANDLE_INVALID)
        );
        assert_eq!(token.random(again, 4)?.len(), 4);
        token.open_session(false);
        assert_eq!(token.session_count(), 2);
        token.close_all_sessions();
        assert_eq!(token.session_count(), 0);
        Ok(())
    }

    #[test]
    fn destroying_either_half_removes_the_pair() -> Result<(), CK_RV> {
        let (mut token, read_only) = token();
        let session = token.open_session(true);
        let (public, private) = generate(&mut token, session)?;
        assert_eq!(
            token.destroy_object(read_only, public),
            Err(CKR_SESSION_READ_ONLY)
        );
        token.destroy_object(session, public)?;
        assert_eq!(
            token.attribute(session, private, CKA_CLASS),
            Err(CKR_OBJECT_HANDLE_INVALID)
        );
        assert_eq!(
            token.destroy_object(session, private),
            Err(CKR_OBJECT_HANDLE_INVALID)
        );
        token.find_init(session, &[])?;
        assert_eq!(token.find(session, 5)?, vec![]);
        let (_, again) = generate(&mut token, session)?;
        assert_ne!(again, private);
        token.destroy_object(session, again)?;
        assert_eq!(
            token.sign_init(session, CKM_ML_DSA, SignParams::default(), again),
            Err(CKR_KEY_HANDLE_INVALID)
        );
        Ok(())
    }

    #[test]
    fn keys_outlive_the_session_that_made_them() -> Result<(), CK_RV> {
        let (mut token, session) = token();
        let (public, _) = generate(&mut token, session)?;
        token.close_session(session)?;
        let later = token.open_session(false);
        token.find_init(later, &[(CKA_CLASS, ulong(CKO_PUBLIC_KEY))])?;
        assert_eq!(token.find(later, 5)?, vec![public]);
        Ok(())
    }
}
