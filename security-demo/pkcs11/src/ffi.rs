//! The C entry points of PKCS #11. Each one checks its pointers, turns them into values and
//! calls [`Token`]; nothing is decided here.
//!
//! Safety, for every function in this module: the caller is a PKCS #11 application, and each
//! pointer it passes must be null or valid for the length the same call states, as the standard
//! requires of it.

#![expect(
    clippy::missing_safety_doc,
    reason = "one contract for all, in the module docs"
)]

use std::ffi::c_void;
use std::sync::{Mutex, MutexGuard};

use cryptoki_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_BYTE, CK_C_INITIALIZE_ARGS, CK_FLAGS, CK_FUNCTION_LIST, CK_INFO,
    CK_INTERFACE, CK_MECHANISM, CK_MECHANISM_INFO, CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_RV,
    CK_SESSION_HANDLE, CK_SESSION_INFO, CK_SIGN_ADDITIONAL_CONTEXT, CK_SLOT_ID, CK_SLOT_INFO,
    CK_TOKEN_INFO, CK_ULONG, CK_UNAVAILABLE_INFORMATION, CK_USER_TYPE, CK_UTF8CHAR, CK_VERSION,
    CKF_GENERATE_KEY_PAIR, CKF_HW, CKF_HW_SLOT, CKF_REMOVABLE_DEVICE, CKF_RNG, CKF_RW_SESSION,
    CKF_SERIAL_SESSION, CKF_SIGN, CKF_TOKEN_INITIALIZED, CKF_TOKEN_PRESENT, CKF_VERIFY,
    CKH_DETERMINISTIC_REQUIRED, CKH_HEDGE_PREFERRED, CKH_HEDGE_REQUIRED, CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKP_ML_DSA_44, CKP_ML_DSA_87,
    CKR_ARGUMENTS_BAD, CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID, CKR_BUFFER_TOO_SMALL,
    CKR_CANT_LOCK, CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_GENERAL_ERROR, CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_OK,
    CKR_SESSION_PARALLEL_NOT_SUPPORTED, CKR_SLOT_ID_INVALID, CKR_TOKEN_NOT_PRESENT,
    CKR_USER_PIN_NOT_INITIALIZED, CKS_RO_PUBLIC_SESSION, CKS_RW_PUBLIC_SESSION,
};

use crate::backend::{Backend, Hedge};
use crate::fnlist::{FUNCTION_LIST_2_40, FUNCTION_LIST_3_0, FUNCTION_LIST_3_2};
use crate::hid::HidBackend;
use crate::soft::SoftBackend;
use crate::token::{Attribute, SignParams, Token};

/// The one slot this provider has.
const SLOT: CK_SLOT_ID = 0;
/// Environment variable that picks the token: `soft` is the host software mock, anything else
/// the connected board.
const BACKEND_VARIABLE: &str = "HOLODI_PKCS11_BACKEND";
const MANUFACTURER: &str = "Sureshot Labs";
const MECHANISMS: [CK_MECHANISM_TYPE; 4] = [
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_DSA,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKM_SLH_DSA,
];

/// The library between `C_Initialize` and `C_Finalize`; `token` is `None` when no token is
/// in the slot.
struct Library {
    token: Option<Token>,
}

static LIBRARY: Mutex<Option<Library>> = Mutex::new(None);

/// A static that holds pointers to other statics and is never written.
struct ReadOnly<T>(T);
// SAFETY: the wrapped value is immutable and points only at immutable statics.
unsafe impl<T> Sync for ReadOnly<T> {}

static INTERFACE_NAME: [u8; 8] = *b"PKCS 11\0";

static INTERFACES: ReadOnly<[CK_INTERFACE; 2]> = ReadOnly([
    CK_INTERFACE {
        pInterfaceName: INTERFACE_NAME.as_ptr().cast_mut(),
        pFunctionList: (&raw const FUNCTION_LIST_3_2).cast_mut().cast(),
        flags: 0,
    },
    CK_INTERFACE {
        pInterfaceName: INTERFACE_NAME.as_ptr().cast_mut(),
        pFunctionList: (&raw const FUNCTION_LIST_3_0).cast_mut().cast(),
        flags: 0,
    },
]);

fn lock() -> Result<MutexGuard<'static, Option<Library>>, CK_RV> {
    LIBRARY.lock().map_err(|_| CKR_GENERAL_ERROR)
}

fn result(outcome: Result<(), CK_RV>) -> CK_RV {
    outcome.err().unwrap_or(CKR_OK)
}

/// Runs `work` on the initialized library.
fn with_library(work: impl FnOnce(&mut Library) -> Result<(), CK_RV>) -> CK_RV {
    result(lock().and_then(|mut guard| work(guard.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?)))
}

/// Runs `work` on the token in the slot.
fn with_token(work: impl FnOnce(&mut Token) -> Result<(), CK_RV>) -> CK_RV {
    with_library(|library| work(library.token.as_mut().ok_or(CKR_TOKEN_NOT_PRESENT)?))
}

fn check_slot(slot: CK_SLOT_ID) -> Result<(), CK_RV> {
    (slot == SLOT).then_some(()).ok_or(CKR_SLOT_ID_INVALID)
}

fn length(len: CK_ULONG) -> Result<usize, CK_RV> {
    usize::try_from(len).map_err(|_| CKR_ARGUMENTS_BAD)
}

fn count(len: usize) -> CK_ULONG {
    CK_ULONG::try_from(len).unwrap_or(CK_ULONG::MAX)
}

/// `text` padded with spaces to a fixed-width PKCS #11 string field.
fn padded<const N: usize>(text: &str) -> [CK_UTF8CHAR; N] {
    let mut field = [b' '; N];
    for (slot, byte) in field.iter_mut().zip(text.bytes()) {
        *slot = byte;
    }
    field
}

/// The `len` bytes at `data`; a null pointer is accepted only with a zero length.
unsafe fn bytes<'a>(data: *const CK_BYTE, len: CK_ULONG) -> Result<&'a [u8], CK_RV> {
    let len = length(len)?;
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: non-null, and valid for `len` bytes by the module's contract.
    Ok(unsafe { std::slice::from_raw_parts(data, len) })
}

/// Writes `value` through `target`.
unsafe fn store<T>(target: *mut T, value: T) -> Result<(), CK_RV> {
    if target.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: non-null, and valid for one `T` by the module's contract.
    unsafe { target.write(value) };
    Ok(())
}

/// The PKCS #11 convention for returning a byte string: with a null `out` only the length is
/// reported; a buffer that is too small gets the length and `CKR_BUFFER_TOO_SMALL`.
unsafe fn output(data: &[u8], out: *mut CK_BYTE, out_len: *mut CK_ULONG) -> Result<(), CK_RV> {
    if out_len.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: non-null, and valid for one `CK_ULONG` by the module's contract.
    let capacity = length(unsafe { out_len.read() })?;
    // SAFETY: as above.
    unsafe { out_len.write(count(data.len())) };
    if out.is_null() {
        return Ok(());
    }
    if capacity < data.len() {
        return Err(CKR_BUFFER_TOO_SMALL);
    }
    // SAFETY: `out` is valid for `capacity` bytes, which is at least `data.len()`.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    Ok(())
}

/// Copies an attribute template into owned values.
unsafe fn template(
    attributes: *const CK_ATTRIBUTE,
    len: CK_ULONG,
) -> Result<Vec<Attribute>, CK_RV> {
    let len = length(len)?;
    if len == 0 {
        return Ok(Vec::new());
    }
    if attributes.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: non-null, and valid for `len` attributes by the module's contract.
    let attributes = unsafe { std::slice::from_raw_parts(attributes, len) };
    let mut values = Vec::with_capacity(len);
    for attribute in attributes {
        // SAFETY: each attribute's value pointer is valid for its stated length.
        let value = unsafe { bytes(attribute.pValue.cast(), attribute.ulValueLen) }?;
        values.push((attribute.type_, value.to_vec()));
    }
    Ok(values)
}

/// Reads a sign or verify mechanism and its optional `CK_SIGN_ADDITIONAL_CONTEXT`.
unsafe fn sign_mechanism(
    mechanism: *const CK_MECHANISM,
) -> Result<(CK_MECHANISM_TYPE, SignParams), CK_RV> {
    if mechanism.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: non-null, and valid for one mechanism by the module's contract.
    let mechanism = unsafe { mechanism.read() };
    if mechanism.pParameter.is_null() || mechanism.ulParameterLen == 0 {
        return Ok((mechanism.mechanism, SignParams::default()));
    }
    if length(mechanism.ulParameterLen)? != size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    // SAFETY: non-null and of the size of the structure, checked above.
    let extra = unsafe {
        mechanism
            .pParameter
            .cast::<CK_SIGN_ADDITIONAL_CONTEXT>()
            .read_unaligned()
    };
    let hedge = match extra.hedgeVariant {
        CKH_HEDGE_PREFERRED | CKH_HEDGE_REQUIRED => Hedge::Hedged,
        CKH_DETERMINISTIC_REQUIRED => Hedge::Deterministic,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID),
    };
    // SAFETY: the context pointer is valid for its stated length.
    let context = unsafe { bytes(extra.pContext, extra.ulContextLen) }?.to_vec();
    Ok((mechanism.mechanism, SignParams { hedge, context }))
}

/// The token in the slot: the connected board, or the software mock when the environment asks
/// for it. `None` when no board answers.
fn backend_from_environment() -> Option<Box<dyn Backend>> {
    match std::env::var(BACKEND_VARIABLE).as_deref() {
        Ok("soft") => Some(Box::new(SoftBackend::new())),
        _ => HidBackend::open()
            .ok()
            .map(|backend| Box::new(backend) as Box<dyn Backend>),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Initialize(args: *mut c_void) -> CK_RV {
    result((|| {
        if !args.is_null() {
            // SAFETY: a non-null argument is a `CK_C_INITIALIZE_ARGS` by the standard.
            let args = unsafe { args.cast::<CK_C_INITIALIZE_ARGS>().read() };
            if !args.pReserved.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let callbacks = [
                args.CreateMutex.is_some(),
                args.DestroyMutex.is_some(),
                args.LockMutex.is_some(),
                args.UnlockMutex.is_some(),
            ];
            let os_locking = args.flags & cryptoki_sys::CKF_OS_LOCKING_OK != 0;
            if callbacks.contains(&true) && !os_locking {
                // application-supplied mutexes only: this library locks with the OS
                return Err(CKR_CANT_LOCK);
            }
        }
        let mut library = lock()?;
        if library.is_some() {
            return Err(CKR_CRYPTOKI_ALREADY_INITIALIZED);
        }
        *library = Some(Library {
            token: backend_from_environment().map(Token::new),
        });
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Finalize(reserved: *mut c_void) -> CK_RV {
    result((|| {
        if !reserved.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        lock()?
            .take()
            .map(|_| ())
            .ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)
    })())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
    with_library(|_| {
        let value = CK_INFO {
            cryptokiVersion: CK_VERSION { major: 3, minor: 2 },
            manufacturerID: padded(MANUFACTURER),
            flags: 0,
            libraryDescription: padded("Holodi PKCS #11"),
            libraryVersion: CK_VERSION { major: 0, minor: 1 },
        };
        // SAFETY: by the module's contract.
        unsafe { store(info, value) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    // SAFETY: by the module's contract.
    result(unsafe { store(list, (&raw const FUNCTION_LIST_2_40).cast_mut()) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInterfaceList(list: *mut CK_INTERFACE, len: *mut CK_ULONG) -> CK_RV {
    result((|| {
        if len.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: non-null, valid for one `CK_ULONG` by the module's contract.
        let capacity = length(unsafe { len.read() })?;
        // SAFETY: as above.
        unsafe { len.write(count(INTERFACES.0.len())) };
        if list.is_null() {
            return Ok(());
        }
        if capacity < INTERFACES.0.len() {
            return Err(CKR_BUFFER_TOO_SMALL);
        }
        // SAFETY: `list` is valid for `capacity` entries, at least as many as are copied.
        unsafe { std::ptr::copy_nonoverlapping(INTERFACES.0.as_ptr(), list, INTERFACES.0.len()) };
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInterface(
    name: *mut CK_UTF8CHAR,
    version: *mut CK_VERSION,
    interface: *mut *mut CK_INTERFACE,
    flags: CK_FLAGS,
) -> CK_RV {
    result((|| {
        if !name.is_null() {
            // SAFETY: a non-null name is a NUL-terminated string by the standard.
            let name = unsafe { std::ffi::CStr::from_ptr(name.cast()) };
            if name.to_bytes_with_nul() != INTERFACE_NAME {
                return Err(CKR_ARGUMENTS_BAD);
            }
        }
        let index = if version.is_null() {
            0
        } else {
            // SAFETY: non-null, valid for one `CK_VERSION` by the module's contract.
            match unsafe { version.read() } {
                CK_VERSION { major: 3, minor: 2 } => 0,
                CK_VERSION { major: 3, minor: 0 } => 1,
                CK_VERSION { .. } => return Err(CKR_ARGUMENTS_BAD),
            }
        };
        if flags != 0 {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let chosen = INTERFACES.0.get(index).ok_or(CKR_GENERAL_ERROR)?;
        // SAFETY: by the module's contract.
        unsafe { store(interface, std::ptr::from_ref(chosen).cast_mut()) }
    })())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    slots: *mut CK_SLOT_ID,
    len: *mut CK_ULONG,
) -> CK_RV {
    with_library(|library| {
        let listed = token_present == 0 || library.token.is_some();
        let ids: &[CK_SLOT_ID] = if listed { &[SLOT] } else { &[] };
        if len.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: non-null, valid for one `CK_ULONG` by the module's contract.
        let capacity = length(unsafe { len.read() })?;
        // SAFETY: as above.
        unsafe { len.write(count(ids.len())) };
        if slots.is_null() {
            return Ok(());
        }
        if capacity < ids.len() {
            return Err(CKR_BUFFER_TOO_SMALL);
        }
        // SAFETY: `slots` is valid for `capacity` entries, at least as many as are copied.
        unsafe { std::ptr::copy_nonoverlapping(ids.as_ptr(), slots, ids.len()) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotInfo(slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    with_library(|library| {
        check_slot(slot)?;
        let hardware = library
            .token
            .as_ref()
            .is_some_and(|token| token.describe().hardware);
        let mut flags = CKF_REMOVABLE_DEVICE;
        if library.token.is_some() {
            flags |= CKF_TOKEN_PRESENT;
        }
        if hardware {
            flags |= CKF_HW_SLOT;
        }
        let value = CK_SLOT_INFO {
            slotDescription: padded("Holodi token slot"),
            manufacturerID: padded(MANUFACTURER),
            flags,
            hardwareVersion: CK_VERSION { major: 0, minor: 1 },
            firmwareVersion: CK_VERSION { major: 0, minor: 1 },
        };
        // SAFETY: by the module's contract.
        unsafe { store(info, value) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetTokenInfo(slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    with_token(|token| {
        check_slot(slot)?;
        let description = token.describe();
        let value = CK_TOKEN_INFO {
            label: padded(description.label),
            manufacturerID: padded(MANUFACTURER),
            model: padded(description.model),
            serialNumber: padded(&description.serial),
            flags: CKF_RNG | CKF_TOKEN_INITIALIZED,
            ulSessionCount: count(token.session_count()),
            ulRwSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            hardwareVersion: CK_VERSION { major: 0, minor: 1 },
            firmwareVersion: CK_VERSION { major: 0, minor: 1 },
            utcTime: [b' '; 16],
            ..CK_TOKEN_INFO::default()
        };
        // SAFETY: by the module's contract.
        unsafe { store(info, value) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismList(
    slot: CK_SLOT_ID,
    mechanisms: *mut CK_MECHANISM_TYPE,
    len: *mut CK_ULONG,
) -> CK_RV {
    with_token(|_| {
        check_slot(slot)?;
        if len.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: non-null, valid for one `CK_ULONG` by the module's contract.
        let capacity = length(unsafe { len.read() })?;
        // SAFETY: as above.
        unsafe { len.write(count(MECHANISMS.len())) };
        if mechanisms.is_null() {
            return Ok(());
        }
        if capacity < MECHANISMS.len() {
            return Err(CKR_BUFFER_TOO_SMALL);
        }
        // SAFETY: `mechanisms` is valid for `capacity` entries, at least as many as are copied.
        unsafe { std::ptr::copy_nonoverlapping(MECHANISMS.as_ptr(), mechanisms, MECHANISMS.len()) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slot: CK_SLOT_ID,
    mechanism: CK_MECHANISM_TYPE,
    info: *mut CK_MECHANISM_INFO,
) -> CK_RV {
    with_token(|token| {
        check_slot(slot)?;
        let hardware = if token.describe().hardware { CKF_HW } else { 0 };
        let (flags, sizes) = match mechanism {
            CKM_ML_DSA_KEY_PAIR_GEN => (CKF_GENERATE_KEY_PAIR, (CKP_ML_DSA_44, CKP_ML_DSA_87)),
            CKM_ML_DSA => (CKF_SIGN | CKF_VERIFY, (CKP_ML_DSA_44, CKP_ML_DSA_87)),
            CKM_SLH_DSA_KEY_PAIR_GEN => (CKF_GENERATE_KEY_PAIR, (0, 0)),
            CKM_SLH_DSA => (CKF_SIGN | CKF_VERIFY, (0, 0)),
            _ => return Err(CKR_MECHANISM_INVALID),
        };
        let value = CK_MECHANISM_INFO {
            ulMinKeySize: sizes.0,
            ulMaxKeySize: sizes.1,
            flags: flags | hardware,
        };
        // SAFETY: by the module's contract.
        unsafe { store(info, value) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_OpenSession(
    slot: CK_SLOT_ID,
    flags: CK_FLAGS,
    _application: *mut c_void,
    _notify: cryptoki_sys::CK_NOTIFY,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    with_token(|token| {
        check_slot(slot)?;
        if flags & CKF_SERIAL_SESSION == 0 {
            return Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
        }
        if session.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let handle = token.open_session(flags & CKF_RW_SESSION != 0);
        // SAFETY: non-null, checked above.
        unsafe { store(session, handle) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    with_token(|token| token.close_session(session))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseAllSessions(slot: CK_SLOT_ID) -> CK_RV {
    with_token(|token| {
        check_slot(slot)?;
        token.close_all_sessions();
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
    with_token(|token| {
        let read_write = token.session_is_read_write(session)?;
        let value = CK_SESSION_INFO {
            slotID: SLOT,
            state: if read_write {
                CKS_RW_PUBLIC_SESSION
            } else {
                CKS_RO_PUBLIC_SESSION
            },
            flags: CKF_SERIAL_SESSION | if read_write { CKF_RW_SESSION } else { 0 },
            ulDeviceError: 0,
        };
        // SAFETY: by the module's contract.
        unsafe { store(info, value) }
    })
}

/// The token has no PIN: every object is public, so there is nothing to log in to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Login(
    session: CK_SESSION_HANDLE,
    _user: CK_USER_TYPE,
    _pin: *mut CK_UTF8CHAR,
    _pin_len: CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        token.check_session(session)?;
        Err(CKR_USER_PIN_NOT_INITIALIZED)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    with_token(|token| {
        token.check_session(session)?;
        Err(cryptoki_sys::CKR_USER_NOT_LOGGED_IN)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    attributes: *mut CK_ATTRIBUTE,
    len: CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        let wanted = unsafe { template(attributes, len) }?;
        token.find_init(session, &wanted)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjects(
    session: CK_SESSION_HANDLE,
    objects: *mut CK_OBJECT_HANDLE,
    max: CK_ULONG,
    found: *mut CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        if objects.is_null() || found.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let handles = token.find(session, length(max)?)?;
        // SAFETY: `objects` is valid for `max` handles and at most `max` are copied; `found`
        // is non-null.
        unsafe {
            std::ptr::copy_nonoverlapping(handles.as_ptr(), objects, handles.len());
            found.write(count(handles.len()));
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
    with_token(|token| token.find_final(session))
}

/// Fills one entry of a `C_GetAttributeValue` template; returns the error to report for it.
unsafe fn fill_attribute(attribute: &mut CK_ATTRIBUTE, value: Result<Vec<u8>, CK_RV>) -> CK_RV {
    let value = match value {
        Ok(value) => value,
        Err(error) => {
            attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return error;
        }
    };
    let capacity = usize::try_from(attribute.ulValueLen).unwrap_or(usize::MAX);
    if attribute.pValue.is_null() {
        attribute.ulValueLen = count(value.len());
        return CKR_OK;
    }
    if capacity < value.len() {
        attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_BUFFER_TOO_SMALL;
    }
    // SAFETY: the value pointer is valid for `capacity` bytes, at least `value.len()`.
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), attribute.pValue.cast(), value.len()) };
    attribute.ulValueLen = count(value.len());
    CKR_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    attributes: *mut CK_ATTRIBUTE,
    len: CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        if attributes.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: non-null, and valid for `len` attributes by the module's contract.
        let attributes = unsafe { std::slice::from_raw_parts_mut(attributes, length(len)?) };
        let mut outcome = Ok(());
        for attribute in attributes {
            let value = token.attribute(session, object, attribute.type_);
            if let Err(error) = value
                && error != CKR_ATTRIBUTE_TYPE_INVALID
                && error != CKR_ATTRIBUTE_SENSITIVE
            {
                return Err(error); // the session or the object itself is invalid
            }
            // SAFETY: the entry's value pointer is valid for its stated length.
            let status = unsafe { fill_attribute(attribute, value) };
            if status != CKR_OK {
                outcome = Err(status);
            }
        }
        outcome
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DestroyObject(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
) -> CK_RV {
    with_token(|token| token.destroy_object(session, object))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateKeyPair(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    public_attributes: *mut CK_ATTRIBUTE,
    public_len: CK_ULONG,
    private_attributes: *mut CK_ATTRIBUTE,
    private_len: CK_ULONG,
    public_key: *mut CK_OBJECT_HANDLE,
    private_key: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    with_token(|token| {
        if mechanism.is_null() || public_key.is_null() || private_key.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: non-null, checked above; the templates by the module's contract.
        let (mechanism, public, private) = unsafe {
            (
                mechanism.read().mechanism,
                template(public_attributes, public_len)?,
                template(private_attributes, private_len)?,
            )
        };
        let (public, private) = token.generate_key_pair(session, mechanism, &public, &private)?;
        // SAFETY: both non-null, checked above.
        unsafe {
            public_key.write(public);
            private_key.write(private);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        let (mechanism, params) = unsafe { sign_mechanism(mechanism) }?;
        token.sign_init(session, mechanism, params, key)
    })
}

/// Shared end of `C_Sign` and `C_SignFinal`: a length query or a short buffer leaves the
/// operation active, as the standard requires.
unsafe fn finish_signature(
    token: &mut Token,
    session: CK_SESSION_HANDLE,
    data: &[u8],
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> Result<(), CK_RV> {
    if signature_len.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let needed = token.signature_len(session)?;
    // SAFETY: non-null, valid for one `CK_ULONG` by the module's contract.
    let capacity = length(unsafe { signature_len.read() })?;
    if signature.is_null() || capacity < needed {
        // SAFETY: as above.
        unsafe { signature_len.write(count(needed)) };
        return if signature.is_null() {
            Ok(())
        } else {
            Err(CKR_BUFFER_TOO_SMALL)
        };
    }
    let produced = token.sign_final(session, data)?;
    // SAFETY: by the module's contract; `output` checks the capacity again.
    unsafe { output(&produced, signature, signature_len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Sign(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        unsafe {
            finish_signature(
                token,
                session,
                bytes(data, data_len)?,
                signature,
                signature_len,
            )
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignUpdate(
    session: CK_SESSION_HANDLE,
    part: *mut CK_BYTE,
    part_len: CK_ULONG,
) -> CK_RV {
    // SAFETY: by the module's contract.
    with_token(|token| token.sign_update(session, unsafe { bytes(part, part_len) }?))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignFinal(
    session: CK_SESSION_HANDLE,
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        unsafe { finish_signature(token, session, &[], signature, signature_len) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyInit(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        let (mechanism, params) = unsafe { sign_mechanism(mechanism) }?;
        token.verify_init(session, mechanism, params, key)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Verify(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    signature_len: CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        let (data, signature) =
            unsafe { (bytes(data, data_len)?, bytes(signature, signature_len)?) };
        token.verify_final(session, data, signature)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyUpdate(
    session: CK_SESSION_HANDLE,
    part: *mut CK_BYTE,
    part_len: CK_ULONG,
) -> CK_RV {
    // SAFETY: by the module's contract.
    with_token(|token| token.verify_update(session, unsafe { bytes(part, part_len) }?))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyFinal(
    session: CK_SESSION_HANDLE,
    signature: *mut CK_BYTE,
    signature_len: CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        // SAFETY: by the module's contract.
        let signature = unsafe { bytes(signature, signature_len) }?;
        token.verify_final(session, &[], signature)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateRandom(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    len: CK_ULONG,
) -> CK_RV {
    with_token(|token| {
        let random = token.random(session, length(len)?)?;
        if random.is_empty() {
            return Ok(());
        }
        if data.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: `data` is valid for `len` bytes, and `random` holds exactly `len`.
        unsafe { std::ptr::copy_nonoverlapping(random.as_ptr(), data, random.len()) };
        Ok(())
    })
}
