//! Drives the provider through its C function list, as an application would, against the
//! software mock token. One test, because the library is one process-wide state.

#![expect(
    clippy::unwrap_used,
    reason = "a missing function pointer should fail the test"
)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "test lengths are small constants"
)]

use std::ffi::c_void;
use std::ptr::null_mut;

use cryptoki_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_FUNCTION_LIST_3_2, CK_INTERFACE, CK_MECHANISM,
    CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_RV, CK_SESSION_HANDLE, CK_SIGN_ADDITIONAL_CONTEXT,
    CK_ULONG, CK_UNAVAILABLE_INFORMATION, CK_VERSION, CKA_CLASS, CKA_ID, CKA_LABEL,
    CKA_PARAMETER_SET, CKA_VALUE, CKF_SERIAL_SESSION, CKH_DETERMINISTIC_REQUIRED, CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKO_PRIVATE_KEY, CKP_ML_DSA_65,
    CKP_SLH_DSA_SHA2_128F, CKR_ARGUMENTS_BAD, CKR_ATTRIBUTE_SENSITIVE, CKR_BUFFER_TOO_SMALL,
    CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK, CKR_OPERATION_NOT_INITIALIZED, CKR_SESSION_PARALLEL_NOT_SUPPORTED,
    CKR_SIGNATURE_INVALID, CKR_SLOT_ID_INVALID, CKR_USER_PIN_NOT_INITIALIZED,
};
use cryptoki_sys::{
    CKF_RW_SESSION, CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID, CKR_SESSION_READ_ONLY,
};
use holodi_pkcs11::ffi::{C_GetFunctionList, C_GetInterface, C_GetInterfaceList, C_GetSlotList};

type Functions = CK_FUNCTION_LIST_3_2;

fn ulong_attribute(kind: CK_ATTRIBUTE_TYPE, value: &CK_ULONG) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_: kind,
        pValue: std::ptr::from_ref(value).cast_mut().cast(),
        ulValueLen: size_of::<CK_ULONG>() as CK_ULONG,
    }
}

fn bytes_attribute(kind: CK_ATTRIBUTE_TYPE, value: &[u8]) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_: kind,
        pValue: value.as_ptr().cast_mut().cast(),
        ulValueLen: value.len() as CK_ULONG,
    }
}

fn mechanism(kind: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: kind,
        pParameter: null_mut(),
        ulParameterLen: 0,
    }
}

/// The 3.2 function list, fetched the way an application does.
fn functions() -> &'static Functions {
    let mut interface: *mut CK_INTERFACE = null_mut();
    let mut version = CK_VERSION { major: 3, minor: 2 };
    // SAFETY: valid out-pointers; the returned statics live for the whole program.
    unsafe {
        assert_eq!(
            C_GetInterface(null_mut(), &raw mut version, &raw mut interface, 0),
            CKR_OK
        );
        &*(*interface).pFunctionList.cast::<Functions>()
    }
}

fn generate(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    kind: CK_MECHANISM_TYPE,
    set: CK_ULONG,
    label: &[u8],
) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    let mut public = [
        ulong_attribute(CKA_PARAMETER_SET, &set),
        bytes_attribute(CKA_LABEL, label),
    ];
    let mut private = [bytes_attribute(CKA_ID, &[9])];
    let (mut public_key, mut private_key) = (0, 0);
    let mut how = mechanism(kind);
    // SAFETY: every pointer is to a live local of the stated length.
    let status = unsafe {
        f.C_GenerateKeyPair.unwrap()(
            session,
            &raw mut how,
            public.as_mut_ptr(),
            2,
            private.as_mut_ptr(),
            1,
            &raw mut public_key,
            &raw mut private_key,
        )
    };
    assert_eq!(status, CKR_OK);
    (public_key, private_key)
}

/// Signs with the two-call length convention and checks the short-buffer answer on the way.
fn sign(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    mut how: CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    message: &[u8],
) -> Vec<u8> {
    let data = message.as_ptr().cast_mut();
    let data_len = message.len() as CK_ULONG;
    let mut len: CK_ULONG = 0;
    // SAFETY: every pointer is to a live local of the stated length.
    unsafe {
        assert_eq!(f.C_SignInit.unwrap()(session, &raw mut how, key), CKR_OK);
        assert_eq!(
            f.C_Sign.unwrap()(session, data, data_len, null_mut(), &raw mut len),
            CKR_OK
        );
        let mut signature = vec![0u8; len as usize];
        let mut short: CK_ULONG = 10;
        assert_eq!(
            f.C_Sign.unwrap()(
                session,
                data,
                data_len,
                signature.as_mut_ptr(),
                &raw mut short
            ),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(short, len);
        assert_eq!(
            f.C_Sign.unwrap()(
                session,
                data,
                data_len,
                signature.as_mut_ptr(),
                &raw mut len
            ),
            CKR_OK
        );
        assert_eq!(
            f.C_Sign.unwrap()(
                session,
                data,
                data_len,
                signature.as_mut_ptr(),
                &raw mut len
            ),
            CKR_OPERATION_NOT_INITIALIZED
        );
        signature
    }
}

fn verify(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    mut how: CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    message: &[u8],
    signature: &[u8],
) -> CK_RV {
    // SAFETY: every pointer is to a live local of the stated length.
    unsafe {
        assert_eq!(f.C_VerifyInit.unwrap()(session, &raw mut how, key), CKR_OK);
        f.C_Verify.unwrap()(
            session,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_ptr().cast_mut(),
            signature.len() as CK_ULONG,
        )
    }
}

fn check_library_calls(f: &Functions) {
    let mut count: CK_ULONG = 0;
    // SAFETY: every pointer is to a live local or null where the standard allows it.
    unsafe {
        assert_eq!(
            C_GetSlotList(0, null_mut(), &raw mut count),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );
        assert_eq!(
            f.C_Finalize.unwrap()(null_mut()),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );
        assert_eq!(C_GetFunctionList(null_mut()), CKR_ARGUMENTS_BAD);
        assert_eq!(C_GetInterfaceList(null_mut(), &raw mut count), CKR_OK);
        assert_eq!(count, 2);
        assert_eq!(
            C_GetInterface(null_mut(), null_mut(), null_mut(), 0),
            CKR_ARGUMENTS_BAD
        );
        let mut old = CK_VERSION {
            major: 2,
            minor: 40,
        };
        let mut interface: *mut CK_INTERFACE = null_mut();
        assert_eq!(
            C_GetInterface(null_mut(), &raw mut old, &raw mut interface, 0),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(f.C_Initialize.unwrap()(null_mut()), CKR_OK);
        assert_eq!(
            f.C_Initialize.unwrap()(null_mut()),
            CKR_CRYPTOKI_ALREADY_INITIALIZED
        );
        assert_eq!(
            f.C_GetSlotList.unwrap()(1, null_mut(), &raw mut count),
            CKR_OK
        );
        assert_eq!(count, 1);
        let mut session = 0;
        let open = f.C_OpenSession.unwrap();
        assert_eq!(
            open(5, CKF_SERIAL_SESSION, null_mut(), None, &raw mut session),
            CKR_SLOT_ID_INVALID
        );
        assert_eq!(
            open(0, 0, null_mut(), None, &raw mut session),
            CKR_SESSION_PARALLEL_NOT_SUPPORTED
        );
        assert_eq!(
            f.C_DigestInit.unwrap()(0, null_mut()),
            CKR_FUNCTION_NOT_SUPPORTED
        );
    }
}

fn check_objects(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    public: CK_OBJECT_HANDLE,
    private: CK_OBJECT_HANDLE,
) {
    let class: CK_ULONG = CKO_PRIVATE_KEY;
    let mut wanted = [
        ulong_attribute(CKA_CLASS, &class),
        bytes_attribute(CKA_ID, &[9]),
    ];
    let mut found = [0 as CK_OBJECT_HANDLE; 4];
    let mut count: CK_ULONG = 0;
    let mut value = vec![0u8; 4000];
    // SAFETY: every pointer is to a live local of the stated length.
    unsafe {
        assert_eq!(
            f.C_FindObjectsInit.unwrap()(session, wanted.as_mut_ptr(), 2),
            CKR_OK
        );
        assert_eq!(
            f.C_FindObjects.unwrap()(session, found.as_mut_ptr(), 4, &raw mut count),
            CKR_OK
        );
        assert_eq!(f.C_FindObjectsFinal.unwrap()(session), CKR_OK);
        assert_eq!((count, found[0]), (1, private));

        let get = f.C_GetAttributeValue.unwrap();
        let mut query = [CK_ATTRIBUTE {
            type_: CKA_VALUE,
            pValue: null_mut(),
            ulValueLen: 0,
        }];
        assert_eq!(get(session, public, query.as_mut_ptr(), 1), CKR_OK);
        assert_eq!(query[0].ulValueLen, 1952);
        query[0].pValue = value.as_mut_ptr().cast();
        query[0].ulValueLen = 100;
        assert_eq!(
            get(session, public, query.as_mut_ptr(), 1),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(query[0].ulValueLen, CK_UNAVAILABLE_INFORMATION);
        query[0].ulValueLen = 4000;
        assert_eq!(get(session, public, query.as_mut_ptr(), 1), CKR_OK);
        assert_eq!(query[0].ulValueLen, 1952);
        query[0].ulValueLen = 4000;
        assert_eq!(
            get(session, private, query.as_mut_ptr(), 1),
            CKR_ATTRIBUTE_SENSITIVE
        );
        assert_eq!(
            f.C_Login.unwrap()(session, 1, null_mut(), 0),
            CKR_USER_PIN_NOT_INITIALIZED
        );
    }
}

/// Destroys a key pair and checks that both halves are gone.
fn check_delete(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    public: CK_OBJECT_HANDLE,
    private: CK_OBJECT_HANDLE,
) {
    // SAFETY: plain values and pointers to live locals.
    unsafe {
        assert_eq!(
            f.C_DestroyObject.unwrap()(session, private),
            CKR_SESSION_READ_ONLY
        );
        let mut writer = 0;
        let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
        assert_eq!(
            f.C_OpenSession.unwrap()(0, flags, null_mut(), None, &raw mut writer),
            CKR_OK
        );
        assert_eq!(f.C_DestroyObject.unwrap()(writer, private), CKR_OK);
        assert_eq!(
            f.C_DestroyObject.unwrap()(writer, public),
            CKR_OBJECT_HANDLE_INVALID
        );
        let mut how = mechanism(CKM_SLH_DSA);
        assert_eq!(
            f.C_SignInit.unwrap()(writer, &raw mut how, private),
            CKR_KEY_HANDLE_INVALID
        );
    }
}

#[test]
fn an_application_can_generate_sign_and_verify() {
    // SAFETY: no other thread runs yet in this test binary's only test.
    unsafe { std::env::set_var("HOLODI_PKCS11_BACKEND", "soft") };
    let f = functions();
    check_library_calls(f);
    let mut session = 0;
    let mut random = [0u8; 32];
    // SAFETY: every pointer is to a live local of the stated length.
    unsafe {
        assert_eq!(
            f.C_OpenSession.unwrap()(0, CKF_SERIAL_SESSION, null_mut(), None, &raw mut session),
            CKR_OK
        );
        assert_eq!(
            f.C_GenerateRandom.unwrap()(session, random.as_mut_ptr(), 32),
            CKR_OK
        );
    }
    assert_ne!(random, [0u8; 32]);

    let (public, private) = generate(f, session, CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65, b"ml");
    check_objects(f, session, public, private);
    let signature = sign(f, session, mechanism(CKM_ML_DSA), private, b"message");
    assert_eq!(signature.len(), 3309);
    assert_eq!(
        verify(
            f,
            session,
            mechanism(CKM_ML_DSA),
            public,
            b"message",
            &signature
        ),
        CKR_OK
    );
    assert_eq!(
        verify(
            f,
            session,
            mechanism(CKM_ML_DSA),
            public,
            b"changed",
            &signature
        ),
        CKR_SIGNATURE_INVALID
    );

    let context = b"demo";
    let mut extra = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_DETERMINISTIC_REQUIRED,
        pContext: context.as_ptr().cast_mut(),
        ulContextLen: 4,
    };
    let with_context = CK_MECHANISM {
        mechanism: CKM_ML_DSA,
        pParameter: (&raw mut extra).cast::<c_void>(),
        ulParameterLen: size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as CK_ULONG,
    };
    let first = sign(f, session, with_context, private, b"message");
    assert_eq!(first, sign(f, session, with_context, private, b"message"));
    assert_eq!(
        verify(f, session, with_context, public, b"message", &first),
        CKR_OK
    );
    assert_eq!(
        verify(
            f,
            session,
            mechanism(CKM_ML_DSA),
            public,
            b"message",
            &first
        ),
        CKR_SIGNATURE_INVALID
    );

    let (public, private) = generate(
        f,
        session,
        CKM_SLH_DSA_KEY_PAIR_GEN,
        CKP_SLH_DSA_SHA2_128F,
        b"slh",
    );
    let signature = sign(f, session, mechanism(CKM_SLH_DSA), private, b"message");
    assert_eq!(signature.len(), 17088);
    assert_eq!(
        verify(
            f,
            session,
            mechanism(CKM_SLH_DSA),
            public,
            b"message",
            &signature
        ),
        CKR_OK
    );

    check_delete(f, session, public, private);
    // SAFETY: plain values and a null reserved pointer.
    unsafe {
        assert_eq!(f.C_CloseSession.unwrap()(session), CKR_OK);
        assert_eq!(f.C_Finalize.unwrap()(null_mut()), CKR_OK);
    }
}
