//! Times signing and verification through the provider's PKCS #11 function list, as an
//! application sees them: each sample is one `C_SignInit` + `C_Sign` or one `C_VerifyInit` +
//! `C_Verify`, so it includes the USB transfer of the message and the signature. Both operations
//! run on the token.
//!
//! `p11bench <44|65|87|128f|128s> <runs>` prints one `P11BENCH` line.

#![expect(clippy::print_stdout, reason = "a measurement tool prints its result")]

use std::ptr::null_mut;
use std::time::{Duration, Instant};

use cryptoki_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_FUNCTION_LIST_3_2, CK_INTERFACE, CK_MECHANISM,
    CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_RV, CK_SESSION_HANDLE, CK_ULONG, CK_VERSION, CKA_ID,
    CKA_LABEL, CKA_PARAMETER_SET, CKF_RW_SESSION, CKF_SERIAL_SESSION, CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKP_ML_DSA_44, CKP_ML_DSA_65,
    CKP_ML_DSA_87, CKP_SLH_DSA_SHA2_128F, CKP_SLH_DSA_SHA2_128S, CKR_OK,
};
use holodi_pkcs11::ffi::C_GetInterface;

type Functions = CK_FUNCTION_LIST_3_2;

/// Most runs one invocation accepts.
const MAX_RUNS: u32 = 100_000;
/// Length of the message each run signs, in bytes.
const MESSAGE_BYTES: usize = 32;
/// Room for the largest signature of the five parameter sets.
const MAX_SIGNATURE: usize = 17_088;
/// `CKA_ID` of the benchmark key pair.
const KEY_ID: [u8; 1] = [0xbe];

/// One parameter set, as the command line and PKCS #11 name it.
struct Set {
    name: &'static str,
    key_pair_gen: CK_MECHANISM_TYPE,
    sign: CK_MECHANISM_TYPE,
    parameters: CK_ULONG,
}

fn parse_set(token: &str) -> Option<Set> {
    let ml = |name, parameters| Set {
        name,
        key_pair_gen: CKM_ML_DSA_KEY_PAIR_GEN,
        sign: CKM_ML_DSA,
        parameters,
    };
    let slh = |name, parameters| Set {
        name,
        key_pair_gen: CKM_SLH_DSA_KEY_PAIR_GEN,
        sign: CKM_SLH_DSA,
        parameters,
    };
    match token {
        "44" => Some(ml("ML-DSA-44", CKP_ML_DSA_44)),
        "65" => Some(ml("ML-DSA-65", CKP_ML_DSA_65)),
        "87" => Some(ml("ML-DSA-87", CKP_ML_DSA_87)),
        "128f" => Some(slh("SLH-DSA-SHA2-128f", CKP_SLH_DSA_SHA2_128F)),
        "128s" => Some(slh("SLH-DSA-SHA2-128s", CKP_SLH_DSA_SHA2_128S)),
        _ => None,
    }
}

/// Total, shortest and longest duration of one operation over a benchmark.
struct Timing {
    total: Duration,
    min: Duration,
    max: Duration,
}

impl Timing {
    const fn new() -> Self {
        Self {
            total: Duration::ZERO,
            min: Duration::MAX,
            max: Duration::ZERO,
        }
    }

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

/// `Err` naming the call when a PKCS #11 function did not return `CKR_OK`.
fn ok(call: &str, status: CK_RV) -> Result<(), String> {
    if status == CKR_OK {
        Ok(())
    } else {
        Err(format!("{call} returned 0x{status:x}"))
    }
}

fn missing(call: &str) -> String {
    format!("the function list has no {call}")
}

fn mechanism(kind: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: kind,
        pParameter: null_mut(),
        ulParameterLen: 0,
    }
}

fn attribute<T>(kind: CK_ATTRIBUTE_TYPE, value: &T) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_: kind,
        pValue: std::ptr::from_ref(value).cast_mut().cast(),
        ulValueLen: size_of::<T>() as CK_ULONG,
    }
}

/// The 3.2 function list, fetched the way an application does.
fn functions() -> Result<&'static Functions, String> {
    let mut interface: *mut CK_INTERFACE = null_mut();
    let mut version = CK_VERSION { major: 3, minor: 2 };
    // SAFETY: valid out-pointers; the returned statics live for the whole program.
    unsafe {
        ok(
            "C_GetInterface",
            C_GetInterface(null_mut(), &raw mut version, &raw mut interface, 0),
        )?;
        Ok(&*(*interface).pFunctionList.cast::<Functions>())
    }
}

fn generate(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    set: &Set,
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), String> {
    let label = *b"p11bench";
    let mut public = [
        attribute(CKA_PARAMETER_SET, &set.parameters),
        attribute(CKA_LABEL, &label),
    ];
    let mut private = [attribute(CKA_ID, &KEY_ID)];
    let (mut public_key, mut private_key) = (0, 0);
    let mut how = mechanism(set.key_pair_gen);
    let call = f
        .C_GenerateKeyPair
        .ok_or_else(|| missing("C_GenerateKeyPair"))?;
    // SAFETY: every pointer is to a live local of the stated length.
    let status = unsafe {
        call(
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
    ok("C_GenerateKeyPair", status)?;
    Ok((public_key, private_key))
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

/// One key pair, then `runs` times: sign a message that differs per run (hedged, empty context)
/// and verify the signature, each through the one-shot calls.
fn bench(
    f: &Functions,
    session: CK_SESSION_HANDLE,
    set: &Set,
    runs: u32,
) -> Result<Outcome, String> {
    let sign_init = f.C_SignInit.ok_or_else(|| missing("C_SignInit"))?;
    let sign = f.C_Sign.ok_or_else(|| missing("C_Sign"))?;
    let verify_init = f.C_VerifyInit.ok_or_else(|| missing("C_VerifyInit"))?;
    let verify = f.C_Verify.ok_or_else(|| missing("C_Verify"))?;
    let destroy = f
        .C_DestroyObject
        .ok_or_else(|| missing("C_DestroyObject"))?;

    let start = Instant::now();
    let (public_key, private_key) = generate(f, session, set)?;
    let mut outcome = Outcome {
        keygen: start.elapsed(),
        sign: Timing::new(),
        verify: Timing::new(),
        failures: 0,
        signature_bytes: 0,
    };
    let mut signature = vec![0u8; MAX_SIGNATURE];
    for run in 0..runs {
        let mut message = [0u8; MESSAGE_BYTES];
        message[..4].copy_from_slice(&run.to_le_bytes());
        let mut how = mechanism(set.sign);
        let mut len = MAX_SIGNATURE as CK_ULONG;
        let start = Instant::now();
        // SAFETY: every pointer is to a live local of the stated length.
        let signed = unsafe {
            sign_init(session, &raw mut how, private_key) == CKR_OK
                && sign(
                    session,
                    message.as_mut_ptr(),
                    MESSAGE_BYTES as CK_ULONG,
                    signature.as_mut_ptr(),
                    &raw mut len,
                ) == CKR_OK
        };
        outcome.sign.add(start.elapsed());
        let start = Instant::now();
        // SAFETY: every pointer is to a live local of the stated length.
        let valid = signed
            && unsafe {
                verify_init(session, &raw mut how, public_key) == CKR_OK
                    && verify(
                        session,
                        message.as_mut_ptr(),
                        MESSAGE_BYTES as CK_ULONG,
                        signature.as_mut_ptr(),
                        len,
                    ) == CKR_OK
            };
        outcome.verify.add(start.elapsed());
        if valid {
            outcome.signature_bytes = usize::try_from(len).unwrap_or(0);
        } else {
            outcome.failures += 1;
        }
    }
    // SAFETY: plain handles.
    ok("C_DestroyObject", unsafe { destroy(session, private_key) })?;
    Ok(outcome)
}

fn run(set: &Set, runs: u32) -> Result<Outcome, String> {
    let f = functions()?;
    let initialize = f.C_Initialize.ok_or_else(|| missing("C_Initialize"))?;
    let open = f.C_OpenSession.ok_or_else(|| missing("C_OpenSession"))?;
    let close = f.C_CloseSession.ok_or_else(|| missing("C_CloseSession"))?;
    let finalize = f.C_Finalize.ok_or_else(|| missing("C_Finalize"))?;
    let mut session: CK_SESSION_HANDLE = 0;
    let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    // SAFETY: null arguments where the standard allows them, a valid out-pointer.
    unsafe {
        ok("C_Initialize", initialize(null_mut()))?;
        ok(
            "C_OpenSession",
            open(0, flags, null_mut(), None, &raw mut session),
        )?;
    }
    let outcome = bench(f, session, set, runs);
    // SAFETY: a session handle this function opened; null as the standard requires.
    unsafe {
        ok("C_CloseSession", close(session))?;
        ok("C_Finalize", finalize(null_mut()))?;
    }
    outcome
}

fn main() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let set = arguments.next().as_deref().and_then(parse_set);
    let runs = arguments.next().and_then(|token| token.parse::<u32>().ok());
    let (Some(set), Some(runs @ 1..=MAX_RUNS)) = (set, runs) else {
        return Err(format!(
            "usage: p11bench <44|65|87|128f|128s> <runs 1..={MAX_RUNS}>"
        ));
    };
    let outcome = run(&set, runs)?;
    println!(
        "P11BENCH set={} runs={} failures={} keygen_ms={} sig_bytes={} sign: {} verify: {}",
        set.name,
        runs,
        outcome.failures,
        outcome.keygen.as_millis(),
        outcome.signature_bytes,
        outcome.sign.report(runs),
        outcome.verify.report(runs)
    );
    Ok(())
}
