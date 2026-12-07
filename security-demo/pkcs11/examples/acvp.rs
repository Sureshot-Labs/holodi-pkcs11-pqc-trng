//! Replays NIST ACVP vectors for ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) on the connected
//! token and compares every answer with the expected one. The token must run a firmware built
//! with the test-only `p11-kat` feature.
//!
//! Usage: `acvp <directory with the ACVP-Server json-files folders> [parameter set]`.
//! Exit status 1 when any case fails or cannot be run.

#![expect(clippy::print_stdout, reason = "a test runner prints its results")]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use holodi_p11_wire::{Algorithm, Request, Response};
use holodi_pkcs11::hid::HidBackend;
use serde_json::Value;

const FILES: [&str; 6] = [
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
    "SLH-DSA-keyGen-FIPS205",
    "SLH-DSA-sigGen-FIPS205",
    "SLH-DSA-sigVer-FIPS205",
];

/// What happened to the cases of one vector file.
#[derive(Default)]
struct Tally {
    passed: usize,
    failed: Vec<u64>,
    skipped: BTreeMap<&'static str, usize>,
}

fn algorithm(name: &str) -> Option<Algorithm> {
    Some(match name {
        "ML-DSA-44" => Algorithm::MlDsa44,
        "ML-DSA-65" => Algorithm::MlDsa65,
        "ML-DSA-87" => Algorithm::MlDsa87,
        "SLH-DSA-SHA2-128s" => Algorithm::SlhDsaSha2_128s,
        "SLH-DSA-SHA2-128f" => Algorithm::SlhDsaSha2_128f,
        _ => return None,
    })
}

/// The bytes of hex field `name`; an absent field is empty.
fn hex(case: &Value, name: &str) -> Result<Vec<u8>, String> {
    let Some(text) = case.get(name) else {
        return Ok(Vec::new());
    };
    let text = text
        .as_str()
        .ok_or_else(|| format!("field {name} is not a string"))?;
    if text.len() % 2 != 0 {
        return Err(format!("field {name} has an odd number of hex digits"));
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| format!("field {name} is not hex"))
        })
        .collect()
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn flag(value: &Value, name: &str) -> bool {
    value.get(name).and_then(Value::as_bool).unwrap_or(false)
}

/// Why the token cannot run a test group, if it cannot.
fn reason_to_skip(group: &Value, only: Option<&str>) -> Option<&'static str> {
    let set = text(group, "parameterSet");
    if algorithm(set).is_none() {
        return Some("parameter set not on the token");
    }
    if only.is_some_and(|only| only != set) {
        return Some("parameter set not selected for this run");
    }
    if text(group, "preHash") == "preHash" {
        return Some("pre-hash variant not offered");
    }
    if flag(group, "externalMu") {
        return Some("external mu not offered");
    }
    None
}

/// Builds the request for one case and says whether `response` is the expected answer.
fn run_case(
    token: &mut HidBackend,
    mode: &str,
    algorithm: Algorithm,
    internal: bool,
    case: &Value,
) -> Result<bool, String> {
    let ask = |token: &mut HidBackend, request: Request| {
        token.exchange(&request).map_err(|error| error.to_string())
    };
    match mode {
        "keyGen" => {
            let seed = [
                hex(case, "seed")?,
                hex(case, "skSeed")?,
                hex(case, "skPrf")?,
                hex(case, "pkSeed")?,
            ]
            .concat();
            let expected = Response::KatKey {
                public_key: hex(case, "pk")?,
                private_key: hex(case, "sk")?,
            };
            Ok(ask(token, Request::KatKeygen { algorithm, seed })? == expected)
        }
        "sigGen" => {
            let request = Request::KatSign {
                algorithm,
                internal,
                private_key: hex(case, "sk")?,
                randomness: [hex(case, "rnd")?, hex(case, "additionalRandomness")?].concat(),
                context: hex(case, "context")?,
                message: hex(case, "message")?,
            };
            Ok(ask(token, request)? == Response::Signature(hex(case, "signature")?))
        }
        "sigVer" => {
            let request = Request::KatVerify {
                algorithm,
                internal,
                public_key: hex(case, "pk")?,
                context: hex(case, "context")?,
                signature: hex(case, "signature")?,
                message: hex(case, "message")?,
            };
            Ok(ask(token, request)? == Response::Verified(flag(case, "testPassed")))
        }
        other => Err(format!("unknown mode {other}")),
    }
}

fn run_file(token: &mut HidBackend, path: &Path, only: Option<&str>) -> Result<Tally, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let file: Value = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    let mode = text(&file, "mode");
    let groups = file
        .get("testGroups")
        .and_then(Value::as_array)
        .ok_or("no testGroups")?;
    let mut tally = Tally::default();
    for group in groups {
        let cases = group
            .get("tests")
            .and_then(Value::as_array)
            .ok_or("no tests")?;
        if let Some(reason) = reason_to_skip(group, only) {
            *tally.skipped.entry(reason).or_default() += cases.len();
            continue;
        }
        let set = algorithm(text(group, "parameterSet")).ok_or("parameter set vanished")?;
        let internal = text(group, "signatureInterface") == "internal";
        for case in cases {
            let id = case.get("tcId").and_then(Value::as_u64).unwrap_or(0);
            match run_case(token, mode, set, internal, case) {
                Ok(true) => tally.passed += 1,
                Ok(false) => tally.failed.push(id),
                Err(error) => {
                    println!("  tcId {id}: {error}");
                    tally.failed.push(id);
                }
            }
        }
    }
    Ok(tally)
}

fn run(directory: &Path, only: Option<&str>) -> Result<bool, String> {
    let mut token = HidBackend::open().map_err(|error| error.to_string())?;
    let mut all_passed = true;
    for name in FILES {
        let tally = run_file(
            &mut token,
            &directory.join(name).join("internalProjection.json"),
            only,
        )?;
        println!(
            "{name}: {} passed, {} failed",
            tally.passed,
            tally.failed.len()
        );
        if !tally.failed.is_empty() {
            println!("  failed tcIds: {:?}", tally.failed);
            all_passed = false;
        }
        for (reason, count) in &tally.skipped {
            println!("  skipped {count}: {reason}");
        }
    }
    Ok(all_passed)
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let Some(directory) = arguments.next() else {
        println!("usage: acvp <ACVP json-files directory> [parameter set]");
        return ExitCode::from(2);
    };
    let only = arguments.next();
    match run(Path::new(&directory), only.as_deref()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            println!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
