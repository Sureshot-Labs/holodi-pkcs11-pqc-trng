//! Talks to the connected token without PKCS #11 in between and prints what each request
//! returns. For finding out which side a failure is on.

#![expect(clippy::print_stdout, reason = "a diagnostic tool prints its findings")]

use holodi_pkcs11::backend::{Algorithm, Backend, Hedge};
use holodi_pkcs11::hid::HidBackend;

fn main() {
    let mut token = match HidBackend::open() {
        Ok(token) => token,
        Err(error) => {
            println!("open: {error}");
            return;
        }
    };
    println!("open: ok, {:?}", token.describe());
    println!("random: {:?}", token.random(8));
    println!("keys: {:?}", token.keys().map(|keys| keys.len()));
    for algorithm in [Algorithm::MlDsa44, Algorithm::SlhDsaSha2_128f] {
        let key = match token.generate(algorithm, b"probe", b"\x70") {
            Ok(key) => key,
            Err(error) => {
                println!("generate {algorithm:?}: {error}");
                continue;
            }
        };
        println!(
            "generate {algorithm:?}: key {:?}, public key {} bytes",
            key.id,
            key.public_key.len()
        );
        match token.sign(key.id, b"probe", b"", Hedge::Hedged) {
            Ok(signature) => {
                let valid = token.verify(algorithm, &key.public_key, b"probe", b"", &signature);
                println!(
                    "sign: {} bytes, verify on token: {valid:?}",
                    signature.len()
                );
            }
            Err(error) => println!("sign: {error}"),
        }
    }
    println!("keys: {:?}", token.keys().map(|keys| keys.len()));
}
