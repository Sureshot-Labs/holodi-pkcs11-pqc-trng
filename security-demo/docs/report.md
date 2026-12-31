# PKCS #11 v3.2, ML-DSA and SLH-DSA, and the TRNG on a Dabao board

What the demo shows, what was measured on hardware, and what was not. Every figure below comes
from a Dabao board (Baochip-1x, Xous) over USB from a Mac, unless the line says otherwise.

| Point | What | State | In short |
|---|---|---|---|
| 1 | PKCS #11 v3.2 token | runs on hardware | Standard `pkcs11-tool` generates keys, signs and verifies on the chip. OpenSSL verifies the same signatures on the host. |
| 2 | ML-DSA and SLH-DSA | runs on hardware | Five parameter sets on the chip; SLH-DSA's SHA-256 runs on the hardware hash engine. 4100 sign and verify runs, 0 failures. 477 NIST ACVP cases matched. |
| 3 | TRNG, SP 800-90B | measured, not validated | 6.66 bits of min-entropy per byte (non-IID track). Restart test passed with the supply switched off 1000 times. |

One command runs all three parts against a board in about half a minute: `just demo`.

## 1. PKCS #11 v3.2 token

A host library, `libholodi_pkcs11`, implements 32 functions of the Cryptoki 3.2 interface and
talks to a token service on the chip over a raw USB HID interface. Keys are generated on the
chip and private keys never leave it. The demo drives it with `pkcs11-tool` from OpenSC 0.27.1,
used as downloaded, and checks each signature a second time with OpenSSL 3.5.9, which shares no
code with the chip.

### Time for one call through PKCS #11, USB included

Each sample is one `C_SignInit` + `C_Sign`, or one `C_VerifyInit` + `C_Verify`, on a 32-byte
message. Both run on the chip. The last column splits the mean signing time into the chip's own
time and the rest, which is USB transfer and host.

| Parameter set | Runs | Failures | Sign mean | Sign min / max | Verify mean | Sign: chip / USB |
|---|--:|--:|--:|--:|--:|--:|
| ML-DSA-44 | 1000 | 0 | 292.8 ms | 259 / 587 ms | 140.0 ms | 18% / 82% |
| ML-DSA-65 | 1000 | 0 | 411.4 ms | 361 / 741 ms | 202.1 ms | 20% / 80% |
| ML-DSA-87 | 1000 | 0 | 557.7 ms | 507 / 1001 ms | 282.1 ms | 18% / 82% |
| SLH-DSA-SHA2-128f | 200 | 0 | 3346.4 ms | 3341 / 3356 ms | 669.5 ms | 50% / 50% |
| SLH-DSA-SHA2-128s | 20 | 0 | 35314.0 ms | 35308 / 35320 ms | 298.1 ms | 98% / 2% |

The USB share is large because signatures travel in 64-byte HID reports and the chip waits 6 ms
after each one. That pause works around the chip's USB service dropping a report it is handed
while the previous one is still waiting.

### What the provider does not have

- No PIN and no login: anyone who can reach the board over USB can use and delete its keys.
- Keys are stored without protection: at most 8 key pairs, kept in the chip's application data
  slots as they are. They survive a reset (tested on one board with the console's `reboot`; not
  tested across power-off), but any process on the chip can read those slots.
- 32 of the PKCS #11 v3.2 functions are implemented; the others return
  `CKR_FUNCTION_NOT_SUPPORTED`. No certificates, no pre-hash variants.

## 2. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) on the chip

ML-DSA runs in software on the chip's CPU (RV32, 350 MHz), with the `fips204` library, release
0.5.2. SLH-DSA computes its SHA-256
compression function on the chip's hardware hash engine; the rest of SLH-DSA, the hash state and
the keys stay in software. Per run the chip signs a fresh 32-byte random message, hedged, with an
empty context, and verifies the signature. Times are the chip's own, with 1 ms timer resolution,
and exclude USB.

| Parameter set | Runs | Failures | Sign mean | Sign min / max | Verify mean | Key gen. | Signature |
|---|--:|--:|--:|--:|--:|--:|--:|
| ML-DSA-44 | 1000 | 0 | 52.2 ms | 21 / 262 ms | 15.7 ms | 20 ms | 2420 B |
| ML-DSA-65 | 1000 | 0 | 82.7 ms | 32 / 399 ms | 25.8 ms | 34 ms | 3309 B |
| ML-DSA-87 | 1000 | 0 | 101.2 ms | 53 / 475 ms | 43.2 ms | 53 ms | 4627 B |
| SLH-DSA-SHA2-128f | 1000 | 0 | 1660.7 ms | 1659 / 1663 ms | 102.2 ms | 72 ms | 17088 B |
| SLH-DSA-SHA2-128s | 100 | 0 | 34540.1 ms | 34538 / 34541 ms | 35.3 ms | 4538 ms | 7856 B |

ML-DSA signing time varies by design: the algorithm repeats its signing loop until a candidate
passes its checks.

The ML-DSA rows, here and in section 1, were measured on 2026-12-24 on one board. The token keeps
each ML-DSA private key expanded in RAM, so signing does not expand it from its seed again.

The SLH-DSA rows, here and in section 1, were measured earlier, on a board of the same type, with
SHA-256 on the hash engine; 112.9 million SHA-256 blocks went through it in the 1000 runs of
SLH-DSA-SHA2-128f. With SHA-256 in software the two sets signed in 2441.0 ms and 50808.6 ms. The
hash engine shortens signing; it does not protect keys.

### NIST ACVP vectors replayed on the chip

| Parameter set | keyGen | sigGen | sigVer |
|---|--:|--:|--:|
| ML-DSA-44, -65, -87 (each) | 25 of 25 | 60 of 60 | 30 of 30 |
| SLH-DSA-SHA2-128f, -128s (each) | 10 of 10 | 28 of 28 | 28 of 28 |

Replayed by us on a Dabao with a test-only firmware build; the SLH-DSA cases were replayed again
with SHA-256 on the hash engine. This is not an ACVP or CAVP validation, and NIST marks the
SLH-DSA files as samples. Not run, because the token does not offer them: pre-hash variants,
ML-DSA with external mu, the ten other SLH-DSA parameter sets.

## 3. TRNG and SP 800-90B

A console command reads the raw TRNG output with a CRC check. A sample is one byte of the 32-bit
words the TRNG driver returns in raw mode, with both noise sources, all ring-oscillator chains
and the parity filter enabled. The captures were assessed with NIST's
`SP800-90B_EntropyAssessment` tool.

| Data | Tool | Result |
|---|---|---|
| 1,048,576 sequential samples | `ea_non_iid` | 6.655556 bits per byte |
| same | `ea_iid` | IID tests passed, 7.885641 bits per byte |
| 1000 restarts x 1000 samples, supply off for 2 s each | `ea_restart` non-IID | passed, 6.655556 |
| same | `ea_restart` IID | passed, 7.885641 |

"Passed" for the restart test means its sanity check and validation test both passed, so restart
data does not lower the estimate. The figure to quote is the minimum: **6.66 bits of min-entropy
per byte**. An IID claim (7.89) also needs a design argument, which is not written.

> **6.6555 is a step of the estimator, not a fine reading of the chip.** NIST's prediction
> estimators return it for 1 MiB of 8-bit samples whenever one predictor is right three times in
> a row somewhere in the capture. For ideal random bytes that happens in roughly one capture out
> of five (our estimate, not measured).
>
> So the figure moves between captures: other 1 MiB captures of this TRNG gave 6.66 again and
> 7.17. The other 8-bit estimators were between 7.37 and 7.95 every time.

### How the supply was switched

The DTR line of a USB-UART adapter drives an N-MOSFET that pulls the Dabao's regulator enable
pin (`3V3_EN`) to ground. Each of the 1000 cycles: supply off, both USB ports gone, 2 s wait,
supply on, 1000 samples read once the console is back. About 5 s per cycle. One cycle of 1000
gave no console within 60 s and was repeated.

- USB power stayed connected; the chip supply was switched through the regulator.
- The voltage on the 3.3 V pin during the off time was not measured. The evidence for "off" is
  that the board leaves USB and boots from the start.

## Running it

What you need:

- one Dabao board with the demo firmware, and a USB-C data cable;
- macOS on Apple silicon with Nix (flakes enabled); the dev shell brings Rust, `just`, Python,
  OpenSC and OpenSSL;
- this tree checked out; the demo lives in its `security-demo/` directory.

```bash
# everything from security-demo/
nix develop
just firmware          # build the three images (needs the Xous Rust toolchain)
just flash <serial>    # write them to the board's BAOCHIP drive, then press PROG
just demo              # TRNG, ML-DSA and SLH-DSA on the chip, PKCS #11: about half a minute
just p11-bench 65 1000 # sign and verify timing through PKCS #11
just trng-assess       # 1 MiB live capture and NIST ea_non_iid (needs the NIST tool built)
```

Without a board, `HOLODI_PKCS11_BACKEND=soft just demo-p11` loads the same provider with a
software mock. It shows that the host tools work and nothing about the chip.

Where to read more:

- [`../README.md`](../README.md): firmware build, flashing, expected output of every step,
  limits;
- [`../results/`](../results/): full outputs of the NIST tools and timing runs.
