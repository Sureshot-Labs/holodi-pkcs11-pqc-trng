# Holodi demo: TRNG, ML-DSA and SLH-DSA, PKCS #11 v3.2 on the Baochip-1x

Holodi is a security module built on the Baochip-1x chip (Dabao board, Xous OS). This directory
holds the host side of a demo that runs against one Dabao board over USB, and the measurements
behind it. The chip side is the `dabao-console` app of this tree. Run every command below from
this directory (`security-demo/`) unless it says otherwise. One command, `just demo`, shows three
things:

1. **PKCS #11 v3.2 token.** The board answers as a Cryptoki 3.2 token to OpenSC's `pkcs11-tool`,
   used as downloaded. Keys are generated on the chip, files are signed and verified with
   ML-DSA-65 and SLH-DSA-SHA2-128f, and the same signatures are verified a second time on the
   host by OpenSSL, which shares no code with the chip's implementation. The provider implements
   32 functions of the PKCS #11 v3.2 interface; it is not a complete or validated implementation.
2. **ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) on the chip.** The chip generates a key, then signs
   and verifies random messages and reports its own timing.
3. **TRNG.** The chip's raw TRNG output is read out with a CRC check, and its entropy was
   assessed with NIST's SP 800-90B tool. The demo shows a live capture and the recorded results.

Status: a proof of concept, tested on hardware on macOS. The figures in this README come from one
board, except the SLH-DSA timings, which were measured on a second board of the same type after
SLH-DSA's SHA-256 moved to the hash engine (the `-slh-hw-sha256` files under `results/`). A
short report with the figures is in [`docs/report.md`](docs/report.md). Read [Limits](#limits)
before drawing conclusions from it.

## What you need

Hardware:

- one Dabao board (Baochip-1x) with the demo firmware, and a USB-C data cable.

Software:

- macOS on Apple silicon (the only host tested with a board);
- [Nix](https://nixos.org/download/) with flakes enabled. `nix develop` in this directory opens a
  shell with every host tool the demo uses, at the versions pinned in `flake.lock`
  (see [Tools](#tools));
- this tree as a whole: the provider builds against `../libs/holodi-p11-wire` (the wire format
  shared with the chip).

Nothing is installed on the host outside the Nix store, and no driver is needed: the token uses a
raw HID interface and the console is a USB serial port.

## Tools

None of the third-party tools is modified by us, except the SLH-DSA crate as noted.

| Tool | Version | Comes from | What it is, and what we use it for |
|---|---|---|---|
| OpenSC `pkcs11-tool` | 0.27.1 | Nix shell | OpenSC is an open-source smart-card toolkit; `pkcs11-tool` is its command-line PKCS #11 client. It loads our provider and does every PKCS #11 step of the demo: token info, random bytes, key generation, sign, verify, list, delete. 0.27 is the first release that knows ML-DSA and SLH-DSA |
| OpenSSL | 3.5.9 | Nix shell | general cryptography toolkit. `openssl pkeyutl -verify` checks the chip's signatures from the public key alone: an independent implementation, with none of our code. ML-DSA and SLH-DSA are in OpenSSL from 3.5 |
| Nix | any with flakes | you install it | package manager; `flake.nix` and `flake.lock` here pin the versions of the host tools in this table |
| `just` | 1.59.0 | Nix shell | command runner; the recipes are in `justfile` (`just --list`) |
| Rust (`rustc`, `cargo`) | 1.99.1 | Nix shell | builds the provider. The firmware is built with the Xous toolchain instead, see [Firmware](#firmware) |
| Python | 3.14 | Nix shell | runs the demo and capture scripts, which use the standard library only |
| hidapi | 0.15.0, Rust crate 2.6.7 | Nix shell, crates.io | library for USB HID devices; the provider reaches the token through it |
| `cryptoki-sys` | 0.5.0 | crates.io | Rust declarations of the PKCS #11 v3.2 types and constants, used by the provider |
| `fips204` | 0.5.2, one line modified | `../libs/fips204` | ML-DSA in Rust; the implementation that runs on the chip. Our change: one type annotation in a debug assertion, without which it does not build for the Xous target (`../libs/fips204/README.md`) |
| `fips204`, `fips205` | 0.5.2, 0.5.0 | crates.io | ML-DSA and SLH-DSA in Rust, unmodified; used only by the provider's software mock (`HOLODI_PKCS11_BACKEND=soft`), never with a board |
| `slh-dsa` | 0.2.0-rc.5, modified | `../bao1x-boot/slh-dsa-bao1x` | RustCrypto's SLH-DSA as carried in the Xous tree; the implementation that runs on the chip. Our change: its SHA-256 can be replaced (`ext-sha256`), which is how it runs on the chip's hash engine |
| Xous | xous-core `99bbfcc15` | this tree | the operating system on the chip; the token service and console commands are our additions to its `dabao-console` app |
| NIST `SP800-90B_EntropyAssessment` | commit `87c104d` | built separately | NIST's entropy assessment tool (`ea_non_iid`, `ea_iid`, `ea_restart`); see [Repeating the SP 800-90B assessment](#repeating-the-sp-800-90b-assessment). Not in the Nix shell |
| NIST ACVP vectors | `usnistgov/ACVP-Server` commit `c719d09` | `just acvp-fetch` | NIST's published test vectors for ML-DSA and SLH-DSA; downloaded and checked against `tools/acvp/SHA256SUMS` |
| `ruff`, `pytest` | latest, through `uvx` | your own `uv` | lint and tests of the Python scripts (`just check-py`). `uv` is not in the Nix shell |

Also used, from the operating system: `dd`, `shasum`, `xxd`, `screen`.

Not used: OpenSC's `pkcs11-spy`, and any PKCS #11 conformance suite. The provider was exercised
with `pkcs11-tool` and with our own benchmark (`just p11-bench`) only.

## Firmware

The demo needs the Dabao console firmware built with three features: `extra-cmds` (console
commands `trng`, `pqcbench`, `mldsa`, `slh`, `reboot`), `p11-token` (the token service on raw HID)
and `hw-sha256` (SLH-DSA's SHA-256 on the chip's hash engine; without it SLH-DSA hashes in
software).

Build, from the root of this tree:

```bash
cargo xtask dabao dabao-console --app-feature extra-cmds --app-feature p11-token \
    --app-feature hw-sha256 \
    --git-describe v0.1.0-0-g99bbfcc15 --git-rev 99bbfcc15320561f09a97e9ebb5e05a673ca3379
```

`just firmware` runs this build. It needs the Rust toolchain and target that Xous uses
(`../README-baochip.md`), which are not part of the Nix shell.

The two `--git` flags give the image its version: a string of the form
`v0.1.0-0-g<short commit>` and a full commit hash. The values above name the xous-core commit
this tree is based on. Without the flags, a checkout that lacks the upstream version tags stops
at the signing step with `SemVer::from_git: no major version`. The build writes `loader.uf2`,
`xous.uf2` and `apps.uf2` to `../target/riscv32imac-unknown-xous-elf/release/`, signed with the
developer key.

Flash and boot (the board must be in developer mode):

1. Plug the board in. The boot loader mounts a drive named `BAOCHIP` (hold the PROG button while
   plugging in if it does not mount).
2. Write the three images:

   ```bash
   just flash <USB serial of the board>
   ```

   The recipe checks that this board is the one connected, then writes `loader.uf2`, `xous.uf2`
   and `apps.uf2` in this order with `dd` in 512-byte blocks (a Finder copy can reorder blocks).
   It ends with `flashed; now boot`. A second argument names another folder of images, for
   example prebuilt ones: `just flash <serial> ../release/demo`. If a write stops with
   `Input/output error`, the board left the boot loader during the write: put it back and run
   the recipe again.
3. Press PROG, or type `boot` on the boot loader's console (the board's first serial port,
   `/dev/cu.usbmodem<serial>1`). Xous then comes up and its console is the serial port ending in
   `3`: `/dev/cu.usbmodem<serial>3`.

Not checked for this README: installing the Rust toolchain and target that the firmware build
needs on a fresh machine, and flashing a board that is not in developer mode.

## Running the demo

```bash
nix develop          # once per terminal; or prefix each command with `nix develop -c`
just demo            # all three parts, about half a minute
```

If a command reports `No slot with a token was found` or `no console port matches`, the board is
still in its boot loader: press PROG (or type `boot` on the boot loader's console) and run the
command again. Some boards stay in the boot loader after every plug-in or reset.

| Recipe | What it runs | Time measured |
|---|---|---|
| `just demo` | the three parts below, in this order | 24 s; 30 s in later runs with three other key pairs on the token |
| `just demo-trng` | TRNG part | 7 s |
| `just demo-pqc` | ML-DSA and SLH-DSA on the chip | 9 s |
| `just demo-p11` | PKCS #11 part | 9 s |
| `just trng-assess` | optional: 1 MiB live capture and NIST `ea_non_iid` (see below) | 96 s |

The first run also compiles the provider, which adds some seconds.

- **Which board.** With one board connected the console port is found by itself. Otherwise pass
  it, `just demo /dev/cu.usbmodem<serial>3`, or set `HOLODI_PORT`. For the PKCS #11 part set
  `HOLODI_PKCS11_SERIAL=<serial>` when more than one board is connected.
- **Headings.** Each step starts with a line `=== ...` that says what the step shows, followed by
  the command (`$ ...`) and its output.
- **Failure.** The first step that does not give the expected result stops the demo with a line
  `DEMO STOPPED: <reason>` and a non-zero exit status.
- **Running it again.** The PKCS #11 part uses key ids `d1` and `d2`. It deletes them before it
  starts and when it ends, also when a step fails, so a run can follow a failed run. Other keys
  on the token are left alone.
- **Keys stay on the token.** A key pair generated by hand (`just p11-keygen`) is still there
  after a reset or a new firmware image, until `just p11-delete` removes it. See
  [Limits](#limits) for how it is stored.

### Part 1: TRNG (`just demo-trng`)

1. `trng health 64` on the chip's console: the chip reads 64 KiB of raw TRNG output and prints
   the longest run of one byte value and the adaptive-proportion maximum (window 512).
2. A live 64 KiB raw capture (`trng/trng_capture.py`), checked against the chip's CRC-32. The
   host computes the same two statistics and compares them with the SP 800-90B cut-offs
   (sections 4.4.1 and 4.4.2) for 6.655551 bits per sample and a false-positive rate of 2^-20:
   5 and 20.
3. The recorded SP 800-90B results (`trng/recorded-90b.txt`), marked on screen as recorded.

Expected output (hex values and counts differ per run):

```text
=== TRNG 1/3: the chip computes health statistics over 64 KiB of its raw TRNG output
$ trng health 64        (typed into the chip's console)
TRNG-HEALTH bytes=65536 max_run=2 apt_window=512 apt_windows=128 apt_max=8
    longest run 2 (cutoff 5),
    adaptive proportion maximum 8 (cutoff 20)

=== TRNG 2/3: raw TRNG samples are read from the chip (64 KiB live, CRC checked)
$ python3 trng/trng_capture.py <port> <file> --kib 64
    65536 samples in 5.7 s, CRC-32 38f116cf matches the chip's
    ...
    longest run of one value: 2 (cutoff 5)
    most occurrences of a window's first value, window 512: 8 (cutoff 20)

=== TRNG 3/3: NIST SP 800-90B entropy assessment of this TRNG (RECORDED results)
RECORDED RESULTS (measured on 2026-12-05, not recomputed now). Source: results/, docs/report.md
...
```

What a sample is: a byte of the 32-bit words the chip's TRNG driver returns in its raw mode, with
both noise sources, all ring-oscillator chains and the parity filter enabled; the hardware health
test is not enabled in that mode. The samples are not strictly consecutive, because the kernel
buffers words and takes some for its own use.

Recorded results (room temperature, USB power; full tool outputs in `results/`):

| Data | Tool | Result (2026-12-05) |
|---|---|---|
| 1,048,576 sequential samples | `ea_non_iid` | 6.655556 bits of min-entropy per 8-bit sample |
| same | `ea_iid` | IID tests passed; 7.885641 bits per 8-bit sample |
| 1000 restarts x 1000 samples, supply off for 2 s each | `ea_restart`, non-IID | passed; 6.655556 |
| same | `ea_restart`, IID | passed; 7.885641 |

"Passed" means the sanity check and the validation test of `ea_restart` both passed, so the
restart data does not lower the estimate. Both figures stand: 6.66 bits per byte on the non-IID
track, 7.89 if the IID claim is accepted. An IID claim also needs a design argument, which is
not written.

6.6555 is a step of NIST's prediction estimators, not a fine reading of the chip: it is what
they return for 1 MiB of 8-bit samples whenever one predictor is right three times in a row
somewhere in the capture, which for ideal random bytes happens in roughly one capture out of
five (our estimate, not measured). So the figure moves between captures: two earlier 1 MiB
captures on another board (`results/ea_non_iid-earlier.txt` for the first) gave 6.655551 and
7.172777. The other 8-bit estimators
were between 7.37 and 7.95 in all three.

The supply was switched through the regulator's enable pin (`3V3_EN`), with USB power still
connected; the voltage on the 3.3 V pin during the 2 s off time was not measured.

### Part 2: ML-DSA and SLH-DSA on the chip (`just demo-pqc`)

`pqcbench 65 20` and `pqcbench 128f 3` on the chip's console. Each generates one key pair, then
per run signs a fresh 32-byte random message (hedged signing, empty context string) and verifies
the signature. Everything runs on the chip; the times are the chip's own and exclude USB.

Expected output (times differ per run; ML-DSA signing time varies by design, because the
algorithm repeats its signing loop until a candidate passes its checks):

```text
=== PQC 1/2: the chip generates a key, then signs and verifies 20 random messages with ML-DSA-65
$ pqcbench 65 20        (typed into the chip's console)
...
    ML-DSA-65: 20 sign+verify runs on the chip, 0 failures, signature 3309 bytes, key generation 50 ms
    sign mean 117.2 ms (min 55, max 397), verify mean 26.2 ms (min 26, max 27)

=== PQC 2/2: the chip generates a key, then signs and verifies 3 random messages with SLH-DSA-SHA2-128f
...
    SLH-DSA-SHA2-128f: 3 sign+verify runs on the chip, 0 failures, signature 17088 bytes, key generation 71 ms
    sign mean 1661.3 ms (min 1661, max 1662), verify mean 102.3 ms (min 100, max 104)
    SHA-256 ran on the chip's hardware hash engine: 343484 blocks
```

Recorded timing on the chip over many runs (`results/pqcbench.txt` for ML-DSA,
`results/pqcbench-slh-hw-sha256.txt` for SLH-DSA; timer resolution 1 ms; USB not included):

| Parameter set | Runs | Failures | Sign mean | Sign min / max | Verify mean | Verify min / max | Signature |
|---|---|---|---|---|---|---|---|
| ML-DSA-44 | 1000 | 0 | 52.2 ms | 21 / 262 ms | 15.7 ms | 15 / 16 ms | 2420 bytes |
| ML-DSA-65 | 1000 | 0 | 82.7 ms | 32 / 399 ms | 25.8 ms | 25 / 26 ms | 3309 bytes |
| ML-DSA-87 | 1000 | 0 | 101.2 ms | 53 / 475 ms | 43.2 ms | 43 / 44 ms | 4627 bytes |
| SLH-DSA-SHA2-128f | 1000 | 0 | 1660.7 ms | 1659 / 1663 ms | 102.2 ms | 93 / 109 ms | 17088 bytes |
| SLH-DSA-SHA2-128s | 100 | 0 | 34540.1 ms | 34538 / 34541 ms | 35.3 ms | 32 / 39 ms | 7856 bytes |

Key generation, one measurement each: 20 ms, 34 ms, 53 ms, 72 ms, 4538 ms.

The ML-DSA rows were measured on 2026-12-24 on one board with the `fips204` 0.5.2 library. The
token keeps each ML-DSA private key expanded in RAM, so signing does not expand it from its seed
again; verification includes decoding the public key.

The SLH-DSA rows are with SHA-256 on the hash engine: 112,934,088 blocks went through it in the
1000 runs of SLH-DSA-SHA2-128f. With SHA-256 in software the same sets signed in 2441.0 ms and
50808.6 ms and verified in 148.6 ms and 51.8 ms (the SLH-DSA lines of
`results/pqcbench.txt`).

NIST ACVP vectors were replayed on the chip with a test-only firmware build (`just acvp-fetch`,
`just acvp`; that build is not the demo image). The SLH-DSA vectors were replayed again with
SHA-256 on the hash engine. All cases run matched:

| Parameter set | keyGen | sigGen | sigVer |
|---|---|---|---|
| ML-DSA-44 | 25 of 25 | 60 of 60 | 30 of 30 |
| ML-DSA-65 | 25 of 25 | 60 of 60 | 30 of 30 |
| ML-DSA-87 | 25 of 25 | 60 of 60 | 30 of 30 |
| SLH-DSA-SHA2-128f | 10 of 10 | 28 of 28 | 28 of 28 |
| SLH-DSA-SHA2-128s | 10 of 10 | 28 of 28 | 28 of 28 |

Not run, because the token does not offer them: the pre-hash variants, ML-DSA with external mu,
and the ten other SLH-DSA parameter sets.

### Part 3: PKCS #11 token (`just demo-p11`)

Every step is one `pkcs11-tool` or `openssl` command, printed before its output:

1. library, slot and token description (`--show-info --list-slots`);
2. interfaces and mechanisms (`--list-interfaces --list-mechanisms`);
3. 32 random bytes from the token (`--generate-random 32`);
4. for ML-DSA-65, then for SLH-DSA-SHA2-128f:
   a. generate a key pair on the chip (`--keypairgen`);
   b. sign a file (`--sign`), and check the signature length (3309 and 17088 bytes);
   c. verify the signature on the token (`--verify`);
   d. read the public key (`--read-object --type pubkey`) and verify the same signature with
      `openssl pkeyutl -verify`;
   e. verify against a copy of the file with one byte changed: the token and OpenSSL must both
      reject it;
5. list the objects: both key pairs are there;
6. delete both key pairs and list again.

Expected lines (the full output is longer):

```text
=== PKCS #11 1/5: a standard tool loads the provider and finds the token (Cryptoki 3.2)
Cryptoki version 3.2
  token label        : Holodi
  token model        : Baochip-1x Dabao
=== PKCS #11 2/5: the token offers the v3.2 interface with ML-DSA and SLH-DSA mechanisms
Interface 'PKCS 11'
  version: 3.2
  ML-DSA, keySize={1,3}, hw, sign, verify
  SLH-DSA, hw, sign, verify
=== ML-DSA-65 b: the chip signs a file through C_Sign
    signature: 3309 bytes, 0.8 s for the whole command (USB included)
=== ML-DSA-65 c: the chip verifies its signature through C_Verify
Signature is valid
=== ML-DSA-65 d: OpenSSL on the host, an independent implementation, verifies it
Signature Verified Successfully
=== ML-DSA-65 e: a message with one byte changed is rejected by chip and OpenSSL
error: Invalid signature
Signature Verification Failure
    both rejected the changed message, as they must
=== SLH-DSA-SHA2-128f b: the chip signs a file through C_Sign
    signature: 17088 bytes, 3.6 s for the whole command (USB included)
=== PKCS #11 5/5: C_DestroyObject removes the keys; the token is left as it was
    no demo key left on the token

=== Demo part `p11` finished without error in 9 s
```

Timing through the PKCS #11 calls (`just p11-bench <set> <runs>`,
`results/p11bench.txt` for ML-DSA, `results/p11bench-slh-hw-sha256.txt` for SLH-DSA). One sample
is one `C_SignInit` + `C_Sign`, or one `C_VerifyInit` + `C_Verify`, on a 32-byte message, so it
includes the USB transfer; both run on the chip:

| Parameter set | Runs | Failures | Sign mean | Sign min / max | Verify mean | Verify min / max |
|---|---|---|---|---|---|---|
| ML-DSA-44 | 1000 | 0 | 292.8 ms | 259 / 587 ms | 140.0 ms | 139 / 146 ms |
| ML-DSA-65 | 1000 | 0 | 411.4 ms | 361 / 741 ms | 202.1 ms | 201 / 206 ms |
| ML-DSA-87 | 1000 | 0 | 557.7 ms | 507 / 1001 ms | 282.1 ms | 281 / 288 ms |
| SLH-DSA-SHA2-128f | 200 | 0 | 3346.4 ms | 3341 / 3356 ms | 669.5 ms | 662 / 677 ms |
| SLH-DSA-SHA2-128s | 20 | 0 | 35314.0 ms | 35308 / 35320 ms | 298.1 ms | 293 / 302 ms |

Subtracting the on-chip times of Part 2 leaves about 0.24 to 0.46 s per ML-DSA signature and
1.7 s per SLH-DSA-SHA2-128f signature for USB and host; see the 6 ms pause under [Limits](#limits).

`pkcs11-tool` prints the two key-pair generation mechanisms as `mechtype-0x1C` and
`mechtype-0x2D`; it has no name for them. It also spells the SLH-DSA key types with a capital
letter, `--key-type SLH-DSA-SHA2-128F` and `SLH-DSA-SHA2-128S`, while the chip's console and
`just p11-bench` take `128f` and `128s`.

The single steps are also recipes, for use by hand: `just p11-info`, `p11-mechanisms`,
`p11-random`, `p11-keygen`, `p11-sign`, `p11-verify`, `p11-keys`, `p11-delete` (`just --list`).

Without a board: `HOLODI_PKCS11_BACKEND=soft just demo-p11` loads the same provider with a
software mock in place of the chip. It runs steps 1 to 3 only, because the mock keeps keys in
the memory of one process and `pkcs11-tool` is a new process per step. It shows that the host
tools work; it shows nothing about the chip.

## Repeating the SP 800-90B assessment

1. Get NIST's tool, `usnistgov/SP800-90B_EntropyAssessment` at commit `87c104d`, into
   `tools/nist-90b` and build it in `cpp/` following its README. We built it on macOS with Apple
   clang and libomp; the exact build command was not recorded, and the tool is not part of the
   Nix shell.
2. Sequential data: `python3 trng/trng_capture.py <console port> raw.bin --kib 1024` (about
   91 s), then `ea_non_iid -v raw.bin 8` and `ea_iid -v raw.bin 8`.
   `just trng-assess` does the capture and `ea_non_iid` in one step and prints the estimate.
3. Restart data: `python3 trng/trng_restart.py <boot loader port> <console port> restart.bin`
   collects 1000 restarts x 1000 samples with a software reset (about 8 s per restart), then
   `ea_restart -n -v restart.bin 8 <H_I from step 2>`. With `--power-port <serial port>` the
   script switches the board's supply instead: it asserts that port's DTR line for "on" and
   releases it for "off" (`--off-seconds`, default 2). Our rig: DTR of a CP2102 adapter drives
   the gate of an N-MOSFET that pulls the Dabao's `3V3_EN` pin to ground. About 5 s per restart.

The estimate differs from capture to capture; see the note under the recorded results.

## Limits

- **No PIN, no login.** Anyone who can reach the board over USB can use and delete its keys.
- **Keys are stored without protection.** The token keeps at most 8 key pairs in the chip's
  application data slots, so they survive a reset and a new firmware image (tested on one board
  with the console's `reboot` and by flashing; not tested across power-off, during a write, or
  with a full token). Those slots are readable by any process on the chip and the private key
  bytes are stored as they are: this is persistence, not confidentiality.
- **Only SLH-DSA's SHA-256 uses a hardware accelerator.** The compression function runs on the
  chip's hash engine (SCE COMBOHASH); the firmware checks the engine against software at start-up
  and stays on software if they differ. Everything else runs in software on the chip's CPU:
  ML-DSA and its SHAKE, and the rest of SLH-DSA, including the hash state and all key handling.
  The hash engine does not protect keys. Key seeds and signing randomness come from the Xous TRNG
  service.
- **The ACVP vectors were replayed by us.** This is not an ACVP or CAVP validation, and the
  SLH-DSA vector files are marked as samples by NIST.
- **The TRNG figures are our own measurement, not an accredited SP 800-90B validation:** one
  board, one capture per figure, room temperature, USB power. The power-switched restart test
  did not cut USB power, and the supply voltage during the off time was not measured. In that
  test one restart of 1000 gave no console within 60 s and was repeated.
- After the power-switched run the switching rig held the board off until its wire was removed;
  the cause was not found.
- **Tested with a board on macOS only.** On Linux the host side builds and passes its tests in
  a container, without a board.
- **The boot chain is a different matter.** The firmware's own boot signature check uses an
  SLH-DSA parameter set (`SHA2-128-24` in the firmware source) that is not one of the FIPS 205
  parameter sets. The token offers the FIPS 205 sets SLH-DSA-SHA2-128f and SLH-DSA-SHA2-128s.
- The provider implements 32 of the PKCS #11 v3.2 functions; the others return
  `CKR_FUNCTION_NOT_SUPPORTED`. There are no certificates, no `CKA_PUBLIC_KEY_INFO` and no other
  mechanisms. The key size fields of the two mechanisms have not been checked against the
  standard's text.
- The chip's USB service drops a HID report handed to it while the previous one waits; the token
  service works around this with a 6 ms pause per report, so a 17088-byte signature takes about
  1.7 s to send.
- In the restart test the board left USB after a software reset and needed a replug; the cause
  is not known. The demo never resets the board.

## Layout

| Path | What |
|---|---|
| `justfile` | all recipes (`just --list`) |
| `tools/demo.py` | the scripted demo |
| `pkcs11/` | the PKCS #11 provider (Rust, `libholodi_pkcs11`) |
| `../apps-dabao/dabao-console/src/` | chip side: `p11_token.rs` (token service), `p11_store.rs` (key storage), `pqc.rs`, `hw_sha256.rs`, console commands |
| `../libs/holodi-p11-wire/` | message format shared by the provider and the chip |
| `trng/` | raw capture and restart-test scripts, recorded results |
| `tools/pqcbench.py`, `pkcs11/examples/p11bench.rs` | timing runners: on the chip, through PKCS #11 |
| `tools/acvp/` | ACVP vector download |
| `results/` | outputs of the NIST tools and of the timing runs |
| `docs/report.md` | short report: what the demo shows and the measured figures |

Checks: `just check` (provider: format, lints, tests) and `just check-py` (Python: `ruff`,
`pytest`, through `uvx`).
