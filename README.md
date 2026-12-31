# HoloDi: PKCS #11 v3.2, ML-DSA / SLH-DSA and TRNG on the Baochip-1x

HoloDi is a productisation of the Baochip-1x chip (Dabao board, Xous OS). This repository
holds a working demonstration of three things on one development board, with everything needed to run
it and to test it yourself:

1. **A PKCS #11 token.** A host library (`libholodi_pkcs11`) implements 32 functions of the
   PKCS #11 v3.2 (Cryptoki 3.2) interface and talks to a token service on the chip over USB HID.
   Keys are generated on the chip and private keys do not leave it.
2. **ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) on the chip**: key generation, signing and
   verifying. SLH-DSA computes its SHA-256 on the chip's hardware hash engine; ML-DSA runs in
   software.
3. **The chip's TRNG**: raw output read out with a CRC check, and its entropy assessed with
   NIST's SP 800-90B tool.

Limitations: there is no PIN, keys are stored on the chip without
protection. [Limits](security-demo/README.md#limits) lists what is not done.

This file is the guide: follow it from top to bottom. The reference, with the expected output of
every step, the measured figures and the limits, is
[security-demo/README.md](security-demo/README.md).

## What is in this repository

| Path | What |
|---|---|
| `release/demo/` | prebuilt firmware for a Dabao board: `loader.uf2`, `xous.uf2`, `apps.uf2` |
| `release/acvp-test/` | prebuilt **test-only** firmware that accepts NIST ACVP vectors (see below) |
| `release/SHA256SUMS` | SHA-256 of the six images |
| `security-demo/` | host side: the PKCS #11 provider, the demo and test scripts, recorded results |
| `security-demo/README.md` | the reference: every step, its expected output, figures, limits |
| `security-demo/docs/report.md` | short report of what was measured |
| `apps-dabao/dabao-console/` | chip side: console commands, token service, key storage, hash-engine driver |
| `libs/holodi-p11-wire/` | message format shared by the provider and the chip |
| `libs/fips204/` | ML-DSA implementation: the `fips204` crate, release 0.5.2, with one line changed so that it builds for this target |
| `bao1x-boot/slh-dsa-bao1x/` | SLH-DSA implementation, with the replaceable SHA-256 (`ext-sha256`) |
| everything else | the Xous operating system tree this firmware is built from ([README-xous.md](README-xous.md)) |

The tree is [xous-core](https://github.com/betrusted-io/xous-core) at commit `99bbfcc15` plus
the changes for this demo. Xous keeps its own licences (`LICENSE`, `LICENSES/`).

## What you need

- one development board (Baochip-1x) in developer mode, and a USB-C data cable;
- macOS on Apple silicon: the only host we tested with a board. On Linux the host side builds and
  passes its tests in a container; it has not been run against a board;
- [Nix](https://nixos.org/download/) with flakes enabled. Nothing else is installed and no
  driver is needed.

### The tools, in short

`nix develop` in `security-demo/` opens a shell with every host tool, at pinned versions:

- **OpenSC 0.27.1** (`pkcs11-tool`): the open-source smart-card toolkit and its command-line
  PKCS #11 client. We use it **as downloaded, unmodified**; it loads our provider and does every
  PKCS #11 step.
- **OpenSSL 3.5.9**: verifies the chip's signatures on the host from the public key alone, as an
  independent implementation with none of our code.
- **`just`**: runs the recipes (`just --list`). **Rust** builds the provider; **Python 3** runs
  the demo scripts.

The full list, with versions, where each tool comes from, whether it is modified and what it is
used for (including the Rust crates on the chip and NIST's tools), is the
[Tools](security-demo/README.md#tools) table.

## Quick start

All `just` commands run from `security-demo/`, inside the Nix shell:

```bash
cd security-demo
```

```bash
nix develop
```

### 1. Flash the prebuilt demo firmware

Check the images:

```bash
(cd ../release && shasum -a 256 -c SHA256SUMS)
```

Plug the board in. Its boot loader mounts a drive named `BAOCHIP` (hold the PROG button while
plugging in if it does not mount). Write the images, giving the board's USB serial number:

```bash
just flash <USB serial> ../release/demo
```

The recipe writes `loader.uf2`, `xous.uf2` and `apps.uf2` in this order and ends with
`flashed; now boot`. The serial number is shown by
`ioreg -p IOUSB -l -w0 | grep '"USB Serial Number"'`.

Press PROG to start Xous. The `BAOCHIP` drive goes away and a serial port ending in `3`
(`/dev/cu.usbmodem<serial>3`) appears: the chip's console.

### 2. Run the demo

```bash
just demo
```

It runs the three parts in about half a minute and ends with a line saying that the demo part
`all` finished without error. Each step prints what it shows, the command and its output; the
first step that fails stops the run with `DEMO STOPPED: <reason>`.

### If something does not work

- **`No slot with a token was found` or `no console port matches`**: the board is still in its
  boot loader. Press PROG and run the command again. Some boards stay in the boot loader after
  every plug-in or reset.
- **`Input/output error` while flashing**: the board left the boot loader during the write. Put
  it back (replug with PROG held) and run `just flash` again.
- **More than one board connected**: set `HOLODI_PKCS11_SERIAL=<USB serial>` and pass the
  console port, `just demo /dev/cu.usbmodem<serial>3`.

## Running your own tests

### PKCS #11

The provider is `security-demo/pkcs11/target/release/libholodi_pkcs11.dylib` (`just build`).
Any PKCS #11 client can load it; we ran `pkcs11-tool` and our own benchmark, nothing else.

| Recipe | What it does |
|---|---|
| `just p11-info` | library, slot and token description |
| `just p11-mechanisms` | interfaces and mechanisms the token offers |
| `just p11-random 32` | random bytes from the chip's TRNG service |
| `just p11-keygen ML-DSA-65 mykey 01` | generate a key pair on the chip (type, label, id) |
| `just p11-keygen SLH-DSA-SHA2-128F mykey 02` | the same for SLH-DSA |
| `just p11-keys` | list the keys on the token |
| `just p11-sign ML-DSA 01 message.txt message.sig` | sign a file; mechanism `ML-DSA` or `SLH-DSA` |
| `just p11-verify ML-DSA 01 message.txt message.sig` | verify on the chip |
| `just p11-delete 01` | delete the key pair |
| `just p11-bench 65 1000` | time sign and verify through the PKCS #11 calls |

Key types for `p11-keygen`: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128F`,
`SLH-DSA-SHA2-128S`. `pkcs11-tool` wants the last letter in capitals. The parameter sets for
`p11-bench` and for the chip's console are written `44`, `65`, `87`, `128f`, `128s`.

To check a signature without the chip, read the public key and verify with OpenSSL; the demo
does exactly this:

```bash
pkcs11-tool --module pkcs11/target/release/libholodi_pkcs11.dylib --read-object --type pubkey --id 01 -o key.der
```

```bash
openssl pkeyutl -verify -pubin -inkey key.der -in message.txt -sigfile message.sig
```

**Keys stay on the token.** Generate a key pair, type `reboot` on the chip's console, start
Xous again (PROG) and `just p11-keys` lists it again; it also survives flashing new firmware.
The token holds at most 8 key pairs and stores them without protection: see
[Limits](security-demo/README.md#limits).

`HOLODI_PKCS11_BACKEND=soft` loads the provider with a software mock in place of the chip; it
shows that the host tools work and nothing about the chip.

The 32 functions the provider implements are in `security-demo/pkcs11/src/ffi.rs`; all others
return `CKR_FUNCTION_NOT_SUPPORTED`.

### On the chip's console

Open the console with `screen /dev/cu.usbmodem<serial>3` (leave with Ctrl-A, K, y). Close it
before running a `just demo` recipe, which needs the port.

| Command | What the chip does |
|---|---|
| `pqcbench <set> <runs>` | key generation, then `runs` sign and verify operations on fresh random messages, with the chip's own timing. For SLH-DSA the line ends with `sha256=hardware` and the number of SHA-256 blocks |
| `mldsa keygen 65`, `mldsa sign <text>`, `mldsa verify`, `mldsa tamper` | one ML-DSA operation at a time; `tamper` flips a bit of the stored signature, so the next `verify` fails |
| `slh keygen f`, `slh sign <text>`, `slh verify`, `slh tamper` | the same for SLH-DSA (`f` or `s`) |
| `trng health 64` | repetition-count and adaptive-proportion statistics over 64 KiB of raw TRNG output |
| `trng raw <KiB>` | raw TRNG samples as hex with a CRC-32; `trng/trng_capture.py` reads and checks them |
| `reboot` | resets the chip; it comes back in its boot loader or in Xous, depending on the board |

### NIST ACVP vectors

The demo firmware cannot take a seed or a private key from outside, so the vectors need the
second image. **`release/acvp-test/` is for testing only**: it accepts key material from the
host. Do not use it for anything else.

With the board in its boot loader:

```bash
just flash <USB serial> ../release/acvp-test
```

Press PROG, then:

```bash
just acvp-fetch
```

```bash
just acvp
```

`acvp-fetch` downloads NIST's vector files (about 80 MB) at a pinned commit of
`usnistgov/ACVP-Server` and checks their hashes. `just acvp` replays keyGen, sigGen and sigVer
for the five parameter sets and prints passed and failed counts per file; `just acvp ML-DSA-65`
runs one set. SLH-DSA-SHA2-128s signs in about 35 s per case. Flash `release/demo` again
afterwards.

### TRNG

`python3 trng/trng_capture.py <console port> raw.bin --kib 1024` reads 1 MiB of raw samples
(about 90 s) for your own assessment.
[Repeating the SP 800-90B assessment](security-demo/README.md#repeating-the-sp-800-90b-assessment)
gives the full procedure, including the restart test and what a sample is.

## Building the firmware yourself

With the Rust toolchain and the `riscv32imac-unknown-xous-elf` target that Xous needs
([README-baochip.md](README-baochip.md)); these are not part of the Nix shell:

```bash
just firmware
```

The images land in `target/riscv32imac-unknown-xous-elf/release/` at the root of the tree,
signed with the developer key in `devkey/`, and `just flash <USB serial>` writes them. The exact
`cargo xtask` command, and the extra feature for the ACVP test image, are in
[Firmware](security-demo/README.md#firmware).

The images in `release/` were built this way from this tree on macOS, with
`--remap-path-prefix` set so that they hold no path of the build machine. We did not check that
a rebuild is bit-identical, and installing the toolchain on a fresh machine was not checked.

## What was tested, and how

Everything below ran on hardware unless the line says otherwise. The figures and their
conditions are in [security-demo/README.md](security-demo/README.md) and
[security-demo/docs/report.md](security-demo/docs/report.md).

| Item | How it was tested |
|---|---|
| `just demo` | on hardware, Dabao boards, macOS; with the images in `release/demo` on one board |
| Keys survive a reset and a reflash | on hardware, one board, images in `release/demo`: ML-DSA and SLH-DSA key pairs listed and used for signing after the console's `reboot`, signatures checked with OpenSSL against the public keys read before the reset; the key pairs were still listed, with the same public key, after flashing. Not tested: power-off, a reset during a write, a full token |
| ML-DSA and SLH-DSA timing | on hardware: 1000 runs per set (100 for SLH-DSA-SHA2-128s), no failures |
| ACVP vectors | on hardware, one board, images in `release/acvp-test`: 477 of 477 cases matched. Our own replay, not a validation |
| SP 800-90B figures | on hardware, one board, room temperature; our own run of NIST's tool, not a validation |
| PKCS #11 clients | `pkcs11-tool` and our own benchmark only; no conformance suite was run |
| Linux host | provider builds and its tests pass in a container; not run against a board |
| Windows host | not tried |
