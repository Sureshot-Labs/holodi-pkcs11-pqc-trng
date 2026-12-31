# fips204 (copy for the Xous target)

This is the source of the `fips204` crate, release 0.5.2 from crates.io
(<https://github.com/integritychain/fips204>), with one line changed. The upstream README is
[README-upstream.md](README-upstream.md); the licences are unchanged (`LICENSE-MIT`,
`LICENSE-APACHE`).

## The change

`src/hashing.rs`, in a `debug_assert!` of `sample_in_ball`:

```diff
- c.0.iter().map(|&e| e & 1).sum::<i32>() == tau.try_into().expect("cannot fail"),
+ c.0.iter().map(|&e| e & 1).sum::<i32>() == i32::try_from(tau).expect("cannot fail"),
```

The unchanged line does not compile for `riscv32imac-unknown-xous-elf`: the Xous standard
library brings in further `PartialEq` implementations for `i32`, so the target type of
`try_into()` can no longer be inferred. The assertion is compiled out of release builds; the
change does not alter any result.

The upstream tests and benchmarks are not copied. The firmware's use of this code is checked
with the NIST ACVP vectors (`security-demo/README.md`).
