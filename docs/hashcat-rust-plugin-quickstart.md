# hashcat Rust Plugin Quickstart

## Introduction

Mode 74000 uses the Rust assimilation bridge to run custom hash-matching algorithms written in Rust. The bridge fits into the regular cracking workflow by replacing or extending internal kernel routines.

Hashcat calls the plugin once per candidate and reads back the hashes it produces. This makes it possible to experiment with new or uncommon algorithms without modifying the core C code or writing OpenCL or CUDA kernels.

To implement a custom algorithm in Rust:

1. Describe it in a `Bridge` implementation, in `calc_hash()`.
2. Build the crate, which produces the plugin.
3. Start cracking.

You can use any Rust crates you like.

## Quick Start

A benchmark is a simple way to verify the setup. Mode `74000` is configured to load the Rust bridge plugin:

    make
    hashcat -m 74000 -b

## Yescrypt in One Line

### Generate a Yescrypt Test Hash

    echo password | mkpasswd -s -m yescrypt --rounds 5

- `mkpasswd` is part of the `whois` package.
- `--rounds` can be any number from 1 to 11.

Example output:

    $y$j9T$uxVFACnNnGBakt9MLrpFf0$SmbSZAge5oa1BfHPBxYGq3mITgHeO/iG2Mdfgo93UN0

### Prepare the hash line for hashcat

Append a `*` followed by the salt (settings) portion to the full hash. The appended settings must start and end with a `$`.

    $y$j9T$uxVFACnNnGBakt9MLrpFf0$SmbSZAge5oa1BfHPBxYGq3mITgHeO/iG2Mdfgo93UN0*$y$j9T$uxVFACnNnGBakt9MLrpFf0$

                settings
    /------------------------------\
    |                              |
     $y$j9T$uxVFACnNnGBakt9MLrpFf0$ SmbSZAge5oa1BfHPBxYGq3mITgHeO/iG2Mdfgo93UN0

### Plugin Code

Install Rust. On Windows, also ensure that `rustup` is installed. `make win` adds the Windows target to the toolchain by itself.

If you encounter issues with your Rust installation, see `hashcat-rust-plugin-requirements.md`.

Next, add the crate you need to the dependencies:

    cd Rust/bridges/rust_generic_hash
    cargo add yescrypt-mcf --git https://git.launchpad.net/yescrypt-mcf --tag v0.1.0

Then edit `Rust/bridges/rust_generic_hash/src/generic_hash.rs`. A bridge is a type with a `Bridge` implementation, and one macro call at the end:

```rust
use std::ffi::CStr;

use hashcat_sys::{Bridge, BridgeParams, HashRecord, Outputs, hashcat_bridge};

const ST_HASH: &CStr =
    c"$y$j9T$4Tf53qrQ.mIct2X0SZjdR.$39KwVEoHqORaU3IfDBz82I1hH1sabyNU7xMngDOiad9*$y$j9T$4Tf53qrQ.mIct2X0SZjdR.$";
const ST_PASS: &CStr = c"password";

struct Yescrypt;

impl Bridge for Yescrypt {
    // Nothing is kept between launches.
    type ThreadState = ();

    const SELFTEST: Option<(&'static CStr, &'static CStr)> = Some((ST_HASH, ST_PASS));

    fn init(_params: BridgeParams) -> Yescrypt {
        Yescrypt
    }

    fn calc_hash(&self, _state: &mut (), password: &[u8], record: &HashRecord, out: &mut Outputs) {
        if let Ok(hash) = yescrypt_mcf::generate_hash(password, record.salt) {
            out.push(hash.as_bytes());
        }
    }
}

hashcat_bridge!(Yescrypt);
```

`calc_hash()` pushes the bytes of each hash it produces, exactly as the hash line carries them: a bridge that produces hexadecimal text pushes the text, and one whose hash line carries raw bytes pushes those.

`record.salt` is the part after the `*`. There is no `record.hash`: every hash line with the same salt is checked against one computation, so a candidate is not computed for any one line.

A bridge that wants the whole batch instead of one candidate at a time overrides `launch()`, which is handed the candidates with their records already resolved. That is how a bridge runs its own threads or hands a batch to a piece of hardware.

Then build the plugin, which `make` does as part of the normal build:

    make

This writes `bridges/bridge_rust_generic_hash.so`. On Windows it is `bridges/bridge_rust_generic_hash.dll`.

### Mask Attack

    hashcat -m 74000 yescrypt.hash -a 3 ?b?b?b?b?b?b?b

### Wordlist Attack

    hashcat -m 74000 yescrypt.hash wordlist.txt

## A Second Example: rust_dynamic_hash

`Rust/bridges/rust_dynamic_hash/` is a bridge that evaluates an expression given with `--bridge-parameter2` instead of a fixed algorithm, and keeps per unit state between candidates. `make` builds it into `bridges/bridge_rust_dynamic_hash.so`, but no mode loads it. To try it, set `BRIDGE_NAME` in `src/modules/module_74000.c` to `"rust_dynamic_hash"` and rebuild:

    make
    hashcat -m 74000 --bridge-parameter2 'md5($s.$p)' -a 3 'bf3813e9b7ac2648db2c74390051b746*abcdefgh12345678' 'hashca?l'
