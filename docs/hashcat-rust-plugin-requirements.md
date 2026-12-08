# hashcat Rust Plugin Requirements

This document explains how to build and use the hashcat Rust plugin on Linux, Windows and macOS.

## Linux

1. **Install Rust**

   Rust **1.85 or newer** is required. The crates use Rust edition 2024, which Cargo supports from version 1.85. Earlier versions cannot parse the crates' `Cargo.toml` files. The build checks the installed version and reports when it is too old.

   This version is newer than the packages in some distributions. Ubuntu 24.04 ships 1.75, for instance, so install Rust through `rustup` rather than the package manager.

2. **Install libclang**

   The `hashcat-sys` crate generates its bindings with `bindgen`, which loads `libclang` at build time. Distributions commonly package this library separately from the Clang compiler, so installing Rust alone is not sufficient.

   ```
   sudo apt install libclang-dev        # Debian, Ubuntu
   sudo pacman -S clang                 # Arch
   sudo dnf install clang-devel         # Fedora, RHEL
   ```

   Without it the build stops with:

   ```
   Unable to find libclang: "couldn't find any valid shared libraries matching:
   ['libclang.so', 'libclang-*.so', 'libclang.so.*', 'libclang-*.so.*'] ..."
   ```

   If the library is outside the paths searched by `bindgen`, specify its location with `LIBCLANG_PATH`.

3. **Build hashcat**

   To build hashcat from source, run:

   ```
   make linux
   ```

   This builds the Rust bridge plugin along with everything else, into `bridges/bridge_rust_generic_hash.so`. To verify, run:

   ```
   ./hashcat.bin -m 74000 -b
   ```

4. **Customize the plugin**

   Edit `Rust/bridges/rust_generic_hash/src/generic_hash.rs` to fit your needs. Typically, you only need to adjust:

   - `ST_HASH`
   - `ST_PASS`
   - The `calc_hash` function of the `Bridge` implementation

   The crate's directory name is the name the mode asks for: a crate in `Rust/bridges/<name>/` is built into `bridges/bridge_<name>.so`, which is what a mode declaring `BRIDGE_NAME = "<name>"` loads.

   You can also add unit tests before building. Run them with `cargo test`.

5. **Build the customized plugin**

   ```
   make
   ```

   The plugin is rebuilt whenever its crate, or the `hashcat-sys` crate it links, has changed.

6. **Run hashcat**

   ```
   hashcat -a 0 -m 74000 hashfile wordlist
   ```

   (Add rules or use another attack mode as needed.)

   There is nothing to point at: the mode loads the plugin by name from `bridges/`.

## Windows

1. **Install Rust**

   Ensure both `cargo` and `rustup` are installed. If Rust was installed via `rustup`, you already have them. **Rust 1.85 or newer** is required, for the reason given in the Linux section.

   The Windows binaries are cross-compiled from WSL, so `libclang` has to be installed on the WSL side too. See step 2 of the Linux section.

2. **Build hashcat**

   This step is required only when building hashcat from source.

   From a WSL shell, run:

   ```
   make win
   ```

   This adds the `x86_64-pc-windows-gnu` target to the toolchain, builds the plugin and writes `bridges/bridge_rust_generic_hash.dll`. To confirm the bridge was built, run:

   ```
   hashcat -m 74000 -b
   ```

3. **Customize the plugin**

   Edit `Rust/bridges/rust_generic_hash/src/generic_hash.rs`, modifying:

   - `ST_HASH`
   - `ST_PASS`
   - The `calc_hash` function of the `Bridge` implementation

   Optionally, add unit tests and run them with `cargo test`.

4. **Build the customized plugin**

   ```
   make win
   ```

5. **Run hashcat**

   ```
   hashcat -a 0 -m 74000 hashfile wordlist
   ```

## macOS

Hashcat does not provide prebuilt macOS binaries, so the bridge plugin is built locally.

1. Follow the same steps as in the **Linux** section.
2. Rust produces a `.dylib`, and the build copies it to `bridges/bridge_rust_generic_hash.so`, which is the name the mode loads.
