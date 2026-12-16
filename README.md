# lhash (loli hash)

[![Rust](https://github.com/DoumanAsh/lhash/actions/workflows/rust.yml/badge.svg)](https://github.com/DoumanAsh/lhash/actions/workflows/rust.yml)
[![Crates.io](https://img.shields.io/crates/v/lhash.svg)](https://crates.io/crates/lhash)
[![Documentation](https://docs.rs/lhash/badge.svg)](https://docs.rs/crate/lhash/)

Minimal `no_std` hashing library

## Features

###  Provided Algorithms

These are also names of features to be used to include algorithm code.

- `sha1`
- `md5`
- `sha256`
- `sha512`

It also includes generic hmac implementation

### Code optimization

- `opt-code-size` - Specifies to optimize implementation for code size in `sha1` and `sha256` implementations
