# YTU SRun Portal CLI (Rust)

A command-line tool for Yantai University campus network authentication (SRun). It supports login, logout, and querying the current online status.

## Features

- Subcommands for `login`, `logout`, and `info`.
- `--json` for raw JSON output.
- Small release binary with size-oriented optimizations.

## Requirements

- Rust toolchain (stable for normal builds)

## Build

```bash
cargo build --release
```

Binary output:

```
target/release/ytu-net-rs
```

## Usage

```bash
./target/release/ytu-net-rs --help
./target/release/ytu-net-rs --version

./target/release/ytu-net-rs login -u <username> -p <password>
./target/release/ytu-net-rs logout
./target/release/ytu-net-rs info
./target/release/ytu-net-rs info --json
```

## Cross-compile (mipsel-unknown-linux-musl)

This project can run on MIPS-based OpenWrt routers. It uses `cross` and nightly to build the target.

```bash
cross +nightly build \
  -Z build-std=std,panic_abort \
  --target mipsel-unknown-linux-musl \
  --release
```

Binary output:

```
target/mipsel-unknown-linux-musl/release/ytu-net-rs
```

## Keepalive Script

`keepalive.sh` reads credentials from `account.conf` and attempts re-login when offline.
Create `account.conf` based on `account.conf.example` before running it.

## Directory Structure

```
.
├── Cargo.lock
├── Cargo.toml
├── LICENSE
├── README.md
├── .gitignore
├── account.conf.example
├── keepalive.sh
└── src
    └── main.rs
```

## License

MIT
