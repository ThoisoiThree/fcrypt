# fcrypt

[![CI](https://github.com/ThoisoiThree/fcrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/ThoisoiThree/fcrypt/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/fcrypt.svg)](https://crates.io/crates/fcrypt)
[![npm](https://img.shields.io/npm/v/@thoisoithree/fcrypt.svg)](https://www.npmjs.com/package/@thoisoithree/fcrypt)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Cross-platform Rust CLI for authenticated local file encryption with passwords, key files, or post-quantum recipient keys (ML-KEM-1024 + HQC-256) and detached ML-DSA-87 signatures.

> **Compatibility:** `fcrypt` `0.3.x` uses the opaque `.bin` container format and does **not** read pre-`0.3.0` encrypted files. Use `fcrypt` `0.2.0` to decrypt legacy containers.

## Highlights

- **Opaque containers** — No cleartext magic bytes, version fields, algorithm identifiers, or recipient IDs.
- **Password & key-file modes** — Argon2id (`128 MiB`, `t=3`, `p=1`) with hidden prompts, password files, or arbitrary key files (`--key-file`) optionally combined with a password.
- **Post-quantum cryptography** — Hybrid ML-KEM-1024 + HQC-256 recipient slots and detached ML-DSA-87 signatures (enabled by default; disable with `--no-default-features`).
- **Large-file streaming** — Chunked AES-256-GCM with automatic multi-core parallelism (`--threads`).
- **Transactional writes** — Outputs and generated keys are staged via temporary files and committed only on success; inputs and credential files are never overwritten.
- **Script-friendly** — Multi-file batching, `--password-file`, `--json`, `--quiet`, and `--no-progress`.
- **Built-in generators** — OS-CSPRNG passwords and EFF large-wordlist Diceware passphrases.

## Install

### Cargo

```bash
cargo install fcrypt --locked
```

### npm

```bash
npm install -g @thoisoithree/fcrypt
```

Installs a launcher with prebuilt binaries for Linux, macOS, and Windows (`x64` and `arm64`).

### Prebuilt binaries & Linux packages

- **GitHub Releases:** Standalone binaries and `.sha256` checksums for Linux, macOS, and Windows (`x64` / `arm64`) on the [Releases page](https://github.com/ThoisoiThree/fcrypt/releases).
- **APT / RPM repositories:** Setup instructions in [`docs/PACKAGE_REPOSITORIES.md`](docs/PACKAGE_REPOSITORIES.md).

### Build from source

```bash
# Full build with post-quantum support (requires Rust 1.74+, C compiler, CMake, Git)
cargo build --release --locked

# Password-only build (no C/CMake or liboqs dependency)
cargo build --release --locked --no-default-features
```

## Usage

### Password & key-file encryption

```bash
# Encrypt (prompts for password) -> report.pdf.bin
fcrypt encrypt report.pdf

# Decrypt -> report.pdf
fcrypt decrypt report.pdf.bin

# Custom output path or overwrite existing file
fcrypt encrypt report.pdf -o archive.bin
fcrypt decrypt archive.bin -o restored.pdf --force

# Batch multiple files (prompts once; independent salt per file)
fcrypt encrypt *.pdf
fcrypt decrypt *.pdf.bin
```

**Key files & automation:**

```bash
# Use any file as a key (optionally combined with a password prompt; Enter skips)
fcrypt encrypt report.pdf --key-file ./photo.jpg
fcrypt decrypt report.pdf.bin -K ./photo.jpg

# Non-interactive scripting (passwords are never passed as CLI arguments)
fcrypt encrypt report.pdf --password-file ./pass.txt --json
fcrypt decrypt report.pdf.bin --password-file ./pass.txt --quiet

# Combine key file + password file in scripts
fcrypt encrypt report.pdf -K ./photo.jpg --password-file ./pass.txt
```

- Keep key files byte-for-byte identical; any modification makes the file undecryptable.
- Output defaults: encryption appends `.bin`; decryption strips `.bin` (or `.enc`), otherwise appends `.dec`.

### Post-quantum recipient encryption & signatures

```bash
# 1. Create a named identity (recipient + signing key pairs)
fcrypt identity create alice
fcrypt identity create alice --lifetime-days 365

# 2. Encrypt for a recipient (use --new-identity <NAME> for one-off creation)
fcrypt encrypt report.pdf --recipient ./alice_recipient_default.pub

# 3. Decrypt with recipient secret key (or auto-discover up to 32 keys with --keys-dir)
fcrypt decrypt report.pdf.bin --identity ./alice_recipient_default.sec
```

**Signing & verification:**

```bash
# Encrypt and sign (binds the signer key ID in the recipient slot, enforcing verification on decrypt)
fcrypt encrypt report.pdf \
  --recipient ./alice_recipient_default.pub \
  --sign-key ./alice_signer_mldsa87.sec

# Decrypt and verify
fcrypt decrypt report.pdf.bin \
  --identity ./alice_recipient_default.sec \
  --verify ./alice_signer_mldsa87.pub

# Standalone detached sign / verify (writes <INPUT>.sig)
fcrypt sign report.pdf.bin --key ./alice_signer_mldsa87.sec
fcrypt verify report.pdf.bin --key ./alice_signer_mldsa87.pub
```

| Key file | Purpose | Shareable |
| --- | --- | --- |
| `<name>_recipient_default.pub` | Encrypt files for this recipient | Yes |
| `<name>_recipient_default.sec` | Decrypt files for this recipient | **No — keep private & back up** |
| `<name>_signer_mldsa87.pub` | Verify detached signatures | Yes |
| `<name>_signer_mldsa87.sec` | Create detached signatures | **No — keep private** |

### Password & passphrase generation

```bash
fcrypt password generate                  # 32 chars (1..4096)
fcrypt password generate --length 48 -c   # compatible symbol set (!@#$%^&*_-+=)
fcrypt password generate --base64         # Base64-encoded output

fcrypt phrase generate                    # 7 EFF wordlist words (1..128), '-' separated
fcrypt phrase generate --words 10 -s .    # custom word count and separator
```

### Parallelism

Large payloads automatically use multiple CPU cores within a 64 MiB chunk-buffer budget. Override with `-t` / `--threads <0..32>` (`0` = auto, `1` = sequential):

```bash
fcrypt encrypt archive.tar --threads 4
```

Library callers can scope worker count per thread via `fcrypt::sym::parallel::with_threads(n, || ...)`.

## Command Reference

| Command | Description |
| --- | --- |
| `fcrypt encrypt <INPUT>...` | Encrypt with a password, key file, or `--recipient` (aliases: `enc`, `encode`) |
| `fcrypt decrypt <INPUT>...` | Decrypt a password, key-file, or recipient container (aliases: `dec`, `decode`) |
| `fcrypt sign <INPUT> --key <SEC>` | Create a detached ML-DSA-87 signature (`<INPUT>.sig`) |
| `fcrypt verify <INPUT> --key <PUB>` | Verify a detached signature without decrypting |
| `fcrypt identity create` / `list` / `inspect` | Create, list, or inspect recipient and signing keys |
| `fcrypt password generate` | Generate a cryptographically random password |
| `fcrypt phrase generate` | Generate a random EFF Diceware passphrase |
| `fcrypt help-all` | Print the complete reference for all commands, flags, and examples |

**Global flags:** `-t, --threads <N>`, `-q, --quiet`, `--json`, `--no-progress`, `-V` / `-v` / `--version` (within `decrypt`, `-v` is `--verify`).

Run `fcrypt <command> -h` for command-local options or `fcrypt help-all` (`-ha`, `--help-all`) for the full CLI reference. Legacy `asym` (`assym`) and `keygen` command groups remain supported for backward compatibility.

## Architecture & Security

Both password and asymmetric modes share one opaque `.bin` layout:

```text
32 B file nonce  |  8 × 16 KiB recipient slots  |  4112 B encrypted manifest  |  AES-256-GCM chunks
```

| Component | Primitive / Parameters |
| --- | --- |
| Password KDF | Argon2id — `128 MiB` memory, time cost `3`, parallelism `1`, 32-byte output |
| Key-file derivation | Domain-separated SHA3-256 of full file bytes (+ optional password) |
| Recipient KEM | Hybrid ML-KEM-1024 + HQC-256 combined with HKDF-SHA3-512 |
| Detached signatures | ML-DSA-87 over the opaque ciphertext transcript |
| Payload AEAD | AES-256-GCM chunks with `4-byte base` + `u64_be(chunk_index)` nonces |

Key security properties:

- **Snapshot verification:** `decrypt --verify` copies the ciphertext to a private temporary file before verifying and decrypting, preventing TOCTOU tampering.
- **Resource bounds:** Asymmetric key JSON and signature files are capped at 64 KiB; chunk reader allocations are capped at 64 MiB.
- **Key expiration:** Expired recipient `.sec` keys still decrypt archives and expired signer `.pub` keys still verify historical signatures; expired recipient `.pub` and signer `.sec` keys cannot be used for new operations.
- **Recovery:** Lost passwords or recipient `.sec` keys cannot be recovered.

See [`docs/OPAQUE_FORMAT.md`](docs/OPAQUE_FORMAT.md) for the full container specification and [`SECURITY.md`](SECURITY.md) for vulnerability reporting.

## Development

```bash
cargo test --locked --all-features
cargo test --locked --no-default-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
```

See [`CHANGELOG.md`](CHANGELOG.md) for release history and [`RELEASE.md`](RELEASE.md) for the release process.

## License

MIT — see [`LICENSE`](LICENSE).
