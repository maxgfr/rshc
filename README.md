# rshc — Post-quantum data wrapper & legacy shell compiler

[![CI](https://github.com/maxgfr/rshc/actions/workflows/ci.yml/badge.svg)](https://github.com/maxgfr/rshc/actions/workflows/ci.yml)

A thin Rust wrapper for **post-quantum file encryption, signatures, verification and transparent archives**, powered by [`pqbox`](https://github.com/maxgfr/pqbox). Historical [SHC (Shell Script Compiler)](https://github.com/neurobin/shc) compatibility remains available as a separate mode.

**[Presentation website](https://rshc.maxgfr.fr/)** — mode comparison, installation, file workflows and security limits.

## Choose your mode

| Mode | Use case | Cryptography |
|---|---|---|
| **Modern (default, recommended)** — `rshc <operation>` | Protect and authenticate ordinary files | `pqbox-max` hybrid post-quantum suite by default |
| Historical classic — `rshc legacy -f …` | SHC-compatible compilation | Legacy format; not post-quantum |
| Historical native — `rshc legacy -n -f …` | Existing Rust runner workflows | Legacy format; not post-quantum |

The modern mode is available from [v1.7.0](https://github.com/maxgfr/rshc/releases/tag/v1.7.0). It never executes decrypted file contents and does not implement its own cryptographic algorithms. Previous legacy flag syntax remains supported.

**Legacy limitation:** without password protection, the decryption key is included in the generated artifact. Historical compilation provides obfuscation, not confidentiality against someone who possesses that artifact. Use the modern data mode for confidential files.

## Install

### Homebrew (macOS / Linux)

```bash
brew install maxgfr/tap/rshc
```

### From source

Rust 1.90 or newer is required.

```bash
cargo install --path . --locked
```

Or build manually:

```bash
cargo build --release --locked
# binaries at target/release/rshc and target/release/rshc-runner
```

### Pre-built binaries

Download from [GitHub Releases](https://github.com/maxgfr/rshc/releases) — available for Linux x64, macOS x64, and macOS ARM64.

### Optional post-quantum release authentication

Releases can include a detached, signed manifest (`rshc-release.manifest` and
`rshc-release.manifest.sig`) using pqbox's `pqbox-max` composite signature
(ML-DSA-87 and ECDSA P-384). This authenticates the release version and all six
distribution files; it is independent of script encryption and execution.

To verify a signed release, obtain the signing public key through a trusted
channel independent of the downloaded artifacts, download all six binaries
and both manifest files into one directory, and use the verifier:

```bash
cargo install pqbox-cli --version '=1.4.3' --locked
bash scripts/release-auth.sh verify vX.Y.Z /path/to/trusted-key.pub /path/to/release-files
```

The verifier does not execute any downloaded file. An absent or invalid
signature is a verification failure. Actual release signing is enabled only
when the maintainer configures both the `PQBOX_RELEASE_SIGNING_KEY` Actions
secret (pqbox secret-key file contents) and `PQBOX_RELEASE_PUBLIC_KEY` Actions
variable (matching public-key file contents). Never commit the private key.
Without those settings, releases are **unsigned**. The same signing and
verification script can be used offline with externally managed keys.

## Usage

### Modern mode (default and recommended): protected data and pqbox

Run `rshc --help` to discover the recommended default commands. This interface
is independent of the legacy executable compiler. The explicit `data` prefix
is optional: `rshc seal` and `rshc data seal` are equivalent.
It uses the standard TAR library for readable archives and the official
`pqbox` command for all cryptography. It does not embed encryption keys in
executables, generate a runner, or execute decrypted files.

```bash
# Install the maintained cryptographic CLI (tested with version 1.4.3).
cargo install pqbox-cli --version '=1.4.3' --locked
rshc --help

# Post-quantum encryption of an ordinary document (default pqbox-max suite).
rshc keygen kem --out recipient
rshc seal --to recipient.pub --input report.txt --output report.pqb
rshc open --key recipient.sec --input report.pqb --output restored.txt

# Post-quantum authentication of an ordinary document.
rshc keygen sign --out signer
rshc sign --key signer.sec --input report.txt --output report.sig
rshc verify --key signer.pub --input report.txt --sig report.sig
```

The commands `keygen`, `seal`, `open`, `sign`, `verify`, `hash`, `info` and
`selftest` forward their arguments and exit status directly to `pqbox`.
Use `rshc <operation> --help` or `rshc help <operation>` for the available
options. Both forms also work with the `data` prefix. By default,
the cryptographic CLI selects its hybrid post-quantum `pqbox-max` suite:
ML-KEM-1024 + P-384 for key establishment and ML-DSA-87 + ECDSA P-384 for
signatures. The end-to-end tests verify this default without an explicit
suite option. `PQBOX_BIN` can select an explicitly installed CLI executable.
Keep private keys outside distributed files and verify public keys independently.

### Transparent archives (optional)

`pack` creates an **unencrypted** TAR archive. It has no cryptographic CLI
dependency, refuses to overwrite existing output, accepts regular files only,
and stores unique basenames with non-executable permissions.

```bash
rshc pack -o documents.tar report.txt appendix.txt
```

Use `seal` separately when confidentiality is required. Decryption produces
ordinary data and is not connected to either legacy executable mode.

### Legacy compilation (compatibility only)

Use `rshc legacy --help` to access the historical options. Existing invocations
that start with a historical flag such as `-f` or `-n` are still supported.
Neither historical executable mode uses the modern post-quantum data format.

```bash
rshc legacy -f script.sh             # historical classic mode (needs cc)
rshc legacy -f script.sh -n          # historical native mode (no cc needed)
rshc -f script.sh -o binary          # custom output name
rshc -f script.sh -e 01/01/2025      # set expiration date
rshc -f script.sh -r                 # relax mode (redistributable binary)
rshc -f script.sh -U                 # untraceable binary
rshc -f script.sh -H                 # hardening mode (classic only)
rshc -f script.sh -v                 # verbose output
rshc -f script.sh -t x86_64-unknown-linux-musl  # cross-compile for Linux (classic only)

# Native mode enhanced features:
rshc -f script.sh -n --aes           # additional AES-256-GCM encryption layer
rshc -f script.sh -n -p              # password-protected binary (Argon2id)
rshc -f script.sh -n --compress      # compress script before encryption
rshc -f script.sh -n --stdin-mode    # pass script via stdin (hide from /proc)
rshc -f script.sh -n --max-runs 100  # limit to 100 executions
rshc -f script.sh -n --aes --compress -p  # combine multiple features
rshc -f script.sh -n --chacha             # ChaCha20-Poly1305 (fast on ARM)
rshc -f script.sh -n --bind-host          # bind binary to this machine
rshc -f script.sh -n --no-network         # drop network before exec (Linux)
rshc -f script.sh -n --anti-vm            # refuse to run inside a VM
rshc -f script.sh -n -U --aes --compress --anti-vm  # maximum security
```

### Options

| Flag | Description |
|------|-------------|
| `-f <script>` | Script file to compile (required) |
| `-o <file>` | Output binary name (default: `<script>.x`) |
| `-n` / `--native` | Use native Rust runner (no `cc` required) |
| `-e <dd/mm/yyyy>` | Expiration date |
| `-m <message>` | Message shown on expiration |
| `-t <target>` | Cross-compilation target triple (classic only) |
| `-i <opt>` | Inline option for the shell interpreter |
| `-x <cmd>` | Exec command (printf format) |
| `-l <opt>` | Last shell option |
| `-r` | Relax security — redistributable binary |
| `-v` | Verbose compilation |
| `-S` | Enable setuid(0) at start |
| `-D` | Debug exec calls |
| `-U` | Make binary untraceable (anti-ptrace + anti-debug) |
| `-H` | Hardening mode (classic only) |
| `-B` | Compile for BusyBox (classic only) |
| `-2` | Use mmap2 syscall (classic only) |
| `-p` / `--password` | Require password at runtime — the encryption key is derived from it via Argon2id, auto-enabling AES-256-GCM (native only) |
| `--aes` | Use AES-256-GCM encryption (native only) |
| `--chacha` | Use ChaCha20-Poly1305 encryption (native only, fast on ARM) |
| `--compress` | Compress script before encryption (native only) |
| `--stdin-mode` | Pass script via stdin (native only) |
| `--max-runs <N>` | Maximum number of executions (native only) |
| `--no-network` | Drop network access before execution (Linux, native only; unsupported platforms are rejected) |
| `--bind-host` | Bind binary to this machine's identity (native only) |
| `--anti-vm` | Refuse execution inside virtual machines (native only) |
| `-C` | Display license |
| `-A` | Display abstract |

### Native mode (`-n`)

Native mode produces a standalone binary without needing a C compiler. The `rshc-runner` binary (built alongside `rshc`) is used as a stub — the encrypted script payload is appended to it.

```bash
# No cc, no strip, no C toolchain needed
rshc -n -f script.sh -o compiled_script
./compiled_script arg1 arg2
```

### Security features (native mode)

#### Multi-layer encryption

| Layer | Algorithm | Purpose |
|-------|-----------|---------|
| Base | RC4 (SHC-compatible) | Obfuscation + backward compatibility |
| Optional | AES-256-GCM (`--aes`) | Authenticated encryption + tamper detection |
| Optional | ChaCha20-Poly1305 (`--chacha`) | AEAD, faster on ARM/CPUs without AES-NI |
| Integrity | Randomized per-build test strings | Legacy consistency checks, not cryptographic authentication |

The legacy Rust AES-256-GCM, Argon2id, SHA-256 and constant-time comparison helpers use [`pqbox`](https://github.com/maxgfr/pqbox). RC4 and the original ChaCha20-Poly1305 mode are retained solely for historical compatibility. In contrast, the new independent `data` mode delegates all cryptographic operations to pqbox, without a custom cipher or executable format.

**Post-quantum status:** the legacy compiler uses only the existing symmetric cryptographic and password primitives of `pqbox` and does not claim post-quantum confidentiality of its executables. The independent `data` mode delegates public-key cryptography to the official pqbox CLI. A key distributed with a binary cannot provide confidentiality against the recipient, regardless of the algorithm.

#### Anti-debug & anti-tamper

- **ptrace detection**: `PTRACE_TRACEME` (Linux), `PT_DENY_ATTACH` (macOS)
- **SIGTRAP handler test** (via `sigaction`): signal-based debugger detection — installs a SIGTRAP handler and verifies it runs (debuggers intercept SIGTRAP, so the handler never fires)
- **Frida detection**: scans `/proc/self/maps` for Frida artifacts and thread names (`gum-js-loop`, `gmain`, `gdbus`)
- **Parent process inspection**: checks if the parent process is a known debugger (gdb, lldb, strace, ltrace, radare2, etc.)
- **TracerPid monitoring**: `/proc/self/status` check (Linux)
- **P_TRACED flag**: sysctl-based trace detection (macOS)
- The **RDTSC timing** check uses the CPU cycle counter as a heuristic on x86_64 with `-U`. The check is inactive on other architectures, including Apple Silicon.
- **Timer-based anti-debug**: wall-clock timing detects single-stepping (30s threshold)
- With `-U`, **environment injection detection** checks `LD_PRELOAD`, `LD_AUDIT`, `GCONV_PATH`, `LSAN_OPTIONS`, `ASAN_OPTIONS` and `UBSAN_OPTIONS`. On macOS it also checks `DYLD_INSERT_LIBRARIES`. It ignores library search paths such as `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH` and `DYLD_FRAMEWORK_PATH`.
- **Seccomp-BPF syscall filter** (Linux): blocks `ptrace`, `process_vm_readv`, `process_vm_writev` at kernel level after anti-debug checks — prevents debugger attachment post-verification
- **Core dump prevention**: `RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0` (verified)
- **Binary integrity**: SHA-256 self-checksum detects tampering
- **Runner lookup** resolves symbolic links to the runner alongside the compiler.
- **Constant-time comparisons**: password, host identity and integrity hash comparisons use `pqbox::ct_eq`
- **PR_SET_MDWE** (Linux 6.3+): denies write-execute memory mappings, blocking code injection attacks
- **VM/hypervisor detection** (`--anti-vm`): CPUID hypervisor bit (x86_64) and DMI/SMBIOS checks (Linux) detect VMware, VirtualBox, KVM, Hyper-V, Xen, Parallels

#### Password protection (`-p`)

The password is a real cryptographic gate: the AEAD key is **derived** from it
with **Argon2id** (memory-hard, GPU/ASIC-resistant) and never stored in the
binary, so the payload cannot be decrypted without the password. `-p` alone
auto-enables AES-256-GCM keyed by that derived key:

```bash
rshc -n -f script.sh -p -r
# Prompts: Enter password / Confirm password

./script.sh.x
# Prompts: Password:
```

Parameters: 19 MiB memory, 2 iterations, 1 lane. Argon2id increases the cost of password guessing, but a weak password can still be recovered by offline guessing. Use a strong, unique password.

#### Process hiding

- **Default mode**: 4096-space prefix hides script in process listings
- **Stdin mode** (`--stdin-mode`) sends the script through a pipe. This uses the shell's standard input and can be slower for large scripts. For sh, bash, dash, ksh and zsh, the compiler adds `--` after `-s` so arguments such as `-q` reach the script unchanged. An explicit `--last-opt` overrides this default.

#### Anti-forensics & memory protection

- **mmap-backed protected memory**: decrypted script stored in a dedicated mmap region with `PROT_NONE` ↔ `PROT_READ` toggling — memory dumps see inaccessible pages. On Linux 5.14+, uses `memfd_secret` for kernel-invisible memory (not accessible even to root via `/proc/pid/mem`)
- **mlock**: Sensitive buffers (keys, decrypted text) locked in RAM to prevent swapping to disk
- **MADV_DONTDUMP**: Sensitive memory excluded from core dumps (Linux)
- **zeroize**: All sensitive data zeroed after use (keys, decrypted script, passwords) using volatile writes that cannot be optimized away
- **Minimal plaintext window**: script is decrypted into a ProtectedBuffer, protected (PROT_NONE), and only unprotected at the instant of execution
- The runner uses `obfstr` for **compile-time obfuscation** of selected string literals. Other messages from the runner and its dependencies can still appear in a `strings` dump, including `invalid payload:` and `cannot read password:`.

#### Network & host isolation

- **Network namespace** (`--no-network`): Linux `unshare(CLONE_NEWNET)` drops all network access before script execution — prevents data exfiltration
- **Host binding** (`--bind-host`): Binary bound to machine identity (hostname + machine-id/hardware UUID) — won't run on a different machine

#### Execution limits

- **Expiration** (`-e`): binary refuses to run after a date
- **Max runs** (`--max-runs`): execution counter with `flock`-based file locking (race-condition resistant)

#### Compression (`--compress`)

Deflate compression before encryption — reduces binary size for large scripts.

### Supported shells

Automatically detected from the shebang line (`#!/bin/bash`, `#!/usr/bin/env zsh`, etc.):

bash, sh, dash, zsh, ksh, csh, tcsh, fish, ash, bsh, Rsh, tsh, rc, perl, powershell, pwsh, cmd

### Cross-compilation

The `-t` flag sets the C cross-compiler based on the target triple (classic mode only):

```bash
# Compile a script into a static Linux x86_64 binary (from macOS)
rshc -f script.sh -t x86_64-unknown-linux-musl

# Override the compiler with CC env var
CC=musl-gcc rshc -f script.sh -t x86_64-unknown-linux-musl
```

For musl targets, `-static` is automatically added to CFLAGS. Override with `CC` and `STRIP` environment variables.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CC` | `cc` (or derived from `-t`) | C compiler (classic mode) |
| `CFLAGS` | (none) | C compiler flags |
| `LDFLAGS` | (none) | Linker flags |
| `STRIP` | `strip` (or derived from `-t`) | Strip command |

## Security model

See [SECURITY.md](SECURITY.md) for the full threat model, including what rshc protects against and what it does not.

Release binaries are compiled with `panic = "abort"` (no unwind info), `strip = true` (no symbols), `lto = true` (link-time optimization), and `codegen-units = 1` (single compilation unit) — minimizing information available to reverse engineers.

**Summary:** the recommended modern mode delegates data encryption and signatures to `pqbox`, with independent key management and no automatic execution. The historical compiler is an obfuscation tool, not DRM. Except in password mode, a holder of the historical artifact has the decryption key. Password protection does not guarantee secrecy during execution. The historical embedded SHA-256 checksum is not a digital signature or proof of origin.

## Testing

```bash
# All Rust tests, including legacy compatibility and modern data mode
cargo test --all-targets --locked

# Integration tests (classic and native modes)
cargo test --test integration

# Modern-mode cryptographic round trips and release-authentication tests
# Requires pqbox-cli (see installation above)
cargo build --release --locked
bash tests/shell/data-mode.sh ./target/release/rshc
bash tests/shell/release-auth.sh

# Benchmarks (RC4, AES-256-GCM, Argon2id, compression, payload serialization)
cargo bench

# End-to-end benchmarks (Python 3.8+, /bin/sh and a C compiler)
cargo build --release --locked
python3 benches/cli.py

# Fuzzing (requires cargo-fuzz and nightly Rust)
cargo +nightly fuzz run fuzz_payload_deserialize
cargo +nightly fuzz run fuzz_payload_from_exe
cargo +nightly fuzz run fuzz_rc4

# Integration tests with shell (requires shells to be installed)
chmod +x tests/shell/ttest.sh
tests/shell/ttest.sh ./target/release/rshc
```

The CLI benchmark reports median compilation time, warm execution time and
executable size on repetitive 1 KiB and 64 KiB scripts. It also times the same
scripts with `/bin/sh` reading a file or a pipe. To compare builds, pass paths
to both compilers, each with its matching `rshc-runner` alongside it. For
example, run `python3 benches/cli.py /path/to/old/rshc target/release/rshc`.
The benchmark interleaves builds, verifies script output and uses a temporary
directory. Classic output sizes vary with randomized padding.

Test coverage includes:
- Modern default CLI, archive creation, explicit legacy routing and compatibility
- `pqbox-max` default-suite round trips, wrong-key rejection and detached signature verification
- RC4 encryption/decryption roundtrips
- AES-256-GCM encryption/decryption, key derivation, tamper detection (10 tests)
- Payload serialization V1/V2 formats, bounds checking, trailer pattern (13 tests)
- Security: Argon2id key derivation, SHA-256, memory zeroing, symlink detection, constant-time comparisons and other runtime checks
- CLI flag parsing, conflicts, and date validation
- Full end-to-end pipeline: compilation + execution for native mode with all feature combinations

## How it works

### Classic mode (default within the historical compiler)

1. Reads the script and parses the shebang to identify the shell
2. Generates a 256-byte random RC4 key + randomized integrity test strings
3. Encrypts the script text, shell path, options, and integrity check strings
4. Outputs a C file containing the encrypted data in random order with random padding
5. Embeds the C runtime (RC4 decryptor + `execvp` launcher)
6. Compiles with `cc`, strips the binary

### Native mode (`-n`)

1. Optionally compresses the script with Deflate and applies AES-256-GCM or ChaCha20-Poly1305 if enabled
2. Uses the shared classic encryption pipeline for script bytes and metadata
3. Locates the runner and resolves symbolic links
4. Assembles the V2 payload with extended fields
5. Copies the runner stub, sets restrictive permissions (0o700) during build
6. Computes SHA-256 integrity hash of the runner
7. Appends the payload, sets final permissions (0o775)

At runtime:
1. Starts the wall-clock timer and, on x86_64, reads the RDTSC cycle counter
2. With `-U`, disables core dumps on Linux and macOS and requests `PR_SET_NO_NEW_PRIVS` on Linux
3. With `-U`, runs the platform-specific debugger checks described above
4. On Linux with `-U`, attempts to install the seccomp-BPF filter
5. VM detection if `--anti-vm` enabled (CPUID / DMI)
6. Verifies binary integrity (SHA-256)
7. Prompts for password if required (derives the AEAD key via Argon2id; a domain-separated constant-time pre-check, with the AEAD auth tag as the true gate)
8. Checks host binding (constant-time comparison)
9. Checks execution count with file locking
10. Decrypts (RC4 → AES-GCM → decompress) into mmap-backed ProtectedBuffer
11. Protects decrypted text (PROT_NONE), zeros all intermediate buffers
12. Unprotects text at the instant of execution
13. Executes via `execvp` or stdin pipe

## Acknowledgments

The historical compiler is a Rust port of [**SHC**](https://github.com/neurobin/shc) by Md Jahidul Hamid, originally created by Francisco Garcia. Its RC4 encryption and C runtime are derived from SHC. The independent modern mode delegates cryptography to [**pqbox**](https://github.com/maxgfr/pqbox).

The security hardening features in native mode (anti-debug detection, memory zeroing, string obfuscation, binary integrity verification, password protection) are inspired by [**chenyukang/rshc**](https://github.com/chenyukang/rshc) by Yukang Chen.

SHC is licensed under the [GNU GPL v3](https://www.gnu.org/licenses/gpl-3.0.html).

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE) for details.
