# Security Model

The legacy rshc compiler is an obfuscation tool, not DRM or an authenticated software distribution mechanism. Except in password mode, the decryption key is part of the executable and the script is not cryptographically secret from someone who holds that executable. Password mode derives the key using Argon2id and protects the stored script subject to password strength, but does not protect it from inspection during execution. The independent data mode has a separate security model described below.

### Post-quantum cryptography

The legacy compiler uses the symmetric and password primitives of `pqbox`, not its post-quantum public-key suites. The presence of this dependency does not by itself make an executable post-quantum secure. Post-quantum key establishment, such as ML-KEM ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), serves a different purpose from encrypting data with a symmetric key, and cannot make a key embedded in a distributed executable secret.

The recommended default data mode (`rshc <operation>` or `rshc data <operation>`) uses standard readable TAR archives and
delegates public-key cryptography and hashing to the official `pqbox` CLI.
It does not execute any file, decrypt into an executable loader or share
keys with the legacy modes. Its guarantees depend on the selected pqbox
suite and the user's independent key management. The default pqbox-max suite
is tested for key generation, encryption/decryption and signatures. Archives
themselves are plain data and do not imply encryption or authenticity; use
the separate seal/open operations for confidentiality. Historical compiler
options remain available via `rshc legacy` and their previous flag syntax,
but are not the recommended mode for confidential data.

Release authentication is separate: the optional detached manifest uses
pqbox's ML-DSA-87 + ECDSA P-384 signature suite. It covers the expected release
version and the SHA-256 digest of every distribution artifact. A verifier
must use an independently trusted public key, and it must not trust an
unsigned release. This feature does not encrypt artifacts or change the
compiler/runner's behavior.

## What rshc protects against

### Source code extraction (static analysis)
- Script text is encrypted with RC4 (classic + native) or RC4 + AES-256-GCM (native with `--aes`)
- Encrypted data is embedded in random order with random padding (classic mode)
- Binary payload format does not expose plaintext (native mode)

### Casual reverse engineering
- Integrity test strings are randomized per build (legacy consistency checks, not cryptographic authentication)
- Error-message obfuscation uses the existing `obfstr` library; it is not cryptographic confidentiality. Unused custom XOR helpers have been removed.
- AES-256-GCM provides authenticated encryption with tamper detection

### Debugging / tracing
- Anti-ptrace detection (PTRACE_TRACEME on Linux, PT_DENY_ATTACH on macOS)
- `/proc/self/status` TracerPid monitoring (Linux)
- Environment variable injection detection (LD_PRELOAD, LD_AUDIT, DYLD_INSERT_LIBRARIES, etc.)
- Timer-based anti-debug (detects single-stepping)
- Core dump prevention (RLIMIT_CORE=0, PR_SET_DUMPABLE=0)

### Binary tampering
- SHA-256 integrity hash of the runner binary, verified at startup. This is a consistency check, not a signature or proof of origin.
- AES-256-GCM provides ciphertext authentication. Without a password, the embedded key is available to an artifact holder, so this is not a guarantee against intentional tampering.

### Unauthorized execution
- Password protection with Argon2id (memory-hard, GPU-resistant)
- Expiration dates
- Execution count limits with file locking

### Process inspection
- Stdin mode (`--stdin-mode`) hides script from `/proc/*/cmdline`
- 4096-space prefix hides script in process listings (default mode)

### Post-execution forensics
- All sensitive data (keys, decrypted script, passwords) is zeroed with `zeroize` after use

## What rshc does NOT protect against

### Determined reverse engineering
A sufficiently motivated attacker with full access to the binary **can** recover the script. rshc is an obfuscation tool, not a DRM system. Specifically:

- **Memory dumping**: The decrypted script exists in RAM during execution. Tools like `gdb`, `Frida`, or `/proc/*/mem` can read it.
- **Kernel-level tracing**: `eBPF`, `strace` (with modifications), or kernel modules can intercept the `execvp` call and capture the script.
- **Binary patching**: Anti-debug checks can be NOPped out in the binary.
- **Brute-force on RC4**: RC4 alone is not cryptographically strong. The `--aes` flag adds proper authenticated encryption.

### Supply chain attacks
- The `rshc-runner` binary is verified not to be a symlink, but no cryptographic signature verification is performed.
- Crypto dependencies are pinned to exact versions. Non-crypto dependencies use semver ranges.
- Legacy AES-256-GCM, Argon2id, SHA-256 and constant-time comparisons in Rust use `pqbox`. RC4 and the original ChaCha20-Poly1305 implementation remain solely for historical compatibility. New `data` operations use the maintained pqbox CLI instead.

### Side-channel attacks
- No protection against timing attacks on the decryption itself.
- The `.runs` counter file is visible on the filesystem.

### Known limitations
- `--bind-host` and `-p` (password) cannot be used together (enforced by clap). This is because both features use the same payload field. Use `--bind-host` OR `-p`, not both.
- `--no-network` requires Linux with network namespace capability. Compilation with this option is rejected on other operating systems; runtime execution fails if isolation cannot be applied.
- `-U` (untraceable) may cause false positives in CI environments that set `ASAN_OPTIONS`, `LSAN_OPTIONS`, or similar sanitizer variables — these are treated as injection attempts.
- seccomp-BPF filtering is NOT implemented. The runner sets `PR_SET_NO_NEW_PRIVS` (prevents setuid escalation) but does not install a syscall filter. The C runtime's `-H` flag provides full seccomp-BPF in classic mode.
- `mlock()` may fail silently if the process has insufficient `RLIMIT_MEMLOCK`. Sensitive data may still be swapped to disk in constrained environments.

## Recommendations

| Use case | Recommended flags |
|----------|-------------------|
| Basic obfuscation | `rshc -f script.sh -n -r` |
| Additional authenticated cipher (embedded key) | `rshc -f script.sh -n -r --aes` |
| ARM device (no AES-NI) | `rshc -f script.sh -n -r --chacha` |
| Anti-debugging | `rshc -f script.sh -n -r -U` |
| Password-protected | `rshc -f script.sh -n -r -p --aes` |
| Machine-locked | `rshc -f script.sh -n --bind-host --aes` |
| No network exfiltration | `rshc -f script.sh -n -r --aes --no-network` |
| Max security (password) | `rshc -f script.sh -n -U -p --aes --compress --stdin-mode --no-network` |
| Max security (host-locked) | `rshc -f script.sh -n -U --bind-host --aes --compress --stdin-mode --no-network` |
| Time-limited | `rshc -f script.sh -n -r -e 01/01/2026 --aes` |
| Run-limited | `rshc -f script.sh -n -r --max-runs 100 --aes` |

## Reporting vulnerabilities

If you discover a security vulnerability, please open an issue at https://github.com/maxgfr/rshc/issues with the label `security`.
