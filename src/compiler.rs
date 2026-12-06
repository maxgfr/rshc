use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;

/// Canonicalize an existing path, or its parent if the file is not yet present.
fn resolved_path(path: &Path) -> std::io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or(e)?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            Ok(parent.canonicalize()?.join(name))
        }
        Err(e) => Err(e),
    }
}

/// Prevent overwriting an input or another build artifact through a path alias.
pub fn ensure_distinct_paths(a: &Path, b: &Path) -> Result<()> {
    let mut same = resolved_path(a)? == resolved_path(b)?;
    #[cfg(unix)]
    if !same {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a_meta), Ok(b_meta)) = (a.metadata(), b.metadata()) {
            same = a_meta.dev() == b_meta.dev() && a_meta.ino() == b_meta.ino();
        }
    }
    if same {
        anyhow::bail!(
            "rshc: paths must be distinct: {} and {}",
            a.display(),
            b.display()
        );
    }
    Ok(())
}

/// Refuse non-regular destinations, including dangling symlinks, before writing.
pub fn validate_destination(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if !meta.is_file() => {
            anyhow::bail!(
                "rshc: destination is not a regular file: {}",
                path.display()
            );
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// An output staged next to its destination, preserving the previous output
/// if compilation or writing fails.
pub struct StagedOutput {
    dir: tempfile::TempDir,
    destination: PathBuf,
}

impl StagedOutput {
    pub fn new(destination: &Path) -> Result<Self> {
        validate_destination(destination)?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = tempfile::Builder::new()
            .prefix(".rshc-build-")
            .tempdir_in(parent)?;
        Ok(Self {
            dir,
            destination: destination.to_path_buf(),
        })
    }

    pub fn path(&self) -> PathBuf {
        self.dir.path().join("artifact")
    }

    pub fn commit(self) -> Result<()> {
        validate_destination(&self.destination)?;
        std::fs::rename(self.path(), &self.destination)?;
        Ok(())
    }
}

/// Derive cross-compiler prefix from a Rust target triple.
/// e.g. "x86_64-unknown-linux-musl" → "x86_64-linux-musl"
fn cross_prefix(target: &str) -> String {
    // Remove "unknown-" segment if present
    target.replace("unknown-", "")
}

/// Append space-separated flags as individual arguments to a Command.
fn add_flags(cmd: &mut Command, flags: &str) {
    for flag in flags.split_whitespace() {
        cmd.arg(flag);
    }
}

/// Compile, strip, and chmod the generated C file.
/// Matches make() in shc.c:1300-1338.
/// If `target` is provided, uses a cross-compiler derived from the target triple.
pub fn make(file: &str, outfile: Option<&str>, verbose: bool, target: Option<&str>) -> Result<()> {
    let (cc, strip_cmd, extra_cflags) = if let Some(t) = target {
        let prefix = cross_prefix(t);
        let cc = std::env::var("CC").unwrap_or_else(|_| format!("{}-gcc", prefix));
        let strip = std::env::var("STRIP").unwrap_or_else(|_| format!("{}-strip", prefix));
        let extra = if t.contains("musl") {
            "-static".to_string()
        } else {
            String::new()
        };
        (cc, strip, extra)
    } else {
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
        let strip = std::env::var("STRIP").unwrap_or_else(|_| "strip".to_string());
        (cc, strip, String::new())
    };

    let cflags = std::env::var("CFLAGS").unwrap_or_default();
    let ldflags = std::env::var("LDFLAGS").unwrap_or_default();

    let out = match outfile {
        Some(o) => o.to_string(),
        None => format!("{}.x", file),
    };

    let c_file = format!("{}.x.c", file);
    // Recheck after the C source has been created, including on filesystems
    // where two differently spelled paths can refer to the same new file.
    ensure_distinct_paths(Path::new(&c_file), Path::new(&out))?;

    let staged = StagedOutput::new(Path::new(&out))?;
    let staged_path = staged.path();

    // Build compilation command using safe argument passing (no shell interpolation)
    let mut cmd = Command::new(&cc);
    add_flags(&mut cmd, &cflags);
    add_flags(&mut cmd, &extra_cflags);
    cmd.arg(&c_file).arg("-o").arg(&staged_path);
    add_flags(&mut cmd, &ldflags);

    if verbose {
        eprintln!("rshc: {cmd:?}");
    }
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!("compilation failed");
    }

    // Strip (best-effort, don't fail the build)
    if verbose {
        eprintln!("rshc: {} {}", strip_cmd, staged_path.display());
    }
    match Command::new(&strip_cmd).arg(&staged_path).status() {
        Ok(status) if !status.success() => {
            eprintln!("rshc: strip failed (non-zero exit), continuing without stripping");
        }
        Err(e) => {
            eprintln!("rshc: strip not available ({}), continuing", e);
        }
        _ => {}
    }

    // Set permissions: ug=rwx,o=rx (0o775) using Rust API instead of shell
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if verbose {
            eprintln!("rshc: chmod 0775 {}", out);
        }
        std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o775))?;
    }

    staged.commit()?;
    Ok(())
}
