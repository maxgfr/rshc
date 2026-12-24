//! Independent, transparent data mode. It never invokes a script interpreter
//! or executes data extracted from an archive or decrypted by pqbox.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::Subcommand;

const PQBOX_OPERATIONS: &[&str] = &[
    "keygen", "seal", "open", "sign", "verify", "hash", "info", "selftest",
];

fn is_pqbox_operation(operation: &OsStr) -> bool {
    PQBOX_OPERATIONS
        .iter()
        .any(|name| operation == OsStr::new(name))
}

pub fn is_operation(operation: &OsStr) -> bool {
    operation == OsStr::new("pack") || is_pqbox_operation(operation)
}

#[derive(Debug, Subcommand)]
pub enum Mode {
    /// Recommended: post-quantum operations on ordinary files, without execution.
    #[command(
        after_help = "Default mode: `rshc <operation>` (or `rshc data <operation>`).\n\nCryptography delegated to pqbox (default suite: pqbox-max):\n  keygen, seal, open, sign, verify, hash, info, selftest\n  Use seal/open for encrypted data; pack creates an UNENCRYPTED archive.\n\nRun `rshc <operation> --help` for pqbox's own options.\nData mode never executes file contents. Install pqbox-cli separately.\n\nHistorical compiler (compatibility only): `rshc legacy --help`."
    )]
    Data {
        #[command(subcommand)]
        command: DataCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum DataCommand {
    /// Package regular files in a readable, non-executable TAR archive.
    Pack {
        /// Destination TAR archive (must not already exist).
        #[arg(short, long, value_name = "ARCHIVE")]
        output: PathBuf,
        /// Files to archive; names must be unique, directories are not accepted.
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,
    },
    /// Forward only explicit data operations to pqbox, without a shell.
    #[command(external_subcommand)]
    Pqbox(Vec<OsString>),
}

pub fn run(mode: Mode) -> Result<i32> {
    match mode {
        Mode::Data { command } => match command {
            DataCommand::Pack { output, files } => {
                pack(&output, &files)?;
                Ok(0)
            }
            DataCommand::Pqbox(args) => run_pqbox(&args),
        },
    }
}

fn pack(output: &Path, files: &[PathBuf]) -> Result<()> {
    // Path::file_name normalizes away trailing separators, but a destination
    // ending in one cannot name the regular file we are about to create.
    let raw = output.as_os_str().as_encoded_bytes();
    if output.file_name().is_none()
        || raw
            .last()
            .is_some_and(|&c| std::path::is_separator(char::from(c)))
        || raw.ends_with(b"/.")
        || (cfg!(windows) && raw.ends_with(b"\\."))
    {
        bail!("invalid archive destination: {}", output.display());
    }
    // Avoid reading and syncing an entire archive for an occupied name. The
    // final persist_noclobber still handles a destination created later.
    match fs::symlink_metadata(output) {
        Ok(_) => bail!("archive output already exists: {}", output.display()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot inspect {}", output.display())),
    }
    // Match the archive's flat filename namespace before creating anything.
    let mut names = HashSet::with_capacity(files.len());
    for path in files {
        let name = path.file_name().context("invalid input filename")?;
        if !names.insert(name) {
            bail!("duplicate archive filename: {}", name.to_string_lossy());
        }
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        if !metadata.is_file() {
            bail!("archive input is not a regular file: {}", path.display());
        }
    }

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("cannot stage archive in {}", parent.display()))?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, staged.as_file_mut());
        let mut archive = tar::Builder::new(&mut writer);
        for path in files {
            let mut options = OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW);
            }
            let file = options
                .open(path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                bail!("archive input is not a regular file: {}", path.display());
            }
            let size = metadata.len();
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(size);
            header.set_mode(0o600);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            let name = path.file_name().context("invalid input filename")?;
            let mut reader = file.take(size);
            archive
                .append_data(&mut header, name, &mut reader)
                .with_context(|| format!("cannot pack {}", path.display()))?;
            if reader.limit() != 0 || reader.get_ref().metadata()?.len() != size {
                bail!("file changed while packing: {}", path.display());
            }
        }
        archive.finish().context("cannot finish TAR archive")?;
        drop(archive);
        writer.flush().context("cannot flush TAR archive")?;
    }
    staged
        .as_file()
        .sync_all()
        .context("cannot sync TAR archive")?;
    staged
        .persist_noclobber(output)
        .with_context(|| format!("cannot create new archive {}", output.display()))?;
    Ok(())
}

fn run_pqbox(args: &[OsString]) -> Result<i32> {
    let operation = args.first().context("missing data operation")?;
    if !is_pqbox_operation(operation) {
        bail!(
            "unknown data operation: {} (see rshc data --help)",
            operation.to_string_lossy()
        );
    }
    let program = std::env::var_os("PQBOX_BIN").unwrap_or_else(|| OsString::from("pqbox"));
    let status = Command::new(&program)
        .args(args)
        .status()
        .with_context(|| {
            "cannot start pqbox; install pqbox-cli or set PQBOX_BIN to its executable"
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        Ok(status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1))
    }
    #[cfg(not(unix))]
    Ok(status.code().unwrap_or(1))
}
