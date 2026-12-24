use anyhow::{bail, Result};
use clap::Parser;
use jiff::{civil::DateTime, tz::TimeZone};
use std::ffi::{OsStr, OsString};

/// Prefer the independent data commands without changing historical option syntax.
/// The explicit `legacy` prefix is an alias for the original parser.
pub fn route_args(mut args: Vec<OsString>) -> Result<Vec<OsString>> {
    // clap cannot resolve help for external subcommands. Normalize only complete
    // help requests, leaving every argument of a forwarded operation untouched.
    let help_operation = match args.as_slice() {
        [_, h, mode] if h == "help" && mode == "legacy" => {
            args.truncate(1);
            args.push("--help".into());
            return Ok(args);
        }
        [_, h, op] if h == "help" => Some(op),
        [_, a, b, op] if (a == "data" && b == "help") || (a == "help" && b == "data") => Some(op),
        _ => None,
    };
    if let Some(op) = help_operation.filter(|op| crate::data::is_operation(op)) {
        let op = op.clone();
        args.truncate(1);
        args.extend(["data".into(), op, "--help".into()]);
        return Ok(args);
    }
    let Some(first) = args.get(1) else {
        args.extend(["data".into(), "--help".into()]);
        return Ok(args);
    };
    if first == OsStr::new("legacy") {
        args.remove(1);
        if args
            .get(1)
            .is_some_and(|arg| arg == OsStr::new("data") || crate::data::is_operation(arg))
        {
            bail!("legacy mode accepts historical options only; use the data command separately");
        }
    } else if args.len() == 2 && matches!(first.to_str(), Some("help" | "data" | "-h" | "--help")) {
        args.truncate(1);
        args.extend(["data".into(), "--help".into()]);
    } else if crate::data::is_operation(first) {
        args.insert(1, OsString::from("data"));
    }
    Ok(args)
}

#[derive(Parser, Debug)]
#[command(
    name = "rshc",
    version,
    subcommand_negates_reqs = true,
    args_conflicts_with_subcommands = true,
    about = "Legacy shell script compiler and transparent data wrapper",
    long_about = "Historical compatibility options for rshc.\n\n\
        The compiled binary decrypts and executes the original script at runtime. \
        Without password protection this is obfuscation, not source confidentiality. \
        Built-in interpreter settings include bash, zsh, dash, ksh, fish, csh, tcsh, perl and rc.\n\n\
        The recommended default is independent data mode (`rshc --help`), which delegates cryptography to pqbox and never executes file contents.",
    after_help = "\x1b[1mExamples:\x1b[0m\n  \
        rshc legacy -f script.sh             Historical classic compilation\n  \
        rshc legacy -n -f script.sh          Historical native compilation\n  \
        rshc legacy -f script.sh -o binary   Custom output name\n  \
        rshc --help                          Recommended modern data mode"
)]
pub struct Cli {
    #[command(subcommand)]
    pub mode: Option<crate::data::Mode>,

    // -- Input / Output --
    /// Shell script file to compile
    #[arg(short = 'f', long = "file", help_heading = "Input/Output",
          required_unless_present_any = ["show_license", "show_abstract"])]
    pub file: Option<String>,

    /// Output binary path [default: <file>.x]
    #[arg(short = 'o', long = "output", help_heading = "Input/Output")]
    pub outfile: Option<String>,

    // -- Expiration --
    /// Set expiration date (format: dd/mm/yyyy)
    #[arg(
        short = 'e',
        long = "expiry",
        help_heading = "Expiration",
        value_name = "DATE"
    )]
    pub expiry: Option<String>,

    /// Message shown when the binary has expired
    #[arg(
        short = 'm',
        long = "message",
        help_heading = "Expiration",
        value_name = "TEXT",
        default_value = "Please contact your provider."
    )]
    pub mail: String,

    // -- Security --
    /// Make a redistributable binary (skip host-specific binding)
    #[arg(short = 'r', long = "relax", help_heading = "Security")]
    pub relax: bool,

    /// Make binary untraceable (anti-debugging)
    #[arg(short = 'U', long = "untraceable", help_heading = "Security")]
    pub untraceable: bool,

    /// Enable extra hardening protections
    #[arg(short = 'H', long = "hardening", help_heading = "Security")]
    pub hardening: bool,

    /// Enable setuid for root-callable programs
    #[arg(short = 'S', long = "setuid", help_heading = "Security")]
    pub setuid: bool,

    /// Require password at runtime to decrypt (native mode only)
    #[arg(
        short = 'p',
        long = "password",
        help_heading = "Security",
        conflicts_with_all = ["hardening", "busybox", "mmap2", "bind_host"],
        requires = "native"
    )]
    pub password: bool,

    // -- Compilation --
    /// Use native Rust runner instead of C compilation (no cc required)
    #[arg(short = 'n', long = "native", help_heading = "Compilation",
          conflicts_with_all = ["hardening", "busybox", "mmap2"])]
    pub native: bool,

    /// Cross-compilation target triple (e.g. x86_64-unknown-linux-musl)
    #[arg(
        short = 't',
        long = "target",
        help_heading = "Compilation",
        value_name = "TRIPLE",
        conflicts_with = "native"
    )]
    pub target: Option<String>,

    /// Compile for busybox environment
    #[arg(short = 'B', long = "busybox", help_heading = "Compilation")]
    pub busybox: bool,

    /// Use the mmap2 system call instead of mmap
    #[arg(short = '2', long = "mmap2", help_heading = "Compilation")]
    pub mmap2: bool,

    /// Add AES-256-GCM encryption on top of RC4 (native mode only)
    #[arg(long = "aes", help_heading = "Compilation", requires = "native")]
    pub aes: bool,

    /// Compress script before encryption (native mode only)
    #[arg(long = "compress", help_heading = "Compilation", requires = "native")]
    pub compress: bool,

    /// Maximum number of executions allowed (native mode only, 0 = unlimited)
    #[arg(
        long = "max-runs",
        help_heading = "Compilation",
        value_name = "N",
        default_value = "0",
        requires = "native"
    )]
    pub max_runs: u32,

    /// Pass script via stdin instead of -c argument (native mode only)
    #[arg(long = "stdin-mode", help_heading = "Compilation", requires = "native")]
    pub stdin_mode: bool,

    /// Use ChaCha20-Poly1305 encryption instead of AES-256-GCM (native mode only)
    #[arg(
        long = "chacha",
        help_heading = "Compilation",
        requires = "native",
        conflicts_with = "aes"
    )]
    pub chacha: bool,

    /// Drop network access before executing the script (Linux only, native mode)
    #[arg(long = "no-network", help_heading = "Security", requires = "native")]
    pub no_network: bool,

    /// Bind binary to this host's machine identity (native mode only, incompatible with -p)
    #[arg(
        long = "bind-host",
        help_heading = "Security",
        requires = "native",
        conflicts_with = "password"
    )]
    pub bind_host: bool,

    /// Detect and refuse execution inside virtual machines (native mode only)
    #[arg(long = "anti-vm", help_heading = "Security", requires = "native")]
    pub anti_vm: bool,

    // -- Shell options --
    /// Inline option passed to the shell interpreter (e.g. -e)
    #[arg(
        short = 'i',
        long = "inline-opt",
        help_heading = "Shell Options",
        value_name = "OPT"
    )]
    pub iopt: Option<String>,

    /// Exec command as a printf format (e.g. "exec('%s',@ARGV);")
    #[arg(
        short = 'x',
        long = "exec-cmd",
        help_heading = "Shell Options",
        value_name = "FMT"
    )]
    pub xecc: Option<String>,

    /// Last shell option before the script (e.g. --)
    #[arg(
        short = 'l',
        long = "last-opt",
        help_heading = "Shell Options",
        value_name = "OPT"
    )]
    pub lopt: Option<String>,

    // -- Debug & Info --
    /// Enable verbose compilation output
    #[arg(short = 'v', long = "verbose", help_heading = "Debug & Info")]
    pub verbose: bool,

    /// Enable debug exec calls
    #[arg(short = 'D', long = "debug-exec", help_heading = "Debug & Info")]
    pub debugexec: bool,

    /// Display license and exit
    #[arg(short = 'C', long = "license", help_heading = "Debug & Info")]
    pub show_license: bool,

    /// Display abstract and exit
    #[arg(short = 'A', long = "abstract", help_heading = "Debug & Info")]
    pub show_abstract: bool,
}

/// Parse a dd/mm/yyyy date string into a Unix timestamp string.
fn parse_expiry_str(s: &str) -> Result<String> {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() != 3 {
        bail!("rshc parse(-e {}): Not a valid value", s);
    }
    let day: i8 = parts[0]
        .parse()
        .map_err(|_| anyhow::anyhow!("rshc parse(-e {}): Not a valid value", s))?;
    let month: i8 = parts[1]
        .parse()
        .map_err(|_| anyhow::anyhow!("rshc parse(-e {}): Not a valid value", s))?;
    let year: i16 = parts[2]
        .parse()
        .map_err(|_| anyhow::anyhow!("rshc parse(-e {}): Not a valid value", s))?;
    let datetime = DateTime::new(year, month, day, 0, 0, 0, 0)
        .map_err(|_| anyhow::anyhow!("rshc parse(-e {}): Not a valid value", s))?;
    let local = TimeZone::system()
        .to_ambiguous_zoned_datetime(datetime)
        .unambiguous()
        .map_err(|_| anyhow::anyhow!("rshc parse(-e {}): ambiguous datetime", s))?;
    Ok(local.timestamp().as_second().to_string())
}

impl Cli {
    /// Parse the expiration date string into a Unix timestamp string.
    /// Matches the -e parsing in shc.c:769-787.
    pub fn parse_expiry(&self) -> Result<String> {
        match &self.expiry {
            None => Ok(String::new()),
            Some(s) => parse_expiry_str(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_expiry_valid() {
        let result = parse_expiry_str("01/06/2030").unwrap();
        let timestamp: i64 = result.parse().unwrap();
        assert!(timestamp > 0);
    }

    #[test]
    fn test_parse_expiry_invalid_format() {
        assert!(parse_expiry_str("2030-01-01").is_err());
    }

    #[test]
    fn test_parse_expiry_wrong_parts() {
        assert!(parse_expiry_str("01/2030").is_err());
    }

    #[test]
    fn test_parse_expiry_invalid_date() {
        assert!(parse_expiry_str("32/13/2030").is_err());
        assert!(parse_expiry_str("29/02/2029").is_err());
        assert!(parse_expiry_str("29/02/2032").is_ok());
    }

    #[test]
    fn test_parse_expiry_non_numeric() {
        assert!(parse_expiry_str("ab/cd/efgh").is_err());
    }
}
