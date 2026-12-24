use assert_cmd::Command;
use predicates::prelude::*;
use std::io::Read;

#[test]
fn data_mode_help_lists_operations() {
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["data", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("pack"))
        .stdout(predicate::str::contains("keygen, seal, open, sign, verify"));
}

#[test]
fn default_help_recommends_modern_mode() {
    for args in [
        &[][..],
        &["--help"][..],
        &["-h"][..],
        &["data"][..],
        &["help"][..],
    ] {
        Command::cargo_bin("rshc")
            .unwrap()
            .args(args)
            .assert()
            .success()
            .stdout(predicate::str::contains("default suite: pqbox-max"))
            .stdout(predicate::str::contains(
                "pack creates an UNENCRYPTED archive",
            ))
            .stdout(predicate::str::contains("rshc legacy --help"));
    }
}

#[test]
fn pack_help_is_local_with_or_without_the_data_prefix() {
    for args in [
        &["help", "pack"][..],
        &["data", "help", "pack"],
        &["help", "data", "pack"],
    ] {
        Command::cargo_bin("rshc")
            .unwrap()
            .env("PQBOX_BIN", "missing-pqbox")
            .args(args)
            .assert()
            .success()
            .stdout(predicate::str::contains("--output <ARCHIVE>"));
    }
}

#[cfg(unix)]
#[test]
fn delegated_operations_preserve_the_callers_locale() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("pqbox");
    std::fs::write(&stub, "#!/bin/sh\nprintf '%s' \"$LANG\"\n").unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
    for args in [&["hash"][..], &["data", "hash"], &["help", "hash"]] {
        Command::cargo_bin("rshc")
            .unwrap()
            .env("LANG", "fr_FR.UTF-8")
            .env("PQBOX_BIN", &stub)
            .args(args)
            .assert()
            .success()
            .stdout("fr_FR.UTF-8");
    }
}

#[cfg(unix)]
#[test]
fn help_routes_only_known_operations_to_pqbox() {
    for args in [
        &["help", "hash"][..],
        &["data", "help", "hash"],
        &["help", "data", "hash"],
    ] {
        Command::cargo_bin("rshc")
            .unwrap()
            .env("PQBOX_BIN", "/bin/echo")
            .args(args)
            .assert()
            .success()
            .stdout("hash --help\n");
    }
    Command::cargo_bin("rshc")
        .unwrap()
        .env("PQBOX_BIN", "/bin/echo")
        .args(["data", "help", "unknown"])
        .assert()
        .failure();
    Command::cargo_bin("rshc")
        .unwrap()
        .env("PQBOX_BIN", "/bin/echo")
        .args(["hash", "--input", "help"])
        .assert()
        .success()
        .stdout("hash --input help\n");
}

#[test]
fn explicit_legacy_help_preserves_historical_flags() {
    let direct = Command::cargo_bin("rshc")
        .unwrap()
        .args(["legacy", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--file"))
        .stdout(predicate::str::contains("--native"))
        .get_output()
        .stdout
        .clone();
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["help", "legacy"])
        .assert()
        .success()
        .stdout(direct);
}

#[test]
fn legacy_cannot_invoke_data_subcommands() {
    for operation in ["data", "seal", "pack"] {
        Command::cargo_bin("rshc")
            .unwrap()
            .args(["legacy", operation])
            .assert()
            .failure()
            .stderr(predicate::str::contains("historical options only"));
    }
}

#[test]
fn explicit_legacy_prefix_preserves_information_flags() {
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["legacy", "-A"])
        .assert()
        .success();
}

#[test]
fn data_mode_pack_is_a_readable_archive() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first document.txt");
    let second = dir.path().join("second.txt");
    let output = dir.path().join("bundle.tar");
    std::fs::write(&first, b"first document\n").unwrap();
    std::fs::write(&second, b"second document\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    Command::cargo_bin("rshc")
        .unwrap()
        .env("PQBOX_BIN", dir.path().join("nonexistent"))
        .args(["pack", "--output"])
        .arg(&output)
        .arg(&first)
        .arg(&second)
        .assert()
        .success();

    let mut archive = tar::Archive::new(std::fs::File::open(&output).unwrap());
    let mut entries = archive.entries().unwrap();
    for (name, expected) in [
        ("first document.txt", b"first document\n".as_slice()),
        ("second.txt", b"second document\n".as_slice()),
    ] {
        let mut entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.path().unwrap().as_ref(), std::path::Path::new(name));
        assert!(entry.header().entry_type().is_file());
        assert_eq!(entry.header().mode().unwrap() & 0o111, 0);
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        assert_eq!(content, expected);
    }
    assert!(entries.next().is_none());
}

#[test]
fn data_pack_rejects_directory_syntax_before_reading_inputs() {
    let dir = tempfile::tempdir().unwrap();
    for output in ["new/", "new/.", "new/.."] {
        Command::cargo_bin("rshc")
            .unwrap()
            .current_dir(dir.path())
            .args(["pack", "-o", output, "absent"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("invalid archive destination"));
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn data_pack_preserves_existing_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("document.txt");
    let output = dir.path().join("bundle.tar");
    std::fs::write(&input, b"document").unwrap();
    std::fs::write(&output, b"existing archive").unwrap();
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["data", "pack", "-o"])
        .arg(&output)
        .arg(&input)
        .assert()
        .failure();
    assert_eq!(std::fs::read(&output).unwrap(), b"existing archive");
    // Even a missing input should not be inspected for an occupied destination.
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["pack", "-o"])
        .arg(&output)
        .arg(dir.path().join("missing"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("archive output already exists"));
}

#[cfg(unix)]
#[test]
fn data_pack_preserves_dangling_output_link() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("archive");
    let target = dir.path().join("absent");
    std::os::unix::fs::symlink(&target, &output).unwrap();
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["pack", "-o"])
        .arg(&output)
        .arg(&target)
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
    assert_eq!(std::fs::read_link(output).unwrap(), target);
}

#[test]
fn data_pack_rejects_duplicate_names() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    let first = a.join("document.txt");
    let second = b.join("document.txt");
    let output = dir.path().join("bundle.tar");
    std::fs::write(&first, b"first").unwrap();
    std::fs::write(&second, b"second").unwrap();
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["data", "pack", "-o"])
        .arg(&output)
        .arg(&first)
        .arg(&second)
        .assert()
        .failure()
        .stderr(predicate::str::contains("duplicate archive filename"));
    assert!(!output.exists());
}

#[cfg(unix)]
#[test]
fn data_pack_rejects_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("document.txt");
    let alias = dir.path().join("alias.txt");
    let output = dir.path().join("bundle.tar");
    std::fs::write(&input, b"document").unwrap();
    std::os::unix::fs::symlink(&input, &alias).unwrap();
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["data", "pack", "-o"])
        .arg(&output)
        .arg(&alias)
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a regular file"));
    assert!(!output.exists());
}

#[test]
fn data_mode_rejects_unknown_operation() {
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["data", "execute", "document.txt"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown data operation"));
}

#[test]
fn data_mode_does_not_mix_legacy_options() {
    Command::cargo_bin("rshc")
        .unwrap()
        .args(["-f", "legacy.sh", "data", "selftest"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn data_mode_explains_missing_dependency() {
    let dir = tempfile::tempdir().unwrap();
    Command::cargo_bin("rshc")
        .unwrap()
        .env("PQBOX_BIN", dir.path().join("missing-pqbox"))
        .args(["data", "selftest"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("install pqbox-cli"));
}

#[cfg(unix)]
#[test]
fn data_mode_preserves_arguments_and_exit_status() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("pqbox stub");
    std::fs::write(&stub, b"#!/bin/sh\nprintf '%s\\n' \"$@\"\nexit 7\n").unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
    Command::cargo_bin("rshc")
        .unwrap()
        .env("PQBOX_BIN", &stub)
        .args(["hash", "--input", "document with spaces.txt"])
        .assert()
        .code(7)
        .stdout("hash\n--input\ndocument with spaces.txt\n");
}
