//! A mistake in the configuration must stop the tool and say what to fix.
#![cfg(target_os = "linux")]

use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::Command,
};

/// The exit code, then everything printed.
fn render(directory: &Path) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_port-guard"))
        .arg("--config")
        .args([directory.as_os_str(), "render".as_ref()])
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    let code = output.status.code().unwrap();
    (code, String::from_utf8(text).unwrap())
}

fn write(directory: &Path, name: &str, text: &str) {
    let path = directory.join(name);
    fs::write(&path, text).unwrap();
    fs::set_permissions(path, PermissionsExt::from_mode(0o644)).unwrap();
}

/// Adds the line that every file starts with.
fn configure(directory: &Path, name: &str, text: &str) {
    let text = format!("schema = \"port-guard-config-v1\"\n{text}");
    write(directory, name, &text);
}

#[test]
fn explains_each_mistake() {
    let web = "[service.web]\nports = [\"80/tcp\"]\n";
    let allow = |entry: &str| format!("{web}[[allow]]\nservice = \"web\"\n{entry}");
    for (mistake, config, expected) in [
        (
            "no protocol",
            "[service.web]\nports = [\"80\"]".into(),
            "config.toml, line 3: not a port; write 443/tcp",
        ),
        (
            "port zero",
            "[service.web]\nports = [\"0/tcp\"]".into(),
            "not a port",
        ),
        (
            "port too big",
            "[service.web]\nports = [\"65536/tcp\"]".into(),
            "not a port",
        ),
        (
            "backwards range",
            "[service.web]\nports = [\"90-80/tcp\"]".into(),
            "not a port",
        ),
        (
            "no ports",
            "[service.web]\nports = []".into(),
            "lists no ports",
        ),
        (
            "misspelled key",
            "[service.web]\nport = [\"80/tcp\"]".into(),
            "unknown field",
        ),
        (
            "bad service name",
            "[service.\"a b\"]\nports = [\"80/tcp\"]".into(),
            "service name",
        ),
        (
            "unknown service",
            "[[allow]]\nservice = \"web\"\nfrom = \"10.0.0.1\"".into(),
            "no file defines",
        ),
        (
            "allow without a source",
            allow(""),
            "needs from, interface or both",
        ),
        (
            "device written as a network",
            allow("from = \"10.1.2.3/24\""),
            "10.1.2.0/24",
        ),
        (
            "allowing everyone",
            allow("from = \"0.0.0.0/0\""),
            "/1 to /32",
        ),
        (
            "allowing everyone over IPv6",
            allow("from = \"::/0\""),
            "/1 to /128",
        ),
        (
            "rules hidden in a name",
            allow("interface = \"a\\\" accept #\""),
            "interface name",
        ),
        (
            "IPv4 written as IPv6",
            allow("from = \"::ffff:10.1.2.3\""),
            "write 10.1.2.3 instead",
        ),
        (
            "an address label, not an interface",
            allow("interface = \"eth0:1\""),
            "interface name",
        ),
        ("no services", String::new(), "defines no services"),
        (
            "one port in two services",
            format!("{web}[service.other]\nports = [\"79-81/tcp\"]"),
            "overlap",
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        configure(directory.path(), "config.toml", &config);
        let (code, output) = render(directory.path());
        assert_eq!(code, 2, "{mistake} was accepted:\n{output}");
        assert!(
            output.contains(expected),
            "{mistake} is explained badly:\n{output}"
        );
    }
}

/// Messages can end up in the system journal, and a secret can get pasted anywhere.
#[test]
fn never_repeats_raw_text() {
    for config in [
        "hunter2",
        "hunter2 = 1",
        "[hunter2]",
        "[service.web]\nhunter2 = 1",
        "[service.web]\nports = \"hunter2\"",
        "[service.web]\nports = [\"hunter2\"]",
        "[service.web]\nports = [\"80/hunter2\"]",
        "[service.\"hunter2!\"]\nports = [\"80/tcp\"]",
        "[[allow]]\nservice = \"hunter2!\"",
        "[[allow]]\nservice = \"web\"\nfrom = \"hunter2\"",
        "[[allow]]\nservice = \"web\"\nfrom = \"10.0.0.0/hunter2\"",
        "[[allow]]\nservice = \"web\"\ninterface = \"hunter2!\"",
    ] {
        let directory = tempfile::tempdir().unwrap();
        configure(directory.path(), "config.toml", config);
        let (code, output) = render(directory.path());
        assert!(
            code == 2 && output.contains("config.toml, line "),
            "{config}: {output}"
        );
        assert!(!output.contains("hunter2"), "{config}: {output}");
    }
}

#[test]
fn combines_shared_and_local_files() {
    let directory = tempfile::tempdir().unwrap();
    configure(
        directory.path(),
        "10-shared.toml",
        "[service.web]\nports = [\"80/tcp\", \"80/udp\"]",
    );
    configure(
        directory.path(),
        "20-local.toml",
        "[[allow]]\nservice = \"web\"\nfrom = \"fd00:1::/64\"\ninterface = \"usb0\"",
    );
    write(directory.path(), "notes.txt", "not configuration");
    let (code, output) = render(directory.path());
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("iifname \"usb0\" ip6 saddr fd00:1::/64 return"),
        "{output}"
    );

    configure(
        directory.path(),
        "30-again.toml",
        "[service.web]\nports = [\"81/tcp\"]",
    );
    let (code, output) = render(directory.path());
    assert!(
        code == 2 && output.contains("already defines web"),
        "{output}"
    );
}

#[test]
fn refuses_files_that_others_can_change() {
    let directory = tempfile::tempdir().unwrap();
    configure(
        directory.path(),
        "config.toml",
        "[service.web]\nports = [\"80/tcp\"]",
    );
    let file = directory.path().join("config.toml");
    for (path, sound) in [(file.as_path(), 0o600), (directory.path(), 0o700)] {
        fs::set_permissions(path, PermissionsExt::from_mode(0o777)).unwrap();
        let (code, output) = render(directory.path());
        assert!(
            code == 4 && output.contains("other users can change"),
            "{output}"
        );
        fs::set_permissions(path, PermissionsExt::from_mode(sound)).unwrap();
    }
    assert_eq!(render(directory.path()).0, 0);
}

/// Without it, an older version could misread a file written for a newer one.
#[test]
fn refuses_files_in_an_unknown_format() {
    let directory = tempfile::tempdir().unwrap();
    let web = "[service.web]\nports = [\"80/tcp\"]";
    for config in [web, &format!("schema = \"port-guard-config-v2\"\n{web}")] {
        write(directory.path(), "config.toml", config);
        let (code, output) = render(directory.path());
        assert!(
            code == 2 && output.contains("port-guard-config-v1"),
            "{output}"
        );
    }
}

#[test]
fn refuses_what_is_not_a_plain_file_or_directory() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.toml");
    fs::create_dir(&config).unwrap();
    let (code, output) = render(directory.path());
    assert!(
        code == 2 && output.contains("not a regular file"),
        "{output}"
    );
    fs::remove_dir(&config).unwrap();

    // Reading a pipe would wait forever.
    let made = Command::new("mkfifo").arg(&config).status().unwrap();
    assert!(made.success());
    let (code, output) = render(directory.path());
    assert!(
        code == 2 && output.contains("not a regular file"),
        "{output}"
    );
    fs::remove_file(&config).unwrap();

    // A link can be fine today and point somewhere else tomorrow.
    configure(
        directory.path(),
        "elsewhere",
        "[service.web]\nports = [\"80/tcp\"]",
    );
    symlink(directory.path().join("elsewhere"), &config).unwrap();
    let (code, output) = render(directory.path());
    assert!(
        code == 2 && output.contains("links are not followed"),
        "{output}"
    );

    let other = tempfile::tempdir().unwrap();
    let link = other.path().join("link");
    symlink(directory.path(), &link).unwrap();
    let (code, output) = render(&link);
    assert!(
        code == 2 && output.contains("links are not followed"),
        "{output}"
    );
}

/// Treating a mistyped path as an empty configuration would drop all protection.
#[test]
fn refuses_a_missing_directory() {
    let (code, output) = render(Path::new("/nonexistent/port-guard.d"));
    assert!(code == 2 && output.contains("cannot read"), "{output}");
}

/// The starter file explains itself in comments. Switching its settings on the way it
/// says to must give a working configuration, and leaving them off must not.
#[test]
fn starter_configuration_works_once_filled_in() {
    let directory = tempfile::tempdir().unwrap();
    let starter = include_str!("../assets/starter.toml");
    write(directory.path(), "port-guard.toml", starter);
    let (code, output) = render(directory.path());
    assert!(
        code == 2 && output.contains("defines no services"),
        "{output}"
    );

    let filled_in: String = starter
        .lines()
        .map(|line| line.strip_prefix("# ").unwrap_or(line))
        .filter(|line| line.starts_with('[') || line.contains(" = "))
        .flat_map(|line| [line, "\n"])
        .collect();
    write(directory.path(), "port-guard.toml", &filled_in);
    let (code, output) = render(directory.path());
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("ip saddr 192.168.1.0/24 return"),
        "{output}"
    );
}
