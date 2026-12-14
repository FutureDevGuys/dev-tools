//! Isolated stand-ins for Arch's package manager, scanner and unit manager.
use std::{env, fs, io::Write, path::Path, process};

fn main() {
    let root = env::var_os("FIXTURE_ROOT").unwrap();
    let root = Path::new(&root);
    let mode = env::var("FIXTURE_OUTCOME").unwrap();
    let command = env::args().next().unwrap();
    let args: Vec<_> = env::args().skip(1).collect();
    let restarted = root.join("restarted");
    match Path::new(&command).file_name().unwrap().to_str().unwrap() {
        "version-source" => {
            if args == ["operations"] {
                for (name, before, after) in [
                    (
                        "annotated-edge",
                        "1.2.3.4.5.6.7.8-abcdef (2.0 available)",
                        "1.2.3.4.5.6.7.8-abcdeg (2.0 available)",
                    ),
                    (
                        "wide-annotation-edge",
                        "1.2.3.4.5a (龍龍)",
                        "1.2.3.4.5b (龍龍)",
                    ),
                    (
                        "same-version-edge",
                        "1.0-abcdefghijklmnopqrst-1 (old source)",
                        "1.0-abcdefghijklmnopqrst-1 (new source)",
                    ),
                    ("pid-edge", "PID:41", "PID:42"),
                    (
                        "annotated-pid-edge",
                        "PID:41 (2.0 available)",
                        "PID:42 (3.0 available)",
                    ),
                    ("placeholder-edge", "-", "3.0"),
                ] {
                    println!(
                        r#"UPDATE_ALL_ITEM {{"subject":{name:?},"action":"update","outcome":"updated","before":{before:?},"after":{after:?}}}"#
                    );
                }
                println!(
                    r#"UPDATE_ALL_RESULT {{"outcome":"updated","detail":"fixture observations recorded","current":"1.2.3","latest":"1.2.4"}}"#
                );
                return;
            }
            if mode == "dashboard" {
                fs::write(root.join("ready"), "").unwrap();
                let start = std::time::Instant::now();
                while !root.join("release").exists() {
                    assert!(start.elapsed().as_secs() < 15, "no terminal input");
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            println!("1 aur/cursor-cli 1:2026.12.10.1.878bda3-1 -> 1:2026.12.10.2.bbb5732-1");
            println!("2 aur/opaque 123456789012345678901 -> 123456789012345678902");
            println!("3 aur/same 8.8.8 -> 8.8.8");
            println!(
                "4 aur/alphabetic-edge 1.0-abcdefghijklmnopqrst-1 -> 1.0-bcdefghijklmnopqrstu-1"
            );
            println!(
                "5 aur/middle-edge 2.0-sameprefixshareda-tailkeptunchanged-1 -> 2.0-sameprefixsharedb-tailkeptunchanged-1"
            );
            eprintln!("warning: private-log-canary");
        }
        "yay" => {
            fs::write(root.join("yay-ran"), "").unwrap();
            if mode == "yay-resume-holds" {
                let mut effects = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(root.join("yay-attempts"))
                    .unwrap();
                writeln!(effects, "{}", args.join(" ")).unwrap();
                if args == ["-Syu", "--noconfirm"] {
                    println!("1 extra/moving-settings 1.0-1 -> 2.0-1");
                    println!("2 extra/configured-hold 8.0-1 -> 9.0-1");
                    println!("3 extra/recovery-target-debug 10.0-1 -> 11.0-1");
                    println!("upgrading moving-settings...");
                    println!("warning: configured-hold: ignoring package upgrade (8.0-1 => 9.0-1)");
                    eprintln!("error: failed to commit transaction (conflicting files)");
                    eprintln!(
                        "recovery-target-debug: /usr/lib/debug/test-fixture-conflicting exists in filesystem (owned by another-package-debug)"
                    );
                    process::exit(1);
                }
                assert_eq!(args, ["-Syu", "--noconfirm", "--ignore", "recovery-target-debug"]);
                println!("1 extra/moving-settings 2.0-1 -> 3.0-1");
                println!("2 extra/configured-hold 8.0-1 -> 9.0-1");
                println!("3 extra/confirmed-neighbor 4.0-1 -> 5.0-1");
                println!("warning: moving-settings: ignoring package upgrade (2.0-1 => 3.0-1)");
                println!("warning: configured-hold: ignoring package upgrade (8.0-1 => 9.0-1)");
                println!("upgrading confirmed-neighbor...");
                return;
            }
            if matches!(mode.as_str(), "yay-hold-failure" | "yay-hold-success") {
                println!("1 extra/held-settings 1.0-1 -> 1.1-1");
                println!("2 extra/unconfirmed-settings 2.0-1 -> 2.1-1");
                println!("warning: held-settings: ignoring package upgrade (1.0-1 => 1.1-1)");
                if mode == "yay-hold-failure" {
                    eprintln!("error: fixture transaction stopped");
                    process::exit(1);
                }
                println!("upgrading unconfirmed-settings...");
                return;
            }
            if mode == "service-warnings" {
                for n in 1..=6 {
                    eprintln!("warning: held-{n}: ignoring package upgrade (1.0-1 => 1.1-1)");
                }
                eprintln!("==> WARNING: Skipping verification of source file PGP signatures.");
                eprintln!("==> WARNING: Using existing $srcdir/ tree");
            }
        }
        "checkservices" => {
            assert_eq!(args, ["-L", "-F", "-P", "-R"]);
            fs::write(root.join("scanning-pid"), process::id().to_string()).unwrap();
            if mode == "service-running-quit" {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
            println!(":: Services with broken maps files");
            if restarted.exists() {
                println!("Found: 0\n:: Services missing on the system bus\nFound: 0");
                return;
            }
            if mode == "service-skip" {
                println!("Found: 3\n'second.service'\n'sddm.service'\n'only-code.service'");
            } else {
                println!("Found: 2\n'second.service'\n'sddm.service'");
            }
            println!(":: Services missing on the system bus");
            println!("Found: 2\n'first.service'\n'second.service'");
            if mode == "service-bad-scan" {
                eprintln!("Failed to connect to bus");
            }
        }
        "systemctl" if args[0] == "show" => {
            let mut reads = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("inspected"))
                .unwrap();
            writeln!(reads, "{}", args.last().unwrap()).unwrap();
            assert_eq!(
                args,
                [
                    "show",
                    "--property=ActiveState,InvocationID,MainPID",
                    "--",
                    "second.service"
                ]
            );
            if mode == "service-plain" {
                process::exit(1);
            }
            let next = restarted.exists();
            if next && mode == "service-before-only" || !next && mode == "service-after-only" {
                process::exit(1);
            }
            let id = if next && mode == "service-confirmed" {
                'b'
            } else {
                'a'
            };
            println!("MainPID={}", if next { 42 } else { 41 });
            println!("ActiveState=active");
            println!("InvocationID={}", id.to_string().repeat(32));
        }
        "systemctl" => {
            let mut effects = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(restarted)
                .unwrap();
            writeln!(effects, "{}", args.join("\n")).unwrap();
            if mode == "service-failed" {
                process::exit(1);
            }
        }
        _ => panic!("unexpected command {command}"),
    }
}
