//! End-to-end terminal checks: consume the application's actual screen and OSC 52
//! writes in an isolated PTY. No output from this fixture reaches a real clipboard.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use regex::Regex;
use serde_json::Value;
use std::path::Path;
use unicode_width::UnicodeWidthStr;
use vt100::{Color, Parser, Screen};

const NAME: &str =
    "weekly updates for every engineering workstation including graphics and build tools";
const ROWS: u16 = 90;
const COLS: u16 = 220;

#[derive(Default)]
struct Receiver {
    copies: Vec<String>,
    cursor_query: bool,
}

impl vt100::Callbacks for Receiver {
    fn copy_to_clipboard(&mut self, _: &mut Screen, target: &[u8], data: &[u8]) {
        assert_eq!(target, b"c");
        self.copies
            .push(String::from_utf8(STANDARD.decode(data).unwrap()).unwrap());
    }

    fn unhandled_csi(
        &mut self,
        _: &mut Screen,
        _: Option<u8>,
        _: Option<u8>,
        params: &[&[u16]],
        code: char,
    ) {
        self.cursor_query |= code == 'n' && params == [&[6][..]];
    }
}

fn command(home: &Path, bin: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_update-all"));
    cmd.env_clear()
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("TERM", "xterm-256color")
        .env("FIXTURE_ROOT", home)
        .env("PATH", bin);
    cmd
}

fn check_rows(screen: &Screen) {
    for name in ["aur/cursor-cli", "aur/opaque", "aur/same"] {
        let rows = screen
            .rows(0, COLS)
            .enumerate()
            .filter(|(_, line)| line.contains(name) && line.contains("Updated"));
        let mut found = false;
        for (r, line) in rows {
            found = true;
            check_values(screen, r as u16, &line, name);
        }
        assert!(found, "missing {name} report row:\n{}", screen.contents());
    }
}

fn check_clipped_pair_rows(screen: &Screen) {
    let regular = Regex::new(r" {2,}").unwrap();
    let boxed = Regex::new(r" *│ *").unwrap();
    let mut box_separator_columns = None;
    for (name, want_change) in [
        ("aur/alphabetic-edge", true),
        ("aur/middle-edge", true),
        ("annotated-edge", true),
        ("wide-annotation-edge", true),
        ("same-version-edge", false),
        ("pid-edge", false),
        ("annotated-pid-edge", false),
        ("placeholder-edge", false),
    ] {
        let mut formats = [false, false];
        for (row, line) in screen.rows(0, COLS).enumerate() {
            let Some((_, tail)) = line.split_once(name) else {
                continue;
            };
            if !line.contains("Updated") && !line.trim_end_matches([' ', '│']).ends_with("updated")
            {
                continue;
            }
            let is_boxed = tail.trim_start().starts_with('│');
            if is_boxed {
                let columns = line
                    .match_indices('│')
                    .map(|(byte, _)| line[..byte].width())
                    .collect::<Vec<_>>();
                if let Some(expected) = &box_separator_columns {
                    assert_eq!(&columns, expected, "misaligned box columns: {line}");
                } else {
                    box_separator_columns = Some(columns);
                }
            }
            let sep = if is_boxed { &boxed } else { &regular };
            let columns = sep
                .split(tail.trim_start_matches([' ', '│']))
                .filter(|cell| !cell.is_empty())
                .collect::<Vec<_>>();
            let idx = usize::from(columns.first().is_some_and(|cell| *cell == "update"));
            let [before, after, ..] = &columns[idx..] else {
                panic!("expected before/after in {line}");
            };
            let fg = |cell: &str| {
                let offset = cell.as_ptr() as usize - line.as_ptr() as usize;
                screen
                    .cell(row as u16, line[..offset].width() as u16)
                    .unwrap()
                    .fgcolor()
            };
            if want_change {
                assert_ne!(before, after, "distinct versions collapsed: {line}");
                assert!(
                    matches!(fg(before), Color::Idx(1 | 9)),
                    "missing before color: {line}"
                );
                assert!(
                    matches!(fg(after), Color::Idx(2 | 10)),
                    "missing after color: {line}"
                );
            } else {
                assert!(
                    !matches!(fg(before), Color::Idx(1 | 2 | 9 | 10))
                        && !matches!(fg(after), Color::Idx(1 | 2 | 9 | 10)),
                    "non-version change highlighted: {line}"
                );
            }
            formats[usize::from(is_boxed)] = true;
        }
        assert_eq!(
            formats,
            [true, true],
            "missing regular or boxed report row for {name}:\n{}",
            screen.contents()
        );
    }
}

fn check_values(screen: &Screen, row: u16, line: &str, name: &str) {
    let mut tail = line.split_once(name).unwrap().1;
    let mut value = || {
        tail = tail.trim_start_matches([' ', '│']);
        let column = line.width() - tail.width();
        let color = screen.cell(row, column as u16).unwrap().fgcolor();
        let text = tail.split_whitespace().next().unwrap();
        tail = &tail[text.len()..];
        (text, color)
    };
    let (before, old_ink) = value();
    let (after, new_ink) = value();
    if name == "aur/same" {
        assert_eq!((before, after), ("8.8.8", "8.8.8"), "{line}");
        for ink in [old_ink, new_ink] {
            assert!(!matches!(ink, Color::Idx(1 | 2 | 9 | 10)), "{line}");
        }
    } else {
        assert_ne!(before, after, "distinct versions collapsed: {line}");
        assert!(matches!(old_ink, Color::Idx(1 | 9)), "{old_ink:?}: {line}");
        assert!(matches!(new_ink, Color::Idx(2 | 10)), "{new_ink:?}: {line}");
    }
}

#[derive(Debug, PartialEq)]
enum Await {
    Dashboard,
    InitialCopy,
    Rename,
    Report,
    FinalCopy,
    Exit,
}

fn drain(master: &mut File, term: &mut Parser<Receiver>) {
    let mut buf = [0; 8192];
    while let Ok(n) = master.read(&mut buf) {
        if n == 0 {
            break;
        }
        term.process(&buf[..n]);
    }
}

fn dashboard_version_journey(check_screen: impl FnOnce(&Screen)) -> Value {
    let bin = TempDir::new().unwrap();
    let provider = bin.path().join("version-source");
    build_arch_fixture(&provider);
    let home = TempDir::new().unwrap();
    let root = home.path();
    let config = root.join("config/update-all");
    fs::create_dir_all(config.join("catalog.d/local")).unwrap();
    fs::write(
        config.join("config.toml"),
        "[install]\nauto_update=false\n[ui]\npersist_until_exit=true\nshow_global_log=true\n[updaters]\nrun_all_detected=false\n",
    )
    .unwrap();
    fs::write(
        config.join("catalog.d/local/versions.toml"),
        format!(
            r#"
[tasks."local/versions"]
label="Versions"
category="system"
os=["linux"]
detect_mode="command_available"
command={0:?}
args=[]
policy_key="tool_update"
report_parser="yay"

[tasks."local/operations"]
label="Operations"
category="system"
os=["linux"]
detect_mode="command_available"
command={0:?}
args=["operations"]
policy_key="tool_update"
result_protocol=1
"#,
            provider.to_string_lossy()
        ),
    )
    .unwrap();
    let mut cmd = command(root, bin.path());
    cmd.env("FIXTURE_OUTCOME", "report-regression").args([
        "--ui",
        "dashboard",
        "--engine-mode",
        "async",
        "--only",
        "local/versions,local/operations",
    ]);
    let (mut master, mut child) = spawn_terminal(cmd, 160, COLS, false);
    let mut term = Parser::new_with_callbacks(160, COLS, 0, Receiver::default());
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut check_screen = Some(check_screen);
    loop {
        drain(&mut master, &mut term);
        if std::mem::take(&mut term.callbacks_mut().cursor_query) {
            master.write_all(b"\x1b[1;1R").unwrap();
        }
        if let Some(status) = child.process.try_wait().unwrap() {
            assert!(
                check_screen.is_none() && status.success(),
                "{}",
                term.screen().contents()
            );
            break;
        }
        let view = term.screen().contents();
        if view.contains("close dashboard") && view.contains("Final Task Overview") {
            if let Some(check) = check_screen.take() {
                check(term.screen());
                master.write_all(b"q").unwrap();
            }
        }
        assert!(Instant::now() < deadline, "{view}");
        thread::sleep(Duration::from_millis(10));
    }
    serde_json::from_slice(&fs::read(completed_artifact(root).unwrap()).unwrap()).unwrap()
}

#[test]
fn dashboard_preserves_report_version_meaning_before_width_fitting() {
    let run = dashboard_version_journey(check_clipped_pair_rows);
    let rows = run["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|task| task["report_sections"].as_array().unwrap())
        .flat_map(|section| section["rows"].as_array().unwrap())
        .collect::<Vec<_>>();
    for (name, before, after) in [
        (
            "annotated-edge",
            "1.2.3.4.5.6.7.8-abcdef (2.0 available)",
            "1.2.3.4.5.6.7.8-abcdeg (2.0 available)",
        ),
        (
            "aur/middle-edge",
            "2.0-sameprefixshareda-tailkeptunchanged-1",
            "2.0-sameprefixsharedb-tailkeptunchanged-1",
        ),
    ] {
        let row = rows.iter().find(|row| row["name"] == name).unwrap();
        assert_eq!(row["before"], before);
        assert_eq!(row["after"], after);
    }
}

#[test]
fn dashboard_operation_results_colors_the_authoritative_before_and_after() {
    dashboard_version_journey(|screen| {
        let lines = screen.rows(0, COLS).collect::<Vec<_>>();
        let heading = lines
            .iter()
            .position(|line| {
                line.contains("Subject")
                    && line.contains("Before")
                    && line.contains("After")
                    && line.contains("Outcome")
            })
            .unwrap_or_else(|| {
                panic!("Operation Results header not found:\n{}", screen.contents())
            });
        let row = &lines[heading + 1];
        assert!(
            row.contains("Operations")
                && row.contains("Updated")
                && row.contains("1.2.3")
                && row.contains("1.2.4"),
            "{row}"
        );
        check_values(screen, heading as u16 + 1, row, "Operations");
    });
}

#[test]
fn copy_real_run_and_verify_visible_version_colors() {
    let bin = TempDir::new().unwrap();
    let provider = bin.path().join("version-source");
    build_arch_fixture(&provider);
    for mode in ["plain", "dashboard"] {
        let home = TempDir::new().unwrap();
        let root = home.path();
        let config = root.join("config/update-all");
        fs::create_dir_all(config.join("catalog.d/local")).unwrap();
        fs::write(
            config.join("config.toml"),
            r#"
[install]
auto_update=false
[ui]
persist_until_exit=true
show_global_log=true
[updaters]
run_all_detected=false
"#,
        )
        .unwrap();
        fs::write(
            config.join("catalog.d/local/versions.toml"),
            format!(
                r#"
[tasks."local/versions"]
label="Versions"
category="system"
os=["linux"]
detect_mode="command_available"
command={:?}
args=[]
policy_key="tool_update"
report_parser="yay"
"#,
                provider.to_string_lossy()
            ),
        )
        .unwrap();
        let mut cmd = command(root, bin.path());
        cmd.env("FIXTURE_OUTCOME", mode).args([
            "--ui",
            mode,
            "--engine-mode",
            "async",
            "--only",
            "local/versions",
        ]);
        let (mut master, mut child) = spawn_terminal(cmd, ROWS, COLS, false);
        let mut term = Parser::new_with_callbacks(ROWS, COLS, 0, Receiver::default());
        let mut step = Await::Dashboard;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            drain(&mut master, &mut term);
            if std::mem::take(&mut term.callbacks_mut().cursor_query) {
                master.write_all(b"\x1b[1;1R").unwrap();
            }
            if let Some(status) = child.process.try_wait().unwrap() {
                drain(&mut master, &mut term);
                assert!(status.success(), "{mode}: {}", term.screen().contents());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{mode} waiting for {step:?}: {}",
                term.screen().contents()
            );
            if mode == "dashboard" {
                let view = term.screen().contents();
                let count = term.callbacks().copies.len();
                match step {
                    Await::Dashboard
                        if root.join("ready").exists() && view.contains("copy run") =>
                    {
                        master.write_all(b"i").unwrap();
                        step = Await::InitialCopy;
                    }
                    Await::InitialCopy if count == 1 => {
                        // The default name is the UUID. A literal 'y' in the new
                        // name must stay in the editor, not trigger another copy.
                        write!(master, "r{}{NAME}\r", "\x7f".repeat(36)).unwrap();
                        step = Await::Rename;
                    }
                    Await::Rename if view.contains("run renamed to") => {
                        fs::write(root.join("release"), "").unwrap();
                        step = Await::Report;
                    }
                    Await::Report
                        if view.contains("close dashboard")
                            && view.lines().any(|line| {
                                line.contains("aur/same") && line.contains("Updated")
                            }) =>
                    {
                        check_rows(term.screen());
                        master.write_all(b"yYi").unwrap();
                        step = Await::FinalCopy;
                    }
                    Await::FinalCopy if count == 4 => {
                        master.write_all(b"q").unwrap();
                        step = Await::Exit;
                    }
                    _ => {}
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        let path = completed_artifact(root).unwrap();
        let raw = fs::read_to_string(path.with_file_name("task-local%2Fversions.log")).unwrap();
        assert!(raw.contains("private-log-canary"));
        let run: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let task = &run["tasks"][0];
        assert_eq!(task["completed_with_issues"], true);
        let section = task["report_sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["key"] == "yay_packages")
            .unwrap();
        let row = &section["rows"][0];
        assert_eq!(row["before"], "1:2026.12.10.1.878bda3-1");
        assert_eq!(row["after"], "1:2026.12.10.2.bbb5732-1");
        let copies = &term.callbacks().copies;
        if mode == "plain" {
            check_rows(term.screen());
            assert!(copies.is_empty());
            continue;
        }
        assert_eq!(step, Await::Exit);
        assert_eq!(copies.len(), 4);
        let id = run["run_id"].as_str().unwrap();
        assert_eq!(uuid::Uuid::parse_str(id).unwrap().to_string(), id);
        assert_eq!(run["display_name"], NAME);
        for text in copies {
            assert!(!text.contains("private-log-canary"));
            assert!(!text.contains(root.to_str().unwrap()));
        }
        assert!(copies[0].contains(id));
        assert_eq!(copies[1], NAME);
        assert_eq!(copies[2], id);
        assert!(copies[3].contains(NAME) && copies[3].contains(id));
        let inspect = ["runs", "inspect", "--by", "uuid", id];
        assert!(copies[3].contains(&format!("update-all {}", inspect.join(" "))));
        let output = command(root, bin.path())
            .args(inspect)
            .arg("--json")
            .output()
            .unwrap();
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["runs"][0]["run_id"], id);
    }
}
