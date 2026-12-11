//! The cache stays bounded whatever else is running. See ADR 0146.
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use dev_cache::adapter::Adapter;
use dev_cache::config::{Config, GcConfig};
use dev_cache::gc::{self, GcOverrides, GcReport};
use dev_cache::lease::RootLease;
use dev_cache::resources::{self, NativeTool};
use dev_cache::root::RootHandle;

const KIB: u64 = 1024;

struct Fixture {
    _temp: tempfile::TempDir,
    root: RootHandle,
    policy: GcConfig,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = RootHandle::initialize(&temp.path().join("root")).unwrap();
        let mut policy = Config::default().gc;
        policy.min_free_bytes = Some(0);
        policy.target_free_bytes = Some(0);
        Self {
            _temp: temp,
            root,
            policy,
        }
    }

    /// One finished Cargo workspace of `kib` KiB, last used `age_hours` ago.
    fn build(&self, name: &str, kib: u64, age_hours: u64) -> (String, PathBuf) {
        let path = self.root.shared().join("cargo/intermediate").join(name);
        let value = path.join("{workspace-path-hash}");
        let ids = resources::register_routed(
            &self.root,
            Adapter::Cargo,
            &HashMap::from([(
                "CARGO_BUILD_BUILD_DIR".to_owned(),
                value.to_string_lossy().into_owned(),
            )]),
            &NativeTool::default(),
            &BTreeSet::new(),
        )
        .unwrap();
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("object"), vec![1; (kib * KIB) as usize]).unwrap();
        let record = self
            .root
            .control()
            .join("resources")
            .join(format!("{}.json", ids[0]));
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        let used = json["last_started_unix"].as_u64().unwrap() - age_hours * 3_600;
        json["last_started_unix"] = used.into();
        json["last_completed_unix"] = used.into();
        fs::write(&record, serde_json::to_vec(&json).unwrap()).unwrap();
        (ids[0].clone(), path)
    }

    fn collect(&self) -> GcReport {
        gc::collect(&self.root, &self.policy, 120, &GcOverrides::default(), true).unwrap()
    }
}

#[test]
fn unset_limits_are_shares_of_the_volume() {
    let gib = 1_u64 << 30;
    let limits = |policy: &GcConfig, volume: u64| {
        let limits = policy.limits(volume * gib);
        [
            limits.size,
            limits.min_free,
            limits.target_free,
            limits.critical_free,
        ]
        .map(|bytes| bytes / gib)
    };
    let policy = Config::default().gc;
    // Size limit, minimum, target and critical free space, in whole GiB.
    assert_eq!(limits(&policy, 100), [25, 10, 20, 10]);
    assert_eq!(limits(&policy, 240), [60, 24, 48, 10]);
    assert_eq!(limits(&policy, 3_000), [64, 50, 100, 10]);
    assert_eq!(limits(&policy, 20), [5, 2, 4, 2]);
    let configured = GcConfig {
        max_bytes: Some(7 * gib),
        min_free_bytes: Some(30 * gib),
        ..policy
    };
    assert_eq!(limits(&configured, 100), [7, 30, 30, 10]);
}

#[test]
fn a_new_configuration_holds_only_choices_and_old_written_defaults_are_not_choices() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.toml");
    let mut config = Config {
        root: Some(temp.path().join("root")),
        ..Config::default()
    };
    config.write_atomic(&path).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    assert_eq!(
        written
            .lines()
            .map(|line| line.split(" =").next().unwrap())
            .collect::<Vec<_>>(),
        ["enabled", "root", "version"]
    );
    assert_eq!(Config::parse(&written).unwrap(), config);

    config.gc.max_bytes = Some(5);
    config.write_atomic(&path).unwrap();
    assert_eq!(
        Config::parse(&fs::read_to_string(&path).unwrap()).unwrap(),
        config
    );

    let older = |gc: &str| {
        Config::parse(&format!("version = 2\nenabled = false\n[gc]\n{gc}"))
            .unwrap()
            .gc
    };
    let written_by_0_1_14 = "min_free_bytes = 53687091200\ntarget_free_bytes = 107374182400\nstale_after_days = 120\npressure_min_age_hours = 24\norphan_grace_days = 7\ntemp_grace_hours = 24\n";
    assert_eq!(older(written_by_0_1_14), Config::default().gc);
    let chosen = older("min_free_bytes = 8589934592\ntarget_free_bytes = 17179869184\n");
    assert_eq!(chosen.min_free_bytes, Some(8 << 30));
    assert_eq!(chosen.target_free_bytes, Some(16 << 30));
}

#[test]
fn an_outgrown_cache_loses_its_oldest_idle_entries_and_keeps_those_in_use() {
    let mut fixture = Fixture::new();
    // 400 KiB of payload against 300 KiB, trimmed to a tenth below the limit.
    // Records take a few KiB, so two of the three idle entries must go.
    let (active_id, active) = fixture.build("active", 100, 40);
    let (_, oldest) = fixture.build("oldest", 100, 30);
    let (_, older) = fixture.build("older", 100, 20);
    let (_, newest) = fixture.build("newest", 100, 10);
    fixture.policy.max_bytes = Some(300 * KIB);
    let _running = RootLease::shared(&fixture.root, "long-running")
        .unwrap()
        .into_active(&[active_id])
        .unwrap();

    let report = fixture.collect();
    assert!(report.complete);
    assert_eq!(report.size_limit_bytes, 300 * KIB);
    assert_eq!(report.in_use_bytes, 100 * KIB);
    assert!(active.join("object").is_file());
    assert!(!oldest.exists());
    assert!(!older.exists());
    assert!(newest.join("object").is_file());
}

#[test]
fn a_size_limit_spares_recent_entries_and_a_nearly_full_volume_does_not() {
    let mut fixture = Fixture::new();
    let (_, recent) = fixture.build("recent", 100, 0);
    fixture.policy.max_bytes = Some(1);
    let report = fixture.collect();
    assert!(recent.exists());
    assert_eq!(report.size_limit_shortfall_bytes, 100 * KIB - 1);

    // This volume may or may not be nearly full, so check the rule on
    // whichever side of it the volume is.
    let volume = fs2::total_space(&fixture.root.root).unwrap();
    let free = fs2::available_space(&fixture.root.root).unwrap();
    fixture.policy.max_bytes = Some(u64::MAX);
    fixture.policy.min_free_bytes = Some(u64::MAX);
    fixture.policy.target_free_bytes = Some(u64::MAX);
    let critical = fixture.policy.limits(volume).critical_free;
    fixture.collect();
    assert_eq!(recent.exists(), free >= critical);
}

#[test]
fn many_small_leftovers_do_not_keep_a_pass_from_the_large_entries() {
    let mut fixture = Fixture::new();
    for index in 0..40 {
        fixture.build(&format!("tiny-{index}"), 0, 24 * 200);
    }
    let (_, large) = fixture.build("large", 500, 10);
    fixture.policy.max_bytes = Some(200 * KIB);
    let report = fixture.collect();
    assert!(report.complete);
    assert_eq!(report.actions.len(), 41);
    assert!(!large.exists());
}

#[test]
fn leftovers_of_a_write_cut_short_do_not_stop_collection() {
    let mut fixture = Fixture::new();
    let (_, idle) = fixture.build("idle", 10, 10);
    fixture.policy.max_bytes = Some(1);
    let empty = fixture.root.control().join("leases/17339-aa.tmp-17339");
    let old = fixture.root.control().join("leases/19331-bb.tmp-19331");
    fs::write(&empty, b"").unwrap();
    fs::write(&old, b"").unwrap();
    fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7_200))
        .unwrap();
    assert!(gc::collect(
        &fixture.root,
        &fixture.policy,
        120,
        &GcOverrides::default(),
        false
    )
    .is_ok());
    assert!(fixture.collect().complete);
    assert!(!idle.exists());
    assert!(empty.exists(), "a write this recent may still be running");
    assert!(!old.exists());
}

#[test]
fn a_record_left_by_a_killed_command_does_not_protect_its_entry_forever() {
    let mut fixture = Fixture::new();
    let (id, idle) = fixture.build("idle", 10, 10);
    fixture.policy.max_bytes = Some(1);
    let directory = fixture.root.control().join("leases");
    // This process is alive, as a reused process ID would be, but nothing holds
    // the entry's lock, which the kernel releases with its owner.
    fs::write(
        directory.join("1-killed.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "pid": std::process::id(), "started_unix": 1,
            "operation": "intercept:cargo", "resource_ids": [id], "entry_locks": true
        }))
        .unwrap(),
    )
    .unwrap();
    fixture.collect();
    assert!(!idle.exists());
    assert_eq!(fs::read_dir(directory).unwrap().count(), 0);

    // A release before entry locks holds none, so its record still decides.
    let (id, held) = fixture.build("held-by-older-release", 10, 10);
    let directory = fixture.root.control().join("leases");
    fs::write(
        directory.join("1-older.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "pid": std::process::id(), "started_unix": 1,
            "operation": "intercept:cargo", "resource_ids": [id]
        }))
        .unwrap(),
    )
    .unwrap();
    fixture.collect();
    assert!(held.exists());
}

#[test]
fn commands_starting_during_collections_always_find_their_entry() {
    let mut fixture = Fixture::new();
    fixture.policy.max_bytes = Some(0);
    fixture.policy.pressure_min_age_hours = 0;
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let collector = scope.spawn(|| {
            let mut removed = 0;
            while !done.load(Ordering::Relaxed) {
                let report = fixture.collect();
                assert!(report.failures.is_empty(), "{:?}", report.failures);
                removed += report.actions.len();
            }
            removed
        });
        let commands = (0..4)
            .map(|worker| {
                let fixture = &fixture;
                scope.spawn(move || {
                    for _ in 0..60 {
                        // The order every routed command uses: hold, create, use.
                        let name = format!("worker-{}", worker % 2);
                        let path = fixture.root.shared().join("cargo/intermediate").join(name);
                        let values = HashMap::from([(
                            "CARGO_BUILD_BUILD_DIR".to_owned(),
                            path.join("{workspace-path-hash}")
                                .to_string_lossy()
                                .into_owned(),
                        )]);
                        let ids = resources::routed_ids(&fixture.root, &values).unwrap();
                        let active = RootLease::shared(&fixture.root, "worker")
                            .unwrap()
                            .into_active(&ids)
                            .unwrap();
                        fs::create_dir_all(&path).unwrap();
                        let object = path.join(format!("object-{worker}"));
                        fs::write(&object, b"built").unwrap();
                        resources::register_routed(
                            &fixture.root,
                            Adapter::Cargo,
                            &values,
                            &NativeTool::default(),
                            &BTreeSet::new(),
                        )
                        .unwrap();
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        assert_eq!(fs::read(&object).unwrap(), b"built");
                        drop(active);
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                })
            })
            .collect::<Vec<_>>();
        let failed = commands
            .into_iter()
            .map(|command| command.join().is_err())
            .collect::<Vec<_>>();
        done.store(true, Ordering::Relaxed);
        let removed = collector.join().unwrap();
        assert!(!failed.contains(&true));
        assert!(removed > 0, "the collections never met the commands");
    });
}

#[test]
fn package_caches_are_deleted_whole_without_running_the_recorded_launcher() {
    let mut fixture = Fixture::new();
    let npm = fixture.root.shared().join("npm");
    let ran = fixture.root.root.join("launcher-ran");
    let launcher = fixture.root.root.join("npx");
    fs::write(&launcher, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ids = resources::register_routed(
        &fixture.root,
        Adapter::Npm,
        &HashMap::from([(
            "npm_config_cache".to_owned(),
            npm.to_string_lossy().into_owned(),
        )]),
        &NativeTool {
            program: Some(launcher),
            ..NativeTool::default()
        },
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(ids.len(), 1);
    resources::complete(&fixture.root, &ids).unwrap();
    // `npm cache clean` never removes `_npx`.
    fs::create_dir_all(npm.join("_npx/abc")).unwrap();
    fs::write(npm.join("_npx/abc/tool"), vec![1; 4096]).unwrap();
    fixture.policy.max_bytes = Some(1);
    fixture.policy.pressure_min_age_hours = 0;
    let report = fixture.collect();
    assert!(report.failures.is_empty());
    assert!(!npm.exists());
    assert!(!ran.exists());
}

#[cfg(unix)]
#[test]
fn an_sccache_cache_is_deleted_unless_its_server_refuses_to_stop() {
    use std::os::unix::fs::PermissionsExt;

    let mut fixture = Fixture::new();
    fixture.policy.max_bytes = Some(1);
    fixture.policy.pressure_min_age_hours = 0;
    let cache = fixture.root.shared().join("sccache");
    // Like sccache, it exits with 2 when there is no server to stop.
    let sccache = fixture.root.root.join("sccache");
    fs::write(&sccache, "#!/bin/sh\nexit 2\n").unwrap();
    fs::set_permissions(&sccache, fs::Permissions::from_mode(0o755)).unwrap();
    let register = |name: &str, address: String| {
        let ids = resources::register_routed(
            &fixture.root,
            Adapter::Sccache,
            &HashMap::from([(
                "SCCACHE_DIR".to_owned(),
                cache.to_string_lossy().into_owned(),
            )]),
            &NativeTool {
                program: Some(sccache.clone()),
                environment: [(name.to_owned(), address)].into(),
                ..NativeTool::default()
            },
            &BTreeSet::new(),
        )
        .unwrap();
        resources::complete(&fixture.root, &ids).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("object"), vec![1; 4096]).unwrap();
    };

    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port().to_string();
    register("SCCACHE_SERVER_PORT", port.clone());
    assert_eq!(fixture.collect().failures.len(), 1);
    assert!(cache.join("object").exists());
    drop(server);
    assert!(fixture.collect().failures.is_empty());
    assert!(!cache.exists());

    let socket = fixture.root.root.join("server.sock");
    let server = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    register("SCCACHE_SERVER_UDS", socket.to_string_lossy().into_owned());
    assert_eq!(fixture.collect().failures.len(), 1);
    drop(server);
    assert!(fixture.collect().failures.is_empty());
    assert!(!cache.exists());
}

#[cfg(unix)]
#[test]
fn unreadable_directories_and_records_do_not_stop_collection() {
    use std::os::unix::fs::PermissionsExt;
    let mut fixture = Fixture::new();
    let (_, idle) = fixture.build("idle", 10, 10);
    fixture.policy.max_bytes = Some(1);
    fs::write(fixture.root.control().join("leases/5-broken.json"), b"").unwrap();
    let closed = fixture.root.shared().join("closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let report = fixture.collect();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(report.complete);
    assert!(!idle.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn a_tool_keeps_its_entry_when_only_its_wrapper_is_killed() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let mut fixture = Fixture::new();
    fixture.policy.max_bytes = Some(0);
    fixture.policy.pressure_min_age_hours = 0;
    let home = fixture.root.root.parent().unwrap().to_path_buf();
    let config = home.join("config.toml");
    fs::write(
        &config,
        format!(
            "version = 2\nenabled = true\nroot = {:?}\n[maintenance]\nautomatic = false\n",
            fixture.root.root
        ),
    )
    .unwrap();
    let mut wrapper = Command::new(env!("CARGO_BIN_EXE_dev-cache"))
        .args(["--config", config.to_str().unwrap(), "exec", "zig", "--", "sh", "-c"])
        .arg("echo built > \"$ZIG_GLOBAL_CACHE_DIR/object\"; echo $$ > pid.tmp; mv pid.tmp pid; exec sleep 60")
        .current_dir(&home)
        .env("HOME", &home)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while !home.join("pid").is_file() {
        assert!(started.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    let tool: i32 = fs::read_to_string(home.join("pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let object = fixture.root.shared().join("zig/global/object");
    wrapper.kill().unwrap();
    wrapper.wait().unwrap();
    fixture.collect();
    let kept = object.is_file();
    // SAFETY: the test started this process and nothing else has reaped it.
    unsafe { libc::kill(tool, libc::SIGKILL) };
    assert!(kept, "the running tool lost its cache");
    while object.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the entry stayed held"
        );
        fixture.collect();
        std::thread::sleep(Duration::from_millis(10));
    }
}
