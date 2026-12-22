//! Runs the real binary against real nftables and iptables rules, then sends real
//! packets. Everything happens in throwaway network namespaces, so it needs no root
//! and can't touch this machine's firewall.
//!
//! It re-runs itself inside those namespaces, so it can't use the usual test harness.

use dev_tools_installation::InstallationLock;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    env, fs,
    io::Read,
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{exit, Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CONFIG: &str = r#"
[service.remote-display]
ports = ["47990/tcp", "48010/udp"]
[[allow]]
service = "remote-display"
from = "10.1.2.3"
interface = "headset0"

[service.several]
ports = ["7000-7002/tcp", "7100/tcp"]
[[allow]]
service = "several"
from = "10.1.2.3"
[[allow]]
service = "several"
from = "10.9.9.2"

[service.published]
ports = ["8081/tcp", "8081/udp"]
[[allow]]
service = "published"
from = "10.9.9.0/24"

[service.private]
ports = ["9000/tcp", "9001-9002/tcp", "9001-9002/udp"]

[service.adapter]
ports = ["9100/tcp"]
[[allow]]
service = "adapter"
interface = "usb0"
"#;

const WAIT: Duration = Duration::from_millis(500);

/// Otherwise the kernel drops an address that arrives on the wrong link by itself, and
/// that case would pass without the guard.
const ACCEPT_ANY_ROUTE: &str =
    "sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0";

/// What a probe exits with when nothing came back. Different from any code that a probe
/// or nsenter ends with when it breaks, which must not count as blocked.
const BLOCKED: i32 = 42;

pub fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["inside"] => scenario(),
        ["probe", protocol, source, target] => report(probe(protocol, source, target)),
        ["probe-split", source, target] => report(probe_split(source, target)),
        ["serve", ref ports @ ..] => {
            ports.iter().for_each(|port| serve(port.parse().unwrap()));
            loop {
                thread::park();
            }
        }
        _ => enter_sandbox(),
    }
}

fn report(got_through: bool) {
    exit(if got_through { 0 } else { BLOCKED });
}

fn enter_sandbox() {
    let works = |command: &[&str]| {
        let output = Command::new(command[0]).args(&command[1..]).output();
        output.is_ok_and(|output| output.status.success())
    };
    let ready = works(&["unshare", "-Urn", "nft", "list", "tables"])
        && works(&["unshare", "-Urn", "iptables", "-S"])
        && works(&["nsenter", "--version"])
        && works(&["sysctl", "--version"])
        && works(&["ip", "-V"]);
    if !ready {
        println!("sandbox: SKIPPED. Needs unprivileged namespaces, ip, nsenter, sysctl, nft and iptables.");
        exit(i32::from(
            env::var_os("PORT_GUARD_REQUIRE_SANDBOX").is_some(),
        ));
    }
    let status = Command::new("unshare")
        .arg("-Urn")
        .arg(env::current_exe().unwrap())
        .arg("inside")
        .status()
        .unwrap();
    exit(status.code().unwrap_or(1));
}

/// Ends with the test, even when an assertion fails. A child left running would keep
/// the test's output open and hang whatever reads it.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Another machine's network, reached only through links to this one.
struct Remote(Process);

impl Remote {
    fn new() -> Self {
        let child = Command::new("unshare")
            .args(["-n", "sleep", "300"])
            .spawn()
            .unwrap();
        let namespace = |process: &str| fs::read_link(format!("/proc/{process}/ns/net")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while namespace(&child.id().to_string()) == namespace("self") {
            assert!(
                Instant::now() < deadline,
                "the remote namespace never started"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let remote = Self(Process(child));
        remote.run("ip link set lo up");
        remote.run(ACCEPT_ANY_ROUTE);
        remote
    }

    fn id(&self) -> String {
        self.0 .0.id().to_string()
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new("nsenter");
        command.args(["-t", &self.id(), "-n"]).arg(program);
        command
    }

    fn run(&self, line: &str) {
        let (program, args) = line.split_once(' ').unwrap();
        let status = self
            .command(Path::new(program))
            .args(args.split(' '))
            .status();
        assert!(status.unwrap().success(), "{line}");
    }

    fn link(&self, name: &str, here: &[&str], there: &[&str]) {
        run(&format!(
            "ip link add {name} type veth peer name r{name} netns {}",
            self.id()
        ));
        for address in here {
            run(&format!(
                "ip address add {address} dev {name}{}",
                nodad(address)
            ));
        }
        for address in there {
            self.run(&format!(
                "ip address add {address} dev r{name}{}",
                nodad(address)
            ));
        }
        run(&format!("ip link set {name} up"));
        self.run(&format!("ip link set r{name} up"));
    }

    /// Re-runs this test program inside the remote namespace.
    fn helper(&self, args: &[&str]) -> Command {
        let mut command = self.command(&env::current_exe().unwrap());
        command.args(args);
        command
    }

    fn reaches(&self, protocol: &str, source: &str, target: &str) -> bool {
        self.got_through(&["probe", protocol, source, target])
    }

    fn got_through(&self, probe: &[&str]) -> bool {
        match self.helper(probe).status().unwrap().code() {
            Some(0) => true,
            Some(BLOCKED) => false,
            other => panic!("{probe:?} did not run properly: {other:?}"),
        }
    }
}

/// IPv6 addresses are otherwise unusable for a second while the kernel checks them.
fn nodad(address: &str) -> &str {
    if address.contains(':') {
        " nodad"
    } else {
        ""
    }
}

fn run(line: &str) {
    let mut words = line.split(' ');
    let status = Command::new(words.next().unwrap()).args(words).status();
    assert!(status.unwrap().success(), "{line}");
}

fn probe(protocol: &str, source: &str, target: &str) -> bool {
    let source: SocketAddr = source
        .parse()
        .unwrap_or_else(|_| SocketAddr::new(source.parse().unwrap(), 0));
    let target: SocketAddr = target.parse().unwrap();
    if protocol == "udp" {
        let socket = UdpSocket::bind(source).unwrap();
        socket.set_broadcast(true).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        return socket.send_to(b"?", target).is_ok() && socket.recv(&mut [0; 8]).is_ok();
    }
    let mut socket = Socket::new(Domain::for_address(target), Type::STREAM, None).unwrap();
    socket.bind(&source.into()).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    // Waiting for the greeting shows that data gets back too, not just the handshake.
    socket.connect_timeout(&target.into(), WAIT).is_ok()
        && socket.read(&mut [0; 1]).is_ok_and(|length| length == 1)
}

/// Sends one UDP request as two IPv6 fragments, with its port only in the second.
fn probe_split(source: &str, target: &str) -> bool {
    const FRAGMENT: u8 = 44;
    const OPTIONS: u8 = 60;
    const UDP: u8 = 17;
    let source: Ipv6Addr = source.parse().unwrap();
    let target: SocketAddr = target.parse().unwrap();
    let IpAddr::V6(destination) = target.ip() else {
        panic!("needs an IPv6 target");
    };
    let answers = UdpSocket::bind((source, 0)).unwrap();
    answers.set_read_timeout(Some(WAIT)).unwrap();

    let mut request = Vec::new();
    request.extend(answers.local_addr().unwrap().port().to_be_bytes());
    request.extend(target.port().to_be_bytes());
    request.extend([0, 10, 0, 0, b'h', b'i']); // Length, room for the checksum, data.
    let pseudo_header = [
        &source.octets()[..],
        &destination.octets(),
        &[0, 0, 0, 10, 0, 0, 0, UDP],
    ];
    let sum = [&pseudo_header.concat()[..], &request]
        .concat()
        .chunks(2)
        .fold(0, |sum, pair| {
            sum + u32::from(u16::from_be_bytes([pair[0], pair[1]]))
        });
    let sum = (sum & 0xffff) + (sum >> 16);
    request[6..8].copy_from_slice(&(!((sum + (sum >> 16)) as u16)).to_be_bytes());

    let raw = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::from(255))).unwrap();
    let to = SockAddr::from(SocketAddr::new(target.ip(), 0));
    // An empty options header, naming the header that follows it.
    let options = |next: u8| vec![next, 0, 1, 4, 0, 0, 0, 0];
    for (offset_and_more, body) in [(1, options(OPTIONS)), (8, [options(UDP), request].concat())] {
        let mut packet = vec![0x60, 0, 0, 0, 0, 8 + body.len() as u8, FRAGMENT, 64];
        packet.extend(source.octets());
        packet.extend(destination.octets());
        packet.extend([OPTIONS, 0, 0, offset_and_more, 1, 2, 3, 4]);
        packet.extend(body);
        raw.send_to(&packet, &to).unwrap();
    }
    answers.recv(&mut [0; 8]).is_ok()
}

/// Greets on TCP and echoes on UDP.
fn serve(port: u16) {
    let listener = TcpListener::bind(("::", port)).unwrap();
    thread::spawn(move || {
        for mut connection in listener.incoming().flatten() {
            let _ = std::io::Write::write_all(&mut connection, b"!");
        }
    });
    let socket = UdpSocket::bind(("::", port)).unwrap();
    thread::spawn(move || {
        let mut buffer = [0; 8];
        while let Ok((length, sender)) = socket.recv_from(&mut buffer) {
            let _ = socket.send_to(&buffer[..length], sender);
        }
    });
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

/// For commands that may fail, because what they work on may not be there.
fn nft(args: &[&str]) -> bool {
    let mut command = Command::new("nft");
    let status = command.args(args).stderr(Stdio::null()).status();
    status.unwrap().success()
}

struct Guard {
    config: PathBuf,
    state: PathBuf,
}

impl Guard {
    fn configure(&self, text: &str) {
        let text = format!("schema = \"port-guard-config-v1\"\n{text}");
        fs::write(&self.config, text).unwrap();
        set_mode(&self.config, 0o644);
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_port-guard"));
        command.arg("--config").arg(self.config.parent().unwrap());
        command.arg("--state").arg(&self.state).args(args);
        command
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let output = self.command(args).output().unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(text).unwrap())
    }

    fn succeeds(&self, args: &[&str]) -> String {
        let (code, output) = self.run(args);
        assert_eq!(code, Some(0), "{args:?} failed: {output}");
        output
    }

    fn fails(&self, args: &[&str], code: i32, reason: &str) {
        let (actual, output) = self.run(args);
        assert_eq!(actual, Some(code), "{args:?} ended wrong: {output}");
        assert!(
            output.contains(reason),
            "{args:?} gave the wrong reason: {output}"
        );
    }
}

/// Device, protocol, source, target, then whether it gets through without the guard
/// and with it. The first answer proves that "blocked" is the guard's doing.
const CASES: &[(&str, &str, &str, &str, bool, bool)] = &[
    (
        "approved device",
        "tcp",
        "10.1.2.3",
        "10.1.2.1:47990",
        true,
        true,
    ),
    (
        "approved device",
        "udp",
        "10.1.2.3",
        "10.1.2.1:48010",
        true,
        true,
    ),
    (
        "first of two approved",
        "tcp",
        "10.1.2.3",
        "10.1.2.1:7002",
        true,
        true,
    ),
    (
        "second of two approved",
        "tcp",
        "10.9.9.2",
        "10.9.9.1:7100",
        true,
        true,
    ),
    // UFW alone already stops this one.
    (
        "another device on the link",
        "tcp",
        "10.1.2.4",
        "10.1.2.1:47990",
        false,
        false,
    ),
    (
        "approved address, wrong link",
        "tcp",
        "10.1.2.3",
        "10.9.9.1:47990",
        true,
        false,
    ),
    (
        "old broad allowance",
        "tcp",
        "10.9.9.2",
        "10.9.9.1:47990",
        true,
        false,
    ),
    (
        "service with no allow",
        "tcp",
        "10.9.9.2",
        "10.9.9.1:9000",
        true,
        false,
    ),
    (
        "tailnet",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:47990",
        true,
        false,
    ),
    (
        "tailnet",
        "udp",
        "100.64.0.2",
        "100.64.0.1:48010",
        true,
        false,
    ),
    (
        "tailnet over IPv6",
        "tcp",
        "fd7a::2",
        "[fd7a::1]:47990",
        true,
        false,
    ),
    (
        "start of a range",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:7000",
        true,
        false,
    ),
    (
        "middle of a range",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:7001",
        true,
        false,
    ),
    (
        "end of a range",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:7002",
        true,
        false,
    ),
    (
        "second entry in ports",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:7100",
        true,
        false,
    ),
    (
        "redirected port",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:9999",
        true,
        false,
    ),
    (
        "redirected port",
        "udp",
        "100.64.0.2",
        "100.64.0.1:9999",
        true,
        false,
    ),
    (
        "broadcast",
        "udp",
        "100.64.0.2",
        "100.64.0.255:48010",
        true,
        false,
    ),
    (
        "broadcast from the approved device",
        "udp",
        "10.1.2.3",
        "10.1.2.255:48010",
        true,
        true,
    ),
    (
        "redirected port, IPv6",
        "tcp",
        "fd7a::2",
        "[fd7a::1]:9999",
        true,
        false,
    ),
    (
        "published port, approved",
        "tcp",
        "10.9.9.2",
        "10.9.9.1:8081",
        true,
        true,
    ),
    (
        "published port",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:8081",
        true,
        false,
    ),
    (
        "published port",
        "udp",
        "100.64.0.2",
        "100.64.0.1:8081",
        true,
        false,
    ),
    (
        "published port, IPv6",
        "tcp",
        "fd7a::2",
        "[fd7a::1]:8081",
        true,
        false,
    ),
    (
        "unguarded port",
        "tcp",
        "100.64.0.2",
        "100.64.0.1:8080",
        true,
        true,
    ),
    (
        "same number on another machine",
        "tcp",
        "100.64.0.2",
        "172.17.0.2:9000",
        true,
        true,
    ),
];

fn scenario() {
    // This rewrites the firewall, so it must never run on a real network. A fresh
    // namespace has nothing but its own loopback.
    let links = Command::new("ip")
        .args(["-o", "link"])
        .output()
        .unwrap()
        .stdout;
    let links = String::from_utf8(links).unwrap();
    assert!(
        links.lines().count() == 1 && links.contains(": lo:"),
        "not inside a fresh network namespace"
    );
    run("ip link set lo up");
    run(ACCEPT_ANY_ROUTE);
    run("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1");
    let remote = Remote::new();
    remote.link(
        "headset0",
        &["10.1.2.1/24"],
        &["10.1.2.3/24", "10.1.2.4/24"],
    );
    remote.link("lan0", &["10.9.9.1/24"], &["10.9.9.2/24"]);
    remote.link(
        "tailscale0",
        &["100.64.0.1/24", "fd7a::1/64"],
        &["100.64.0.2/24", "fd7a::2/64"],
    );
    let _elsewhere = Process(remote.helper(&["serve", "5000"]).spawn().unwrap());
    // Nothing here listens on 9001 or 9002, so outgoing connections are free to use them.
    for port in [47990, 48010, 7000, 7001, 7002, 7100, 8080, 9000, 9100] {
        serve(port);
    }

    // A container whose port 80 is published on 8081, the way Docker does it.
    let container = Remote::new();
    container.link(
        "docker0",
        &["172.17.0.1/16", "fd17::1/64"],
        &["172.17.0.2/16", "fd17::2/64"],
    );
    container.run("ip route add default via 172.17.0.1");
    container.run("ip -6 route add default via fd17::1");
    remote.run("ip route add 172.17.0.0/16 via 100.64.0.1");
    let _web = Process(container.helper(&["serve", "80", "9000"]).spawn().unwrap());
    for (tables, address) in [("iptables", "172.17.0.2"), ("ip6tables", "[fd17::2]")] {
        for protocol in ["tcp", "udp"] {
            run(&format!("{tables} -t nat -A PREROUTING -p {protocol} --dport 8081 -m addrtype --dst-type LOCAL -j DNAT --to-destination {address}:80"));
        }
        for (protocol, port) in [("tcp", 47990), ("udp", 48010)] {
            run(&format!("{tables} -t nat -A PREROUTING -p {protocol} --dport 9999 -j REDIRECT --to-ports {port}"));
        }
    }

    // UFW's shape: deny by default, one approved device, one old broad allowance.
    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -P INPUT DROP"));
        run(&format!("{tables} -N ufw-user-input"));
        run(&format!("{tables} -A INPUT -i lo -j ACCEPT"));
        run(&format!(
            "{tables} -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        ));
        run(&format!("{tables} -A INPUT -j ufw-user-input"));
    }
    run("ip6tables -I INPUT -p ipv6-icmp -j ACCEPT");
    run("iptables -A ufw-user-input -i headset0 -s 10.1.2.3 -j ACCEPT");
    run("iptables -A ufw-user-input -i lan0 -j ACCEPT");
    // Tailscale's shape: its own rule goes first and accepts the whole tailnet.
    let tailscale_starts = || {
        for tables in ["iptables", "ip6tables"] {
            run(&format!("{tables} -I INPUT 1 -i tailscale0 -j ACCEPT"));
        }
    };
    tailscale_starts();

    let directory = tempfile::tempdir().unwrap();
    let guard = Guard {
        config: directory.path().join("guard.toml"),
        state: directory.path().join("state"),
    };
    guard.configure(CONFIG);

    let check_all = |stage: &str, guarded: bool| {
        thread::scope(|scope| {
            for &(device, protocol, source, target, without, with) in CASES {
                let remote = &remote;
                scope.spawn(move || {
                    let expected = if guarded { with } else { without };
                    let reached = remote.reaches(protocol, source, target);
                    assert_eq!(reached, expected, "{stage}: {device} ({protocol} {target})");
                });
            }
        });
        for target in ["127.0.0.1:47990", "127.0.0.1:9000", "[::1]:47990"] {
            let source = if target.starts_with('[') {
                "::1"
            } else {
                "127.0.0.1"
            };
            assert!(
                probe("tcp", source, target),
                "{stage}: this machine to {target}"
            );
        }
        println!("sandbox: {stage}: {} cases ok", CASES.len() + 3);
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    // The container's links need a moment, and IPv6 takes longer than IPv4.
    for (source, target) in [("10.9.9.2", "10.9.9.1:8081"), ("fd7a::2", "[fd7a::1]:8081")] {
        while !remote.reaches("tcp", source, target) {
            assert!(
                Instant::now() < deadline,
                "the published container never answered on {target}"
            );
        }
    }
    check_all("no guard", false);
    guard.fails(&["doctor"], 1, "not loaded");
    assert!(!guard.state.exists(), "doctor changed something");
    for protocol in ["tcp", "udp"] {
        assert!(
            probe(protocol, "100.64.0.1:9001", "100.64.0.2:5000"),
            "outgoing {protocol}"
        );
    }
    guard.fails(&["verify"], 1, "not loaded");

    guard.fails(
        &["apply", "47990/tcp", "443/tcp"],
        2,
        "does not guard 443/tcp",
    );
    guard.fails(&["verify"], 1, "not loaded");
    guard.succeeds(&["apply", "47990/tcp", "48010/udp"]);
    guard.succeeds(&["verify", "7000-7002/tcp"]);
    guard.fails(
        &["verify", "7000-7003/tcp"],
        2,
        "does not guard 7000-7003/tcp",
    );
    guard.fails(&["verify", "47990/udp"], 2, "does not guard 47990/udp");
    check_all("guard loaded", true);
    let report = guard.succeeds(&["doctor", "--json"]);
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["healthy"], true, "{report}");
    assert_eq!(report["services"][3], "remote-display", "{report}");
    // An outgoing connection may use a guarded port as its own. Its answers must arrive.
    for protocol in ["tcp", "udp"] {
        assert!(
            probe(protocol, "100.64.0.1:9002", "100.64.0.2:5000"),
            "outgoing {protocol}"
        );
    }

    tailscale_starts();
    check_all("another tool added a rule first", true);

    // A reader that stops early, such as head, must not make it crash.
    let mut status = guard.command(&["status"]);
    status.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut status = status.spawn().unwrap();
    drop(status.stdout.take());
    let ended = status.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&ended.stderr).contains("panicked"));

    let before = guard.succeeds(&["status"]);
    let counted = before
        .split("\n\n")
        .find(|section| section.starts_with("remote-display"));
    assert!(
        !counted.unwrap().contains("blocked: 0 "),
        "nothing was counted: {before}"
    );
    guard.succeeds(&["apply"]);
    assert_eq!(
        guard.succeeds(&["status"]),
        before,
        "apply reset the counts"
    );

    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -F INPUT"));
        run(&format!("{tables} -P INPUT ACCEPT"));
    }
    check_all("main firewall wiped", true);

    // An adapter that is plugged in after loading still gets its access.
    remote.link("usb0", &["10.5.5.1/24"], &["10.5.5.2/24"]);
    assert!(
        remote.reaches("tcp", "10.5.5.2", "10.5.5.1:9100"),
        "late adapter"
    );
    assert!(
        !remote.reaches("tcp", "10.9.9.2", "10.9.9.1:9100"),
        "its port on another link"
    );

    // Moving the approval to another device cuts off the old one, even mid-conversation.
    let talks = |device: &str| remote.reaches("udp", &format!("{device}:40000"), "10.1.2.1:48010");
    assert!(talks("10.1.2.3") && !talks("10.1.2.4"));
    guard.configure(&CONFIG.replace("10.1.2.3", "10.1.2.4"));
    guard.fails(&["verify"], 1, "configuration changed");
    guard.succeeds(&["apply"]);
    assert!(
        !talks("10.1.2.3"),
        "a device kept its access after losing approval"
    );
    assert!(talks("10.1.2.4"), "a newly approved device was not let in");
    guard.configure(CONFIG);
    guard.succeeds(&["apply"]);

    let exposed = || remote.reaches("tcp", "100.64.0.2", "100.64.0.1:47990");
    run("nft insert rule inet port_guard service_remote_display accept");
    assert!(
        exposed(),
        "the tampering had no effect, so this case tests nothing"
    );
    let tampering = "Something changed the guard's rules";
    guard.fails(&["verify"], 4, tampering);
    let repaired = guard.succeeds(&["apply"]);
    assert!(repaired.contains(tampering), "kept quiet: {repaired}");
    check_all("repaired after tampering", true);

    // Services that start together each load and check the guard at the same time.
    for _ in 0..5 {
        run("nft delete table inet port_guard");
        guard.fails(&["verify"], 1, "not loaded");
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    guard.succeeds(&["apply"]);
                    guard.succeeds(&["verify"]);
                });
            }
        });
    }

    // Another tool may wipe the guard at any moment, even between loading and checking.
    // One wipe must not make apply fail, and verify must never vouch for an open port.
    for round in 0..20 {
        nft(&["delete", "table", "inet", "port_guard"]);
        let wipe = if round % 2 == 0 { "flush" } else { "delete" };
        let deadline = Instant::now() + Duration::from_secs(5);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !nft(&[wipe, "table", "inet", "port_guard"]) && Instant::now() < deadline {}
            });
            guard.succeeds(&["apply"]);
        });
        let (vouched_for, _) = guard.run(&["verify"]);
        assert!(
            vouched_for != Some(0) || !exposed(),
            "verify vouched for an open port"
        );
    }
    guard.succeeds(&["apply"]);

    // A record that can't be relied on must not get in the way. Applying replaces it.
    let record = guard.state.join("loaded.json");
    let from_another_version = || {
        let text = fs::read_to_string(&record).unwrap();
        fs::write(&record, text.replace("loaded-v1", "loaded-v2")).unwrap();
    };
    let damages: [&dyn Fn(); 4] = [
        &|| fs::write(&record, "").unwrap(),
        &|| set_mode(&record, 0o644),
        &|| fs::hard_link(&record, guard.state.join("copy")).unwrap(),
        &from_another_version,
    ];
    for damage in damages {
        damage();
        guard.fails(&["verify"], 1, "no usable record");
        guard.configure("");
        guard.fails(&["apply"], 2, "no usable record to check them against");
        guard.configure(CONFIG);
        guard.succeeds(&["apply"]);
        guard.succeeds(&["verify"]);
    }

    // Whatever is wrong with the state directory, the guard must load and then complain,
    // even if the configuration has a mistake as well. Without the lock it writes nothing.
    let lock = guard.state.join("lock");
    let changed = CONFIG.replace("10.1.2.3", "10.1.2.4");
    let recorded = fs::read(&record).unwrap();
    for (path, broken, sound) in [(&guard.state, 0o777, 0o700), (&lock, 0o644, 0o600)] {
        set_mode(path, broken);
        for config in [changed.as_str(), ""] {
            guard.configure(config);
            run("nft delete table inet port_guard");
            guard.fails(&["apply"], 4, "cannot use");
            assert!(!exposed(), "unusable state left the port open");
            assert!(
                fs::read(&record).unwrap() == recorded,
                "wrote without the lock"
            );
        }
        set_mode(path, sound);
    }
    guard.configure(CONFIG);
    // Early in startup the disk can still be read-only. Nor can anything be written here.
    let read_only = Guard {
        config: guard.config.clone(),
        state: "/proc/port-guard".into(),
    };
    run("nft delete table inet port_guard");
    read_only.fails(&["apply"], 1, "Now guarding");
    assert!(!exposed(), "a read-only disk left the port open");
    run("nft delete table inet port_guard");
    guard.succeeds(&["apply"]);

    // Managing the same guard with a different record would leave one of them wrong.
    let other = Guard {
        config: guard.config.clone(),
        state: directory.path().join("other-state"),
    };
    for command in ["apply", "verify", "remove"] {
        other.fails(&[command], 4, "keeps its record in");
    }
    assert!(!exposed(), "a second state directory removed the guard");

    // An apply that has to wait must use the configuration as it is once its turn comes.
    let turn = InstallationLock::acquire(&guard.state.join("lock")).unwrap();
    let mut waiting = guard.command(&["apply"]).spawn().unwrap();
    thread::sleep(WAIT);
    assert!(
        waiting.try_wait().unwrap().is_none(),
        "apply did not wait for its turn"
    );
    guard.configure(&CONFIG.replace("10.1.2.3", "10.1.2.4"));
    drop(turn);
    assert!(waiting.wait().unwrap().success());
    guard.succeeds(&["verify"]);
    guard.configure(CONFIG);
    guard.succeeds(&["apply"]);

    // Mistakes never leave a port open: not on a reload, and not after a restart, when
    // the kernel starts out with no rules at all.
    for (mistake, reason) in [
        (
            "[service.remote-display]\nports = [\"47990\"]",
            "not a port",
        ),
        ("", "defines no services"),
    ] {
        guard.configure(mistake);
        guard.fails(&["apply"], 2, reason);
        guard.fails(&["apply"], 2, "still active");
        assert!(!exposed(), "a mistake dropped the loaded guard");
        // Emptied, but still there. It must not pass for active.
        run("nft flush table inet port_guard");
        assert!(exposed());
        guard.fails(&["apply"], 2, "Loaded the last rules that worked");
        assert!(!exposed(), "a mistake hid that the rules were gone");
        run("nft delete table inet port_guard");
        assert!(exposed());
        guard.fails(&["apply"], 2, "Loaded the last rules that worked");
        assert!(!exposed(), "a mistake left the port open after a restart");
    }
    guard.configure(CONFIG);
    guard.succeeds(&["apply"]);

    // With no other IPv6 rules, nothing else makes the kernel reassemble split packets.
    // Legacy iptables keeps its rules elsewhere, so there may be nothing to delete.
    nft(&["delete", "table", "ip6", "nat"]);
    nft(&["delete", "table", "ip6", "filter"]);
    let split = || remote.got_through(&["probe-split", "fd7a::2", "[fd7a::1]:48010"]);
    assert!(!split(), "a split packet got through");

    guard.succeeds(&["remove"]);
    assert!(exposed(), "remove left the guard in place");
    if !split() {
        println!("sandbox: this kernel drops split packets by itself, so that case proves nothing");
    }
    // After removal a mistake must not bring the old rules back.
    guard.configure("");
    guard.fails(&["apply"], 2, "Nothing is guarded");
    assert!(exposed());
    // Nor may a damaged record keep the guard from being removed.
    guard.configure(CONFIG);
    guard.succeeds(&["apply"]);
    fs::write(&record, "").unwrap();
    guard.succeeds(&["remove"]);
    assert!(exposed(), "remove left the guard in place");

    // Somebody else's table, even though one of its rules has the guard's own comment.
    let state = guard.state.display();
    let theirs = format!(
        r#"add table inet port_guard; add chain inet port_guard theirs;
        add rule inet port_guard theirs counter comment "managed by port-guard, state in {state}""#
    );
    assert!(Command::new("nft").arg(theirs).status().unwrap().success());
    guard.fails(&["apply"], 4, "did not create it");
    guard.fails(&["remove"], 4, "did not create it");

    // The real root is a stranger in here, unless the real root is running this.
    if fs::metadata("/etc").unwrap().uid() != 0 {
        let foreign = Guard {
            config: "/etc/guard.toml".into(),
            state: guard.state.clone(),
        };
        foreign.fails(&["render"], 4, "must belong to root");
    }
    println!("sandbox: all stages passed");
}
