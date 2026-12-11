from pathlib import Path
import json
import subprocess
import sys
import tempfile

candidate = Path(sys.argv[1]).resolve(strict=True)

MARKER = "Synthetic fixture provider line"
def run(root):
    lock = root / "desired.json"
    lock.write_text(json.dumps({"version":3,"dismissed":{},"skills":{"tracked":{
        "source":"fixture/skills", "sourceType":"github", "sourceUrl":"https://example.invalid/fixture/skills",
        "skillPath":"skills/tracked/SKILL.md", "skillFolderHash":"a"*64}}}))
    before_lock = lock.read_bytes()
    provider = root / "list-or-print"
    provider.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$1\" >> \"$TMPDIR/provider-calls\"\n"
        "case \"$1\" in\n"
        "  list) [ \"$*\" = 'list -g --json' ] || exit 76; exec /bin/cat \"$TMPDIR/inventory.json\" ;;\n"
        f"  add) printf '%s\\n' '{MARKER}'; [ \"${{REFUSE_FIXTURE_ADD:-0}}\" = 0 ] || exit 77 ;;\n"
        "  *) exit 76 ;;\n"
        "esac\n")
    provider.chmod(0o700)
    workdir = root / "only-fixture-cwd"
    workdir.mkdir()
    cases = [
        ("restore", "sync", ["--verbose", "--json"], ["list", "add"], 0, "restore", True),
        ("link", "repair", ["--adopt-policy", "off", "--verbose", "--json"], ["list", "add"], 0, "link", True),
        ("adopt", "adopt", ["--source", "fixture/skills", "--skill", "tracked", "--verbose", "--json"], ["add"], 0, "adopt", True),
        ("quiet_json", "sync", ["--quiet", "--verbose", "--json"], ["list", "add"], 0, "restore", False),
        ("quiet_human", "sync", ["--quiet", "--verbose"], ["list", "add"], 0, "restore", False),
        ("dry_run", "sync", ["--dry-run", "--verbose", "--json"], ["list"], 0, None, False),
        ("default_json", "sync", ["--json"], ["list", "add"], 0, "restore", False),
        ("human_verbose", "sync", ["--verbose"], ["list", "add"], 0, "restore", True),
        ("failed", "sync", ["--verbose", "--json"], ["list", "add"], 1, None, False),
    ]
    for label, cmd, args, calls, returncode, plan, show in cases:
        home = root / label
        home.mkdir(mode=0o700)
        skill = home / ".agents/skills/tracked"
        if label == "link":
            skill.mkdir(parents=True)
            (skill / "SKILL.md").write_text("synthetic fixture")
        (home / "inventory.json").write_text(json.dumps([{"name":"tracked","path":str(skill),"agents":[]}] if label == "link" else []))
        env = {"HOME":str(home), "PATH":"/nonexistent", "TMPDIR":str(home), "NO_COLOR":"1",
               "XDG_CONFIG_HOME":str(home/".config"), "REFUSE_FIXTURE_ADD": "1" if label == "failed" else "0"}
        result = subprocess.run([candidate, cmd, "--global", "--global-lock-file", lock,
                                 "--command-timeout", "3", "--skills-cmd", provider, *args],
                                cwd=workdir, env=env, encoding="utf-8", capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=10)
        assert result.returncode == returncode, (label, result.returncode, result.stdout, result.stderr)
        assert (home / "provider-calls").read_text().splitlines() == calls
        if "--json" in args:
            before, stderr = result.stdout, result.stderr
            assert MARKER not in before, (label, before)
            assert stderr.splitlines().count(MARKER) == int(show), (label, stderr)
            payload = json.loads(before)
            assert [r["reason"] for r in payload["applied"]] == ([] if plan is None else [plan]), payload
        else:
            assert (MARKER in result.stdout) == show
            assert MARKER not in result.stderr
            if "--quiet" in args:
                assert not result.stdout and not result.stderr
        assert sorted(p.name for p in home.iterdir()) == sorted(["provider-calls", "inventory.json"] + ([".agents"] if label == "link" else []))
        print(f"{label}: exit {returncode}, {calls}, provider line on",
              "stdout" if MARKER in result.stdout else "stderr" if MARKER in result.stderr else "neither stream")
    assert not list(workdir.iterdir()) and before_lock == lock.read_bytes()

with tempfile.TemporaryDirectory(prefix="nf-skills-sync-progress-") as t:
    run(Path(t))
