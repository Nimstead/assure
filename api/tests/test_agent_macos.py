"""The agent on macOS (tasks/spec-macos.md, T1): what `sw_vers` and an app's Info.plist say, read as hostile input.

Fixtures (`fixtures/macos/runner-*`) are real output recorded on GitHub's hosted runners by `.github/workflows/macos-proof.yml`
(T0): an Apple Silicon Mac on macOS 26.7.3 and an Intel Mac on 15.8.3, with each one's Safari, Chrome, Firefox and Edge
Info.plist byte for byte (Safari's is a binary plist)."""

import importlib.util
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("nimstead_agent", Path(__file__).parents[2] / "agent" / "nimstead_agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

FIX = Path(__file__).parent / "fixtures" / "macos"
RUNNERS = {"arm64": ("26.7.3", "25G342"), "x86_64": ("15.8.3", "24H241")}


@pytest.fixture(autouse=True)
def _path_restored(monkeypatch):
    """The agent's main sets a Mac's own PATH, and these tests pretend to be a Mac: put the real one back after each."""
    monkeypatch.setenv("PATH", os.environ.get("PATH", ""))


def sw_vers(arch):
    return (FIX / f"runner-{arch}" / "sw_vers.txt").read_text(encoding="utf-8")


def runs(outputs):
    """A fake `sh` answering each argv with recorded (rc, output); anything else is a test failure."""
    calls = []

    def run(cmd, cwd=None, timeout=1800):
        calls.append(cmd)
        return outputs[tuple(cmd)]
    run.calls = calls
    return run


@pytest.mark.parametrize("arch", RUNNERS)
def test_sw_vers_from_real_macs(arch):
    version, build = RUNNERS[arch]
    assert agent.parse_sw_vers(sw_vers(arch)) == {"name": "macOS", "version": version, "build": build, "extra": None}


def test_sw_vers_with_a_security_response_applied():
    text = "ProductName:\t\tmacOS\nProductVersion:\t\t26.3.1\nProductVersionExtra:\t(a)\nBuildVersion:\t\t25D771280a\n"
    assert agent.parse_sw_vers(text) == {"name": "macOS", "version": "26.3.1", "build": "25D771280a", "extra": "(a)"}


def test_sw_vers_beta_build_is_kept_as_reported():
    text = "ProductName:\tmacOS\nProductVersion:\t27.3\nBuildVersion:\t26D5264n\n"
    assert agent.parse_sw_vers(text)["build"] == "26D5264n"


@pytest.mark.parametrize("text", ["", "garbage\n", "ProductName:\tmacOS\nBuildVersion:\t25G342\n",
                                  "ProductVersion:\t26.7.3; rm -rf /\nBuildVersion:\t25G342\n", "ProductVersion:\t\x1b[31m26\n"])
def test_sw_vers_without_a_clean_version_is_unread(text):
    assert agent.parse_sw_vers(text) is None


def test_sw_vers_drops_a_malformed_build_and_extra_but_keeps_the_version():
    text = "ProductVersion:\t15.8.3\nBuildVersion:\t24H241\x00evil\nProductVersionExtra:\t(a) and more\n"
    assert agent.parse_sw_vers(text) == {"name": "macOS", "version": "15.8.3", "build": None, "extra": None}


@pytest.mark.parametrize("arch", RUNNERS)
@pytest.mark.parametrize("app, ident", [("Safari", "com.apple.Safari"), ("Google Chrome", "com.google.Chrome"),
                                        ("Firefox", "org.mozilla.firefox"), ("Microsoft Edge", "com.microsoft.edgemac")])
def test_real_info_plists_binary_and_xml(arch, app, ident):
    pl = agent.read_plist(str(FIX / f"runner-{arch}" / "plists" / f"{app}.Info.plist"))
    assert pl["CFBundleIdentifier"] == ident
    assert agent.bundle_version(pl)


def test_plist_over_the_cap_is_refused(tmp_path):
    p = tmp_path / "Info.plist"
    p.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.0", "pad": "x" * 2000}))
    assert agent.read_plist(str(p), cap=1000) is None


def test_plist_through_a_link_is_refused(tmp_path):
    real = tmp_path / "real.plist"
    real.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.0"}))
    try:
        (tmp_path / "Info.plist").symlink_to(real)
    except OSError:
        pytest.skip("this Windows account can't make links")
    assert agent.read_plist(str(tmp_path / "Info.plist")) is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
def test_plist_that_is_a_fifo_never_blocks(tmp_path):
    os.mkfifo(tmp_path / "Info.plist")
    assert agent.read_plist(str(tmp_path / "Info.plist")) is None


@pytest.mark.parametrize("body", [b"not a plist", plistlib.dumps(["a", "list"]), b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><x/>"])
def test_plist_that_is_not_a_dict_is_unread(tmp_path, body):
    (tmp_path / "Info.plist").write_bytes(body)
    assert agent.read_plist(str(tmp_path / "Info.plist")) is None


@pytest.mark.parametrize("value, want", [("26.3", "26.3"), ("158.0.8127.108", "158.0.8127.108"), ("6.2.0 (51111)", "6.2.0 (51111)"),
                                         ("1.0\x1b[2J", None), ("", None), (17, None), ("9" * 80, None)])
def test_bundle_version_takes_only_a_clean_short_version(value, want):
    assert agent.bundle_version({"CFBundleShortVersionString": value}) == want


def collected(arch, tmp_path, sw=None, safari=True):
    version, build = RUNNERS[arch]
    plist = FIX / f"runner-{arch}" / "plists" / "Safari.Info.plist"
    paths = (str(tmp_path / "missing" / "Info.plist"), str(plist) if safari else str(tmp_path / "nope"))
    run = runs({("sw_vers",): (0, sw_vers(arch)) if sw is None else sw})
    (tmp_path / "Applications").mkdir(exist_ok=True)
    return agent.collect_macos(run=run, safari=paths, kernel="25.6.0", machine=arch,
                               apps={"roots": (str(tmp_path / "Applications"),), "users": str(tmp_path / "Users")},
                               updates={"local": str(tmp_path / "no-updates.plist")})


@pytest.mark.parametrize("arch", RUNNERS)
def test_collect_macos_on_real_output(arch, tmp_path):
    version, build = RUNNERS[arch]
    inv = collected(arch, tmp_path)
    safari = agent.bundle_version(agent.read_plist(str(FIX / f"runner-{arch}" / "plists" / "Safari.Info.plist")))
    assert inv["os_name"] == f"macOS {version} ({build})"
    assert inv["ecosystem"] == "macOS"
    assert inv["agent_version"] == agent.AGENT_VERSION
    assert inv["facts"] == {"os_id": "macos", "os_version_id": version, "os_build": build, "os_version_extra": None, "arch": arch,
                            "kernel_release": "25.6.0", "os_updates": {"tool": "macos", "local": {}}}
    assert inv["packages"] == [{"ecosystem": "Apple", "name": f"macOS {version.split('.')[0]}", "version": version},
                               {"ecosystem": "Apple", "name": "Safari", "version": safari}]
    assert inv["collection"] == {"v": 1, "sources": {"sw_vers": {"state": "ok", "count": 1}, "safari": {"state": "ok", "count": 1},
                                                     "mac_apps": {"state": "ok", "count": 0}}}
    json.dumps(inv)


def test_collect_macos_without_sw_vers_has_no_os_row_and_says_why(tmp_path):
    inv = collected("arm64", tmp_path, sw=(127, "No such file or directory"))
    assert [p["name"] for p in inv["packages"]] == ["Safari"]
    assert inv["collection"]["sources"]["sw_vers"] == {"state": "failed", "count": 0, "error": "sw_vers: exit 127"}
    assert inv["facts"]["os_version_id"] == "" and inv["facts"]["os_build"] is None
    assert "os_unmatched" in inv["facts"]


def test_collect_macos_without_safari_says_so(tmp_path):
    inv = collected("x86_64", tmp_path, safari=False)
    assert [p["name"] for p in inv["packages"]] == ["macOS 15"]
    assert inv["collection"]["sources"]["safari"] == {"state": "failed", "count": 0, "error": "Safari's Info.plist not readable"}


def test_collect_dispatches_to_macos_on_darwin(monkeypatch):
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setattr(agent, "collect_macos", lambda: "mac")
    monkeypatch.setattr(agent, "collect_linux", lambda: "linux")
    assert agent.collect() == "mac"


@pytest.mark.parametrize("step", ["with_runtime", "with_access"])
def test_linux_only_passes_are_off_on_macos(monkeypatch, step):
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setattr(agent, "safe_runtime", lambda *a: pytest.fail("read /proc on a Mac"))
    monkeypatch.setattr(agent, "safe_access", lambda *a: pytest.fail("read /proc on a Mac"))
    inv = {"facts": {}, "packages": [], "collection": {"v": 1, "sources": {}}}
    out = getattr(agent, step)(inv, {})
    line = "runtime" if step == "with_runtime" else "access"
    assert out["collection"]["sources"] == {line: {"state": "off", "count": 0, "error": "not read on macOS"}}
    assert set(out) == {"facts", "packages", "collection"}


def test_smoke_test_accepts_a_mac_without_sw_vers(tmp_path):
    inv = collected("arm64", tmp_path, sw=(1, ""))
    assert inv["facts"].get("os_unmatched")  # _smoke_test's "packages or os_unmatched" holds even then


# ---- T2: the LaunchDaemon, the interpreter it may run, uninstall, doctor ------------------------------------------------

CFG = {"server": "https://nimstead.example", "agent_key": "nma_x"}


class FakeLaunchctl:
    """launchctl as T0 recorded it: bootstrapping a label that is already loaded fails with 5, bootout of one that isn't
    loaded fails with 113 (macos-proof.yml, both runners)."""

    def __init__(self, loaded=(), fail_bootstrap=False):
        self.calls, self.loaded, self.fail_bootstrap = [], set(loaded), fail_bootstrap

    def __call__(self, cmd, cwd=None, timeout=1800):
        self.calls.append(cmd)
        if cmd[:2] == ["launchctl", "bootout"]:
            label = cmd[2].split("/", 1)[1]
            if label not in self.loaded:
                return 113, f'Boot-out failed: 113: Could not find service "{label}" in domain for system'
            self.loaded.discard(label)
            return 0, ""
        if cmd[:2] == ["launchctl", "bootstrap"]:
            label = os.path.basename(cmd[3])[:-len(".plist")]
            if self.fail_bootstrap or label in self.loaded:
                return 5, "Bootstrap failed: 5: Input/output error"
            self.loaded.add(label)
            return 0, ""
        if cmd[:2] == ["launchctl", "print"]:
            label = cmd[2].split("/", 1)[1]
            return (0, f"system/{label} = {{") if label in self.loaded else (113, "Could not find service")
        return 0, ""


@pytest.fixture
def mac(tmp_path, monkeypatch):
    cfg = tmp_path / "etc" / "agent.json"
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setattr(agent.os, "name", "posix")
    monkeypatch.setattr(agent, "config_path", lambda: str(cfg))
    monkeypatch.setattr(agent, "_root_only", lambda path: None)  # the interpreter check has its own tests below
    (tmp_path / "LaunchDaemons").mkdir()
    return tmp_path


def test_launchd_plist_reports_every_6_hours_and_at_load():
    pl = plistlib.loads(agent.launchd_plist({**CFG, "python": "/Library/Application Support/Nimstead/runtime/abc/python/bin/python3"}))
    assert pl["Label"] == "systems.nimstead.agent"
    assert pl["ProgramArguments"][:2] == ["/Library/Application Support/Nimstead/runtime/abc/python/bin/python3", "-I"]
    assert pl["ProgramArguments"][-1] == "report"
    assert pl["StartInterval"] == 21600 and pl["RunAtLoad"] is True
    assert "--insecure-http" in agent.launchd_plist({**CFG, "server": "http://localhost:8000"}).decode()


def test_launchd_plist_never_runs_remediation_on_a_mac():
    pl = plistlib.loads(agent.launchd_plist({**CFG, "allow_remediation": True}))
    assert pl["ProgramArguments"][-1] == "report"  # V1: Macs are read only, the server refuses their fixes


def test_schedule_on_a_mac_writes_the_daemon_and_loads_it(mac):
    run = FakeLaunchctl()
    msg = agent.schedule(CFG, run=run, launchd_dir=str(mac / "LaunchDaemons"))
    path = mac / "LaunchDaemons" / "systems.nimstead.agent.plist"
    assert plistlib.loads(path.read_bytes())["ProgramArguments"][0] == os.path.realpath(sys.executable)
    if sys.platform != "win32":  # the fixture sets os.name to posix
        assert path.stat().st_mode & 0o777 == 0o644
    assert ["launchctl", "bootstrap", "system", str(path)] in run.calls
    assert "every 6 hours" in msg
    assert json.loads((mac / "etc" / "agent.json").read_text())["schedule_version"] == agent.SCHEDULE_VERSION


def test_schedule_again_replaces_the_loaded_daemon(mac):
    run = FakeLaunchctl(loaded={"systems.nimstead.agent"})
    agent.schedule(CFG, run=run, launchd_dir=str(mac / "LaunchDaemons"))
    boot = [c[:2] for c in run.calls if c[0] == "launchctl"]
    assert boot.index(["launchctl", "bootout"]) < boot.index(["launchctl", "bootstrap"])
    assert run.loaded == {"systems.nimstead.agent"}


def test_schedule_from_inside_the_daemon_hands_the_reload_to_a_detached_helper(mac, monkeypatch):
    # review and audit: bootout stops the job that called it, so bootstrap never ran and the Mac stopped reporting until
    # it rebooted (a runtime update, or a new SCHEDULE_VERSION, re-schedules from inside the LaunchDaemon's own run)
    monkeypatch.setenv("XPC_SERVICE_NAME", "systems.nimstead.agent")
    spawned = []
    monkeypatch.setattr(agent.subprocess, "Popen", lambda cmd, **kw: spawned.append((cmd, kw)))
    monkeypatch.setattr(agent.os, "getpgid", lambda pid: 4242, raising=False)  # launchd makes the job a group leader
    run = FakeLaunchctl(loaded={"systems.nimstead.agent"})
    msg = agent.schedule(CFG, run=run, launchd_dir=str(mac / "LaunchDaemons"))
    assert not [c for c in run.calls if c[0] == "launchctl"]  # nothing that would stop this run
    (cmd, kw), = spawned
    script = cmd[-1]
    assert cmd[0] == "/bin/sh" and kw.get("start_new_session") is True  # outside the job's process group
    assert script.index("kill -0 4242") < script.index("launchctl bootout") < script.index("launchctl bootstrap")
    assert str(mac / "LaunchDaemons" / "systems.nimstead.agent.plist") in script
    assert (mac / "LaunchDaemons" / "systems.nimstead.agent.plist").exists() and "once this run ends" in msg


def test_schedule_failure_on_a_mac_is_loud(mac):
    with pytest.raises(agent.AgentError, match="launchctl bootstrap"):
        agent.schedule(CFG, run=FakeLaunchctl(fail_bootstrap=True), launchd_dir=str(mac / "LaunchDaemons"))


def test_schedule_refuses_an_interpreter_a_user_can_change(mac, monkeypatch):
    monkeypatch.setattr(agent, "_root_only", lambda path: f"{path} is owned by uid 501")
    with pytest.raises(agent.AgentError, match="uid 501"):
        agent.schedule({**CFG, "python": "/opt/homebrew/bin/python3"}, run=FakeLaunchctl(), launchd_dir=str(mac / "LaunchDaemons"))
    assert not list((mac / "LaunchDaemons").iterdir())


def test_schedule_refuses_an_agent_script_a_user_can_change(mac, monkeypatch):
    # review and audit: Homebrew on Intel gives a user /usr/local/lib, so a script there could be swapped and run as root
    script = os.path.realpath(agent.__file__)
    monkeypatch.setattr(agent, "_root_only", lambda path: "owned by uid 501" if path == script else None)
    with pytest.raises(agent.AgentError, match="uid 501"):
        agent.schedule(CFG, run=FakeLaunchctl(), launchd_dir=str(mac / "LaunchDaemons"))
    assert not list((mac / "LaunchDaemons").iterdir())


def test_schedule_writes_the_paths_it_checked(mac, monkeypatch):
    # audit: the check judged where a link pointed while launchd ran the link, which a user could repoint
    real = os.path.realpath
    monkeypatch.setattr(agent.os.path, "realpath", lambda p: "/opt/py/bin/python3.13" if p == "/usr/local/bin/python3" else real(p))
    checked = []
    monkeypatch.setattr(agent, "_root_only", lambda path: checked.append(path))
    agent.schedule({**CFG, "python": "/usr/local/bin/python3"}, run=FakeLaunchctl(), launchd_dir=str(mac / "LaunchDaemons"))
    args = plistlib.loads((mac / "LaunchDaemons" / "systems.nimstead.agent.plist").read_bytes())["ProgramArguments"]
    assert args[0] == "/opt/py/bin/python3.13" and args[0] in checked and args[2] in checked


class Stat:
    def __init__(self, uid=0, gid=0, mode=0o755):
        self.st_uid, self.st_gid, self.st_mode = uid, gid, mode | 0o040000


@pytest.mark.parametrize("tree, problem", [
    ({}, None),
    ({"/opt/homebrew": Stat(uid=501)}, "/opt/homebrew is owned by uid 501, not root"),
    ({"/opt/homebrew/bin/python3": Stat(mode=0o777)}, "/opt/homebrew/bin/python3 is writable by everyone"),
    ({"/opt": Stat(gid=20, mode=0o775)}, "/opt is writable by group 20"),
    ({"/opt": Stat(gid=80, mode=0o775)}, None),  # admin: the people who can sudo anyway, as /Applications ships
])
def test_root_only_walks_every_folder_up_to_the_root(tree, problem):
    def lstat(p):
        return tree.get(p, Stat())
    assert agent._root_only("/opt/homebrew/bin/python3", lstat=lstat, realpath=lambda p: p) == problem


def test_root_only_judges_where_a_link_really_points():
    seen = []
    agent._root_only("/usr/bin/python3", lstat=lambda p: seen.append(p) or Stat(), realpath=lambda p: "/Library/Developer/CommandLineTools/usr/bin/python3")
    assert seen[0] == "/Library/Developer/CommandLineTools/usr/bin/python3" and "/usr/bin/python3" not in seen


def test_uninstall_on_a_mac_unloads_and_removes_everything(mac):
    daemons, state, lib, rt = mac / "LaunchDaemons", mac / "state", mac / "lib", mac / "Nimstead" / "runtime" / "abc"
    for d in (state, lib, rt):
        d.mkdir(parents=True)
    (daemons / "systems.nimstead.agent.plist").write_bytes(agent.launchd_plist(CFG))
    (lib / "nimstead_agent.py").write_text("#")
    (lib / "nimstead_agent.py.prev").write_text("#")
    run = FakeLaunchctl(loaded={"systems.nimstead.agent"})
    removed = agent.uninstall(run=run, launchd_dir=str(daemons), state_dirs=[str(state), str(mac / "Nimstead")],
                              agent_path=str(lib / "nimstead_agent.py"))
    assert ["launchctl", "bootout", "system/systems.nimstead.agent"] in run.calls and not run.loaded
    assert not list(daemons.iterdir()) and not state.exists() and not lib.exists() and not (mac / "Nimstead").exists()
    assert str(daemons / "systems.nimstead.agent.plist") in removed


def test_uninstall_on_a_mac_defaults_include_the_runtime_folder(monkeypatch):
    monkeypatch.setattr(agent, "MACOS", True)
    assert agent.MAC_APP_SUPPORT in agent._state_dirs()


def test_doctor_on_a_mac_checks_the_daemon_is_loaded():
    lines = agent.mac_schedule_check(run=FakeLaunchctl(loaded={"systems.nimstead.agent"}))
    assert lines == "systems.nimstead.agent loaded"
    with pytest.raises(agent._DoctorFail, match="not loaded"):
        agent.mac_schedule_check(run=FakeLaunchctl())


def test_install_script_on_a_mac_uses_a_root_only_python():
    text = (Path(__file__).parents[1] / "src" / "nimstead" / "static" / "install.sh").read_text(encoding="utf-8")
    mac = text[text.index('if [ "$(uname -s)" = Darwin ]'):text.index("\nelse\n", text.index('if [ "$(uname -s)" = Darwin ]'))]
    assert "/agent/runtime/darwin-$ARCH.tar.gz" in mac and "shasum -a 256" in mac
    assert "PY=/usr/bin/python3" not in mac and " /usr/bin/python3 " not in mac  # never `command -v python3` (Homebrew's), nor the shim (xcode-select's Python)
    assert "command -v python3" not in mac
    assert 'agent() { "$PY" ' in text  # the runtime path has a space: quoted, never split


def test_install_script_checks_the_command_line_tools_python_before_running_it():
    # audit: the fallback ran /usr/bin/python3 as root (enroll, report) before schedule() refused it; the shim runs whatever
    # Python xcode-select points at, which can be a user's own Xcode.app
    text = (Path(__file__).parents[1] / "src" / "nimstead" / "static" / "install.sh").read_text(encoding="utf-8")
    mac = text[text.index('if [ "$(uname -s)" = Darwin ]'):text.index("\nelse\n", text.index('if [ "$(uname -s)" = Darwin ]'))]
    clt = "/Library/Developer/CommandLineTools/usr/bin/python3"
    assert clt in mac and "rootonly" in text
    fallback = mac[mac.index("elif"):]
    assert fallback.index("rootonly") < fallback.index('"$CLT" -c')  # checked before it runs


@pytest.mark.skipif(not shutil.which("sh") or sys.platform == "win32", reason="needs a POSIX sh with stat")
def test_install_scripts_rootonly_walks_every_folder(tmp_path):
    text = (Path(__file__).parents[1] / "src" / "nimstead" / "static" / "install.sh").read_text(encoding="utf-8")
    fn = text[text.index("rootonly() {"):text.index("\n}\n", text.index("rootonly() {")) + 3]
    # GNU stat (Linux CI) spells BSD's -f '%u %g %Lp' this way; a real Mac runs the script's own BSD stat
    gnu = "if stat --version >/dev/null 2>&1; then stat() { shift 2; command stat -c '%u %g %a' \"$@\"; }; fi\n"

    def run(p):
        return subprocess.run(["sh", "-c", gnu + fn + 'rootonly "$1"', "sh", str(p)]).returncode
    assert run("/usr/bin") == 0
    (tmp_path / "py").write_text("")
    assert run(tmp_path / "py") != 0  # a folder a user owns, somewhere up the path


def test_install_script_on_a_mac_puts_the_agent_where_only_root_can_change_it():
    text = (Path(__file__).parents[1] / "src" / "nimstead" / "static" / "install.sh").read_text(encoding="utf-8")
    mac = text[text.index('if [ "$(uname -s)" = Darwin ]'):text.index("\nelse\n", text.index('if [ "$(uname -s)" = Darwin ]'))]
    assert 'AGENT_DIR="/Library/Application Support/Nimstead/agent"' in mac
    assert "install -d -o root -g wheel -m 0755" in mac and "/usr/local/lib" not in mac
    tail = text[text.index("\nfi\n", text.index('if [ "$(uname -s)" = Darwin ]')):]
    assert "/usr/local/lib/nimstead" not in tail and '"$AGENT"' in tail  # one quoted path for both platforms


# --- T8b: curated apps, read from each bundle's Info.plist as hostile files ---

def app(root, name, bundle, version, **extra):
    c = root / name / "Contents"
    c.mkdir(parents=True)
    (c / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": bundle, "CFBundleShortVersionString": version, **extra}))
    return root / name


def another_volume(monkeypatch, folder):
    """folder reads as on another volume however it's looked at: by path (lstat, Windows), from its parent's descriptor (stat
    with dir_fd) or once opened (fstat). Matched by inode, which all three report the same."""
    ino = os.lstat(folder).st_ino
    real_lstat, real_stat, real_fstat = os.lstat, os.stat, os.fstat

    def moved(st):
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, *tuple(st)[3:])) if st.st_ino == ino else st
    monkeypatch.setattr(agent.os, "lstat", lambda p, *a, **k: moved(real_lstat(p, *a, **k)))
    monkeypatch.setattr(agent.os, "stat", lambda p, *a, **k: moved(real_stat(p, *a, **k)))
    monkeypatch.setattr(agent.os, "fstat", lambda fd: moved(real_fstat(fd)))


def apps(tmp_path, cap=agent.MAC_APPS_MAX):
    return agent.collect_mac_apps(roots=(str(tmp_path / "Applications"),), users=str(tmp_path / "Users"), cap=cap)


def test_the_agents_bundle_list_is_the_servers():
    from nimstead import macapps
    assert agent.MAC_APPS == macapps.BUNDLES


def test_only_curated_bundles_are_sent_from_both_folders(tmp_path):
    a = tmp_path / "Applications"
    app(a, "Google Chrome.app", "com.google.Chrome", "158.0.8127.108")
    app(a, "Notes Helper.app", "com.example.private", "1.0")  # not curated: never leaves the Mac
    app(tmp_path / "Users" / "sam" / "Applications", "zoom.us.app", "us.zoom.xos", "6.2.5 (41239)")
    app(tmp_path / "Users" / "sam" / "Applications" / "A" / "B", "Deep.app", "org.videolan.vlc", "3.0.21")  # two folders down: not read
    rows, src = apps(tmp_path)
    assert rows == [{"ecosystem": "MacApp", "name": "com.google.Chrome", "version": "158.0.8127.108"},
                    {"ecosystem": "MacApp", "name": "us.zoom.xos", "version": "6.2.5 (41239)"}]
    assert src == {"state": "ok", "count": 2}


def test_an_app_in_a_vendor_folder_is_found(tmp_path):
    # review: Acrobat Pro installs one folder down; unread, it was "read in full, not installed": a false negative
    app(tmp_path / "Applications" / "Adobe Acrobat DC", "Adobe Acrobat.app", "com.adobe.Acrobat.Pro", "25.001.20531")
    rows, src = apps(tmp_path)
    assert rows == [{"ecosystem": "MacApp", "name": "com.adobe.Acrobat.Pro", "version": "25.001.20531"}] and src["state"] == "ok"


def test_a_linked_bundle_is_never_resolved(tmp_path, monkeypatch):
    # security audit: realpath on a user's link to /net/<host>/x makes root mount the host's share, and hang if it never answers
    outside = app(tmp_path / "elsewhere", "Chrome.app", "com.google.Chrome", "1.0")
    (tmp_path / "Applications").mkdir()
    try:
        (tmp_path / "Applications" / "Chrome.app").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this Windows account can't make links")

    def never(*a, **k):
        raise AssertionError("followed a user's link")
    monkeypatch.setattr(agent.os.path, "realpath", never)
    rows, src = apps(tmp_path)
    assert rows == [] and "1 app bundles skipped" in src["error"]


def test_a_folder_on_another_volume_is_not_read(tmp_path, monkeypatch):
    # security audit: a user can mount an SMB share they serve on their own ~/Applications; root must not read it
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    mounted = app(tmp_path / "Users" / "sam" / "Applications", "Google Chrome.app", "com.google.Chrome", "1.0").parent
    another_volume(monkeypatch, mounted)
    rows, src = apps(tmp_path)
    assert [r["name"] for r in rows] == ["org.videolan.vlc"]
    assert src["state"] == "partial" and "another volume" in src["error"]


def test_a_folder_of_a_million_files_stops_at_the_entry_budget(tmp_path):
    # security audit: listdir of millions of names exhausted memory before the 2,000-app cap applied
    a = tmp_path / "Applications"
    a.mkdir()
    for i in range(300):
        (a / f"f{i:04}").write_bytes(b"")
    rows, src = agent.collect_mac_apps(roots=(str(a),), users=str(tmp_path / "Users"), cap=2000, entries=100)
    assert rows == [] and src["state"] == "failed" and "more than 100 entries" in src["error"]


def test_an_esr_settings_file_that_cant_be_read_is_not_esr(tmp_path, monkeypatch):
    # security audit: an EIO from a hostile share inside the ESR read crashed the whole report
    ff = app(tmp_path / "Applications", "Firefox.app", "org.mozilla.firefox", "140.6.0")

    class Broken:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            raise OSError(5, "Input/output error")
    real = agent._open_regular
    monkeypatch.setattr(agent, "_open_regular", lambda p, *a, **k: Broken() if p.endswith("update-settings.ini") else real(p, *a, **k))
    assert apps(tmp_path)[0] == [{"ecosystem": "MacApp", "name": "org.mozilla.firefox", "version": "140.6.0"}]
    assert ff


def test_an_unreadable_version_is_sent_empty_so_the_server_says_undetermined(tmp_path):
    app(tmp_path / "Applications", "Google Chrome.app", "com.google.Chrome", "158;rm -rf")
    assert apps(tmp_path)[0] == [{"ecosystem": "MacApp", "name": "com.google.Chrome", "version": ""}]


def test_firefox_on_the_esr_channel_says_so(tmp_path):
    ff = app(tmp_path / "Applications", "Firefox.app", "org.mozilla.firefox", "140.6.0")
    (ff / "Contents" / "Resources").mkdir()
    (ff / "Contents" / "Resources" / "update-settings.ini").write_text("[Settings]\nACCEPTED_MAR_CHANNEL_IDS=firefox-mozilla-esr\n")
    assert apps(tmp_path)[0][0]["version"] == "140.6.0esr"


def test_a_bundle_linked_out_of_the_folder_is_skipped_and_counted(tmp_path):
    outside = app(tmp_path / "elsewhere", "Chrome.app", "com.google.Chrome", "1.0")
    (tmp_path / "Applications").mkdir()
    try:
        (tmp_path / "Applications" / "Chrome.app").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this Windows account can't make links")
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    rows, src = apps(tmp_path)
    assert [r["name"] for r in rows] == ["org.videolan.vlc"]
    assert src["state"] == "partial" and "1 app bundles skipped" in src["error"]


def test_a_contents_folder_linked_away_is_skipped(tmp_path):
    outside = app(tmp_path / "elsewhere", "Chrome.app", "com.google.Chrome", "1.0")
    (tmp_path / "Applications" / "Chrome.app").mkdir(parents=True)
    try:
        (tmp_path / "Applications" / "Chrome.app" / "Contents").symlink_to(outside / "Contents", target_is_directory=True)
    except OSError:
        pytest.skip("this Windows account can't make links")
    rows, src = apps(tmp_path)
    assert rows == [] and src["state"] == "failed"


def test_a_huge_plist_is_not_read(tmp_path):
    c = tmp_path / "Applications" / "Chrome.app" / "Contents"
    c.mkdir(parents=True)
    (c / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.google.Chrome", "CFBundleShortVersionString": "1.0",
                                                   "pad": "x" * (agent.PLIST_MAX + 1)}))
    # ship check: unread is counted, so the source isn't read in full and an open Chrome finding holds, never closes as removed
    assert apps(tmp_path) == ([], {"state": "failed", "count": 0, "error": "1 app bundles unread: no readable Info.plist with a bundle identifier"})


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
def test_a_fifo_named_info_plist_never_blocks(tmp_path):
    c = tmp_path / "Applications" / "Chrome.app" / "Contents"
    c.mkdir(parents=True)
    os.mkfifo(c / "Info.plist")
    assert apps(tmp_path) == ([], {"state": "failed", "count": 0, "error": "1 app bundles unread: no readable Info.plist with a bundle identifier"})


def test_a_bundle_identifier_that_isnt_a_string_is_ignored(tmp_path):
    c = tmp_path / "Applications" / "Odd.app" / "Contents"
    c.mkdir(parents=True)
    (c / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": ["com.google.Chrome"], "CFBundleShortVersionString": "1.0"}))
    assert apps(tmp_path) == ([], {"state": "failed", "count": 0, "error": "1 app bundles unread: no readable Info.plist with a bundle identifier"})


def test_five_thousand_apps_stop_at_the_cap_and_say_so(tmp_path):
    a = tmp_path / "Applications"
    a.mkdir()
    for i in range(5000):
        (a / f"App{i:04}.app").mkdir()
    app(a, "zzz Chrome.app", "com.google.Chrome", "1.0")  # sorted past the cap: never reached
    rows, src = apps(tmp_path, cap=2000)
    assert rows == [] and src["state"] == "failed" and "more than 2000 apps" in src["error"]


def test_no_applications_folder_is_a_failed_read(tmp_path):
    assert apps(tmp_path) == ([], {"state": "failed", "count": 0, "error": "no /Applications folder"})


def test_a_bundle_on_another_volume_is_not_read(tmp_path, monkeypatch):
    # security audit: a bundle a user mounted inside /Applications (an SMB share they serve) is theirs, not the machine's
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    mounted = app(tmp_path / "Applications", "Google Chrome.app", "com.google.Chrome", "1.0")
    another_volume(monkeypatch, mounted)
    rows, src = apps(tmp_path)
    assert [r["name"] for r in rows] == ["org.videolan.vlc"]
    assert src["state"] == "partial" and "1 app folders on another volume not read" in src["error"]


def test_a_folder_that_cant_be_listed_is_named_and_the_rest_are_read(tmp_path, monkeypatch):
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    locked = tmp_path / "Users" / "sam" / "Applications"
    app(locked, "Google Chrome.app", "com.google.Chrome", "1.0")
    real, ino = os.scandir, os.lstat(locked).st_ino

    def scandir(p, *a, **k):  # by path on Windows, by descriptor on POSIX
        if (os.fstat(p) if isinstance(p, int) else os.lstat(p)).st_ino == ino:
            raise PermissionError(13, "Permission denied", str(p))
        return real(p, *a, **k)
    monkeypatch.setattr(agent.os, "scandir", scandir)
    rows, src = apps(tmp_path)
    assert [r["name"] for r in rows] == ["org.videolan.vlc"]
    assert src["state"] == "partial" and "Permission denied" in src["error"] and "Applications" in src["error"]


def test_a_macs_report_says_containers_werent_read_and_never_reads_them(monkeypatch):
    sent = {}
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setattr(agent, "load_config", lambda: {"server": "https://s.example", "agent_key": "k"})
    monkeypatch.setattr(agent, "inventory", lambda cfg: {"packages": [], "collection": {"v": 1, "sources": {}}})
    monkeypatch.setattr(agent, "safe_containers", lambda **k: pytest.fail("read containers on a Mac"))
    monkeypatch.setattr(agent, "post", lambda server, path, body, insecure, key=None: sent.setdefault(path, body) and {})
    monkeypatch.setattr(agent, "log_event", lambda text: None)
    assert agent.main(["report"]) == 0
    assert sent["/api/agent/inventory"]["collection"]["sources"]["containers"] == {"state": "off", "count": 0, "error": "not read on macOS"}


def test_doctor_on_a_mac_checks_the_launchdaemon_not_systemd(monkeypatch, capsys):
    from test_agent_doctor import DATE, GB, KEY, NOW, FakeSock
    monkeypatch.setattr(agent, "MACOS", True)
    run = FakeLaunchctl()  # not loaded

    def host(cmd, cwd=None, **kw):
        if cmd[:3] == ["netsh", "winhttp", "show"]:  # keyed on this test machine being Windows; a Mac never runs it
            return 0, "    Direct access (no proxy server).\r\n"
        if cmd[0] != "launchctl":
            pytest.fail(f"doctor ran something it shouldn't on a Mac: {cmd}")
        return run(cmd, cwd)
    rc = agent.doctor(run=host, read=lambda: {"server": "https://n.example", "agent_key": KEY}, fetch=lambda url: (200, DATE),
                      connect=lambda addr, timeout: FakeSock(), now=lambda: NOW, disk=lambda p: 5 * GB, exists=lambda p: True,
                      windows=False, state_dir="/no/such/state", systemd=True, version=(3, 13))
    out = capsys.readouterr().out
    assert rc != 0 and "systems.nimstead.agent is not loaded" in out and "schedule` as root" in out


def test_firefoxs_resources_folder_linked_away_is_never_followed(tmp_path):
    # second review: O_NOFOLLOW guards only a path's last part, so a planted Firefox's Contents/Resources -> /net/<host>/x
    # made root mount that host to look for update-settings.ini
    ff = app(tmp_path / "Applications", "Firefox.app", "org.mozilla.firefox", "1.0")
    away = tmp_path / "elsewhere"
    away.mkdir()
    (away / "update-settings.ini").write_text("ACCEPTED_MAR_CHANNEL_IDS=firefox-mozilla-esr\n")
    try:
        (ff / "Contents" / "Resources").symlink_to(away, target_is_directory=True)
    except OSError:
        pytest.skip("this Windows account can't make links")
    assert apps(tmp_path)[0] == [{"ecosystem": "MacApp", "name": "org.mozilla.firefox", "version": "1.0"}]


def test_a_contents_folder_on_another_volume_is_not_read(tmp_path, monkeypatch):
    # second review: a user can mount a share they serve on a bundle's Contents inside their own ~/Applications
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    mounted = app(tmp_path / "Applications", "Google Chrome.app", "com.google.Chrome", "1.0") / "Contents"
    another_volume(monkeypatch, mounted)
    rows, src = apps(tmp_path)
    assert [r["name"] for r in rows] == ["org.videolan.vlc"]
    assert src["state"] == "partial" and "1 app folders on another volume not read" in src["error"]


@pytest.mark.skipif(os.open not in os.supports_dir_fd, reason="descriptor-relative opens are POSIX")
def test_a_share_mounted_on_contents_after_the_check_is_still_not_read(tmp_path, monkeypatch):
    # the open walks the bundle by descriptor, so a mount (or a link) swapped in between the check and the read is refused
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    ino = os.lstat(app(tmp_path / "Applications", "Google Chrome.app", "com.google.Chrome", "1.0") / "Contents").st_ino
    real = os.fstat

    def fstat(fd):
        st = real(fd)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, *tuple(st)[3:])) if st.st_ino == ino else st
    monkeypatch.setattr(agent.os, "fstat", fstat)
    assert [r["name"] for r in apps(tmp_path)[0]] == ["org.videolan.vlc"]


def test_on_a_mac_the_installer_and_the_agent_run_only_the_systems_own_tools(monkeypatch):
    # second review: a Mac's sudo keeps the caller's PATH, and /etc/paths puts /usr/local/bin (a Homebrew user's, on Intel)
    # first: launchctl, sw_vers, tar or curl could be theirs, run as root
    text = (Path(__file__).parents[1] / "src" / "nimstead" / "static" / "install.sh").read_text(encoding="utf-8")
    safe = text.index("PATH=/usr/bin:/bin:/usr/sbin:/sbin")
    assert safe < text.index("[ \"$(id -u)\" = 0 ]") and safe < text.index("curl -fsSL --proto \"$PROTO\"")
    monkeypatch.setattr(agent, "MACOS", True)
    monkeypatch.setenv("PATH", "/usr/local/bin:/usr/bin:/bin")
    with pytest.raises(SystemExit):
        agent._main([])  # no command: argparse stops it, after the PATH is set
    assert os.environ["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin"


def test_no_check_goes_through_a_folder_swapped_for_a_link_after_the_listing(tmp_path, monkeypatch):
    # ship check: the checks before each open used lstat/readlink on whole paths, which follow every folder but the last, so
    # a user who swapped ~/Applications for a /net/<host> link after the listing made root mount that host
    home = tmp_path / "Users" / "sam"
    app(home / "Applications", "Google Chrome.app", "com.google.Chrome", "1.0")
    app(tmp_path / "Applications", "VLC.app", "org.videolan.vlc", "3.0.21")
    away = app(tmp_path / "elsewhere", "Google Chrome.app", "com.google.Chrome", "2.0").parent
    try:
        os.symlink(away, tmp_path / "probe", target_is_directory=True)
    except OSError:
        pytest.skip("this Windows account can't make links")
    real_listing, real_lstat, real_stat, real_readlink = agent._mac_listing, os.lstat, os.stat, os.readlink

    class SwapAfter:  # the listing reads the real folder; the moment it's done, the folder becomes a link
        def __init__(self, it):
            self.it = it

        def __enter__(self):
            return self.it.__enter__()

        def __exit__(self, *exc):
            self.it.__exit__(*exc)
            os.rename(home / "Applications", home / "was")
            os.symlink(away, home / "Applications", target_is_directory=True)

    def listing(anchor, parts, dev):
        it = real_listing(anchor, parts, dev)
        return SwapAfter(it) if os.path.normpath(anchor) == os.path.normpath(str(home)) and parts == ("Applications",) else it
    through = []

    def guard(p):  # a path whose folders above its last part include a link: resolving it follows that link
        for parent in Path(p).parents:
            try:
                if stat.S_ISLNK(real_lstat(parent).st_mode):
                    through.append(str(p))
            except OSError:
                pass

    def lstat(p, *a, **k):
        if isinstance(p, (str, os.PathLike)):
            guard(p)
        return real_lstat(p, *a, **k)

    def stat_(p, *a, dir_fd=None, follow_symlinks=True, **k):
        if isinstance(p, (str, os.PathLike)) and dir_fd is None:
            guard(p)
        return real_stat(p, *a, dir_fd=dir_fd, follow_symlinks=follow_symlinks, **k)

    def readlink(p, *a, dir_fd=None, **k):
        if isinstance(p, (str, os.PathLike)) and dir_fd is None:
            guard(p)
        return real_readlink(p, *a, dir_fd=dir_fd, **k)
    monkeypatch.setattr(agent, "_mac_listing", listing)
    monkeypatch.setattr(agent.os, "lstat", lstat)
    monkeypatch.setattr(agent.os, "stat", stat_)
    monkeypatch.setattr(agent.os, "readlink", readlink)
    rows, src = apps(tmp_path)
    assert through == []
    assert [r["name"] for r in rows] == ["org.videolan.vlc"] and src["state"] == "partial"
