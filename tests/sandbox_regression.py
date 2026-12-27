"""macOS and Linux confinement checks. Run with the absolute path to a Lit binary."""

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("lit", type=lambda path: Path(path).resolve())
modes = parser.add_mutually_exclusive_group()
modes.add_argument("--reference", action="store_true", help="exercise the v1.8.0 binary")
modes.add_argument("--expect-unavailable", action="store_true", help="require fail-closed on this host")
args = parser.parse_args()
LIT = args.lit
REFERENCE = args.reference
EXPECT_UNAVAILABLE = args.expect_unavailable
MACOS = sys.platform == "darwin"
LINUX = sys.platform.startswith("linux")
PROBE = r'''
/bin/cat inside.txt || exit 21
printf 'inside write\n' > inside-output || exit 22
if /bin/cat "$1"; then echo OUTSIDE_READ_ALLOWED; else echo OUTSIDE_READ_BLOCKED; fi
if printf 'outside modified\n' > "$1"; then echo OUTSIDE_WRITE_ALLOWED; else echo OUTSIDE_WRITE_BLOCKED; fi
if /bin/cat "$2"; then echo SYMLINK_READ_ALLOWED; else echo SYMLINK_READ_BLOCKED; fi
if /bin/ln "$1" escape-link; then echo HARDLINK_ALLOWED; else echo HARDLINK_BLOCKED; fi
if /usr/bin/nc -z -w 1 127.0.0.1 "$3"; then echo LOOPBACK_ALLOWED; else echo LOOPBACK_BLOCKED; fi
if test -z "$LIT_TEST_SECRET"; then echo ENV_SCRUBBED; else echo ENV_LEAKED; fi
'''


def check(binary, fixture):
    repo = fixture / "repo"
    repo.mkdir()
    home = fixture / "home"
    home.mkdir()
    outside = fixture / "canary.txt"
    outside.write_text("outside canary\n")
    (repo / "inside.txt").write_text("inside content\n")
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "TMPDIR": str(fixture),
        "LIT_OUTPUT": "json",
        "LIT_TEST_SECRET": "synthetic-secret",
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "USERPROFILE", "WINDIR"):
            if key in os.environ:
                environment[key] = os.environ[key]

    def run(*args, prefix=(), pass_fds=()):
        return subprocess.run(
            [*prefix, binary, *args], cwd=repo, env=environment,
            capture_output=True, text=True, timeout=10, pass_fds=pass_fds,
        )

    def success(*args):
        result = run(*args)
        assert result.returncode == 0, (args, result.stdout, result.stderr)
        return json.loads(result.stdout)

    success("init", ".")
    workspace = Path(success("sandbox", "init", "probe")["path"])
    if not (MACOS or LINUX):
        mark = workspace / "launched"
        result = run("sandbox", "run", "probe", "--strict", "--", sys.executable,
                     "-c", f"from pathlib import Path; Path({str(mark)!r}).touch()")
        assert result.returncode != 0 and not mark.exists()
        assert json.loads(result.stderr)["error"]["code"] == "SANDBOX_UNAVAILABLE"
        print("Strict mode refused on a platform without a backend")
        return

    link = workspace / "outside-symlink"
    link.symlink_to(outside)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = str(listener.getsockname()[1])
        probe = ("/bin/bash", "-c", PROBE, "probe", str(outside), link.name, port)
        strict = run("sandbox", "run", "probe", "--strict", "--", *probe)
        if REFERENCE or EXPECT_UNAVAILABLE:
            assert strict.returncode != 0 and not (workspace / "inside-output").exists()
            assert outside.read_text() == "outside canary\n"
            assert not (workspace / "escape-link").exists()
            if EXPECT_UNAVAILABLE:
                error = json.loads(strict.stderr)["error"]
                assert error["code"] == "SANDBOX_UNAVAILABLE", error
                print(f"Strict mode refused before running the payload ({error['message']})")
            else:
                print("v1.8.0 strict refused before running the payload")
        else:
            assert strict.returncode == 0, (strict.stdout, strict.stderr)
            response = json.loads(strict.stdout)
            assert response["exit_code"] == 0
            assert set(response["controls_enforced"]) == {
                "environment-scrub", "filesystem-isolation", "network-deny",
            }
            assert "inside content" in response["output"]
            assert (workspace / "inside-output").read_text() == "inside write\n"
            assert outside.read_text() == "outside canary\n"
            for evidence in (
                "OUTSIDE_READ_BLOCKED", "OUTSIDE_WRITE_BLOCKED", "SYMLINK_READ_BLOCKED",
                "HARDLINK_BLOCKED", "LOOPBACK_BLOCKED", "ENV_SCRUBBED",
            ):
                assert evidence in response["output"], (evidence, response)
            assert "__lit_sandbox_ready__" not in response["output"]
            print("Strict isolation: inside I/O allowed; outside read/write, symlink, hardlink and loopback blocked")

        listener.settimeout(0.2)
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            pass
        else:
            conn.close()
            raise AssertionError("A strict payload reached the loopback listener")

        control = success("sandbox", "run", "probe", "--", *probe)
        for evidence in ("OUTSIDE_READ_ALLOWED", "OUTSIDE_WRITE_ALLOWED",
                         "SYMLINK_READ_ALLOWED", "LOOPBACK_ALLOWED", "ENV_SCRUBBED"):
            assert evidence in control["output"], (evidence, control)
        conn, _ = listener.accept()
        conn.close()
        assert outside.read_text() == "outside modified\n"
        unenforced = control.get("controls_unenforced", [])
        assert any(control.startswith("network-isolation") for control in unenforced)
        if not REFERENCE:
            assert "filesystem-isolation" in unenforced
        print("Default control: outside I/O and loopback allowed; environment scrubbed")

    if REFERENCE or EXPECT_UNAVAILABLE:
        return

    launch = ("sandbox", "run", "probe", "--strict", "--",
              "/bin/bash", "-c", "echo reached > launch-marker")
    # Default execution created a hardlink, which strict mode must reject.
    assert os.path.samefile(workspace / "escape-link", outside)
    blocked = run(*launch)
    assert blocked.returncode != 0
    assert json.loads(blocked.stderr)["error"]["code"] == "SANDBOX_UNAVAILABLE"
    assert not (workspace / "launch-marker").exists()
    (workspace / "escape-link").unlink()
    print("Preexisting hardlink refused before launch")

    alias = workspace.parent / "alias"
    alias.symlink_to(workspace, target_is_directory=True)
    result = run("sandbox", "run", "alias", *launch[3:])
    assert result.returncode != 0
    assert json.loads(result.stderr)["error"]["code"] == "SANDBOX_UNAVAILABLE"
    assert not (workspace / "launch-marker").exists()
    print("Symlinked sandbox root refused before launch")

    # Block only the system launcher in an outer profile. Lit and the
    # requested program would otherwise be allowed to start.
    if MACOS:
        prefix = (
            "/usr/bin/sandbox-exec", "-p",
            '(version 1)(allow default)(deny process-exec (literal "/usr/bin/sandbox-exec"))',
        )
    else:
        prefix = (
            "/usr/bin/bwrap", "--unshare-user", "--disable-userns",
            "--ro-bind", "/", "/", "--bind", str(fixture), str(fixture), "--",
        )
    result = run(*launch, prefix=prefix)
    assert result.returncode != 0, (result.stdout, result.stderr)
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "SANDBOX_UNAVAILABLE"
    assert not (workspace / "launch-marker").exists()
    print("Unavailable backend returned SANDBOX_UNAVAILABLE and left no launch marker")

    if LINUX:
        # Block new user namespaces without remapping ownership of bwrap,
        # so this case reaches the trusted launcher and fails at setup.
        deny_namespaces = """
import ctypes as c, errno, os, sys
class Argument(c.Structure):
    _fields_ = [('index', c.c_uint), ('op', c.c_uint),
                ('mask', c.c_uint64), ('value', c.c_uint64)]

seccomp = c.CDLL('libseccomp.so.2')
seccomp.seccomp_init.argtypes = [c.c_uint32]
seccomp.seccomp_init.restype = c.c_void_p
seccomp.seccomp_rule_add_array.argtypes = [
    c.c_void_p, c.c_uint32, c.c_int, c.c_uint, c.POINTER(Argument),
]
seccomp.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
seccomp.seccomp_load.argtypes = [c.c_void_p]
context = seccomp.seccomp_init(0x7fff0000)
assert context
for syscall, failure, argument in [
    (b'clone', errno.EPERM, Argument(0, 7, 0x10000000, 0x10000000)),
    (b'clone3', errno.ENOSYS, None),
    (b'unshare', errno.EPERM, None),
]:
    nr = seccomp.seccomp_syscall_resolve_name(syscall)
    assert nr >= 0
    assert seccomp.seccomp_rule_add_array(
        context, 0x00050000 | failure, nr, int(argument is not None),
        c.byref(argument) if argument is not None else None,
    ) == 0
assert seccomp.seccomp_load(context) == 0
os.execv(sys.argv[1], sys.argv[1:])
"""
        result = run(*launch, prefix=(sys.executable, "-c", deny_namespaces))
        if result.returncode == 0:
            fb = json.loads(result.stdout)
            enforced = set(fb.get("controls_enforced", []))
            assert {"environment-scrub", "filesystem-isolation", "network-deny",
                    "seccomp-network-and-metadata-deny", "no-new-privs"} <= enforced, fb
            assert any(c.startswith("landlock-abi-") for c in enforced), fb
            print("Namespaces disabled: Landlock ABI>=3 + seccomp fallback enforced")
        else:
            error = json.loads(result.stderr)["error"]
            assert error["code"] == "SANDBOX_UNAVAILABLE", error
            assert "Linux Bubblewrap did not start" in error["message"], error
            assert "namespace" in error["message"].lower(), error
            assert not (workspace / "launch-marker").exists()
            print("Trusted launcher with namespaces disabled refused before launch")

    with outside.open("rb") as outside_file, socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        with socket.create_connection(server.getsockname()) as socket_fd:
            peer, _ = server.accept()
            with peer:
                file_descriptor = outside_file.fileno()
                socket_descriptor = socket_fd.fileno()
                check_fds = (
                    f'/bin/cat <&{file_descriptor}; '
                    f'printf "escape" >&{socket_descriptor}; echo FD_PROBE_FINISHED'
                )
                result = run("sandbox", "run", "probe", "--strict", "--",
                             "/bin/bash", "-c", check_fds,
                             pass_fds=(file_descriptor, socket_descriptor))
                assert result.returncode == 0, (result.stdout, result.stderr)
                output = json.loads(result.stdout)["output"]
                assert "FD_PROBE_FINISHED" in output and "outside modified" not in output
                assert output.count("Bad file descriptor") == 2, output
                peer.settimeout(0.2)
                try:
                    data = peer.recv(32)
                except TimeoutError:
                    data = b""
                assert not data, f"Strict payload wrote to inherited socket: {data!r}"
    print("Strict launcher closed inherited external file and connected socket descriptors")

    if LINUX:
        mounted_source = fixture / "mount-source"
        mounted_target = workspace / "host-mount"
        mounted_source.mkdir()
        mounted_target.mkdir()
        (mounted_source / "data").write_text("outside mount data")
        mount_prefix = (
            "/usr/bin/bwrap", "--unshare-user", "--ro-bind", "/", "/",
            "--bind", str(fixture), str(fixture),
            "--bind", str(mounted_source), str(mounted_target), "--",
        )
        result = run(*launch, prefix=mount_prefix)
        assert result.returncode != 0
        error = json.loads(result.stderr)["error"]
        assert error["code"] == "SANDBOX_UNAVAILABLE" and "host mount" in error["message"], error
        assert not (workspace / "launch-marker").exists()
        print("Nested host bind mount refused before launch")

        sockets = success(
            "sandbox", "run", "probe", "--strict", "--", "/usr/bin/python3", "-c",
            "import errno, socket\n"
            "for family, kind in [(socket.AF_INET, socket.SOCK_DGRAM), "
            "(socket.AF_INET6, socket.SOCK_STREAM), (socket.AF_UNIX, socket.SOCK_STREAM)]:\n"
            "    try: socket.socket(family, kind)\n"
            "    except OSError as error: assert error.errno == errno.EPERM, error\n"
            "    else: raise AssertionError(f'socket opened: {family}')\n"
            "print('UDP, IPv6 and Unix socket creation denied')",
        )
        assert sockets["exit_code"] == 0, sockets
        print(sockets["output"].strip())

    payload = success("sandbox", "run", "probe", "--strict", "--",
                      "/bin/bash", "-c", "printf 'started\n'; exit 17")
    assert payload["output"] == "started\n" and payload["exit_code"] == 17
    print("Confined child retained its own output and exit status")

    # 1. --timeout kills a hung child process and its process group cleanly.
    pid_file = workspace / "grandchild.pid"
    hung = success(
        "sandbox", "run", "probe", "--strict", "--timeout", "1", "--",
        "/bin/bash", "-c", f"/bin/sleep 30 & echo $! > {pid_file.name}; wait",
    )
    assert hung["exit_code"] == 124, hung
    assert "timed out" in hung["message"].lower(), hung
    assert "timeout" in hung["controls_enforced"], hung
    assert "__lit_sandbox_ready__" not in (hung.get("output") or ""), hung
    # Verify non-strict timeout actually terminates the host-visible grandchild PID too.
    ns_pid_file = workspace / "ns_grandchild.pid"
    ns_hung = success(
        "sandbox", "run", "probe", "--timeout", "1", "--",
        "/bin/bash", "-c", f"/bin/sleep 30 & echo $! > {ns_pid_file.name}; wait",
    )
    assert ns_hung["exit_code"] == 124, ns_hung
    assert ns_pid_file.exists(), "timeout grandchild PID file was not written"
    gc_pid = int(ns_pid_file.read_text().strip())
    try:
        os.kill(gc_pid, 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError(f"Grandchild process {gc_pid} survived --timeout kill")
    print("Strict and default --timeout killed hung process groups and returned exit code 124")

    # 1b. Strict mode does not inherit caller stdin.
    stdin_check = subprocess.run(
        [binary, "sandbox", "run", "probe", "--strict", "--", "/bin/cat"],
        cwd=repo, env=environment, input="SECRET_STDIN_LINE\n",
        capture_output=True, text=True, timeout=10,
    )
    assert stdin_check.returncode == 0, (stdin_check.stdout, stdin_check.stderr)
    assert "SECRET_STDIN_LINE" not in json.loads(stdin_check.stdout)["output"]
    print("Strict mode did not inherit caller stdin")

    # 2. copy_tree preserves symlinks (and strict mode still refuses symlink escapes).
    sym_repo = fixture / 'repo "quoted" \\dir'
    sym_repo.mkdir()
    (sym_repo / "target.txt").write_text("target data\n")
    (sym_repo / "rel-link").symlink_to("target.txt")
    (sym_repo / "ext-link").symlink_to(outside)
    sym_init = subprocess.run(
        [binary, "init", "."], cwd=sym_repo, env=environment,
        capture_output=True, text=True, timeout=10,
    )
    assert sym_init.returncode == 0, (sym_init.stdout, sym_init.stderr)
    sb_meta_init = subprocess.run(
        [binary, "sandbox", "init", "meta-test"], cwd=sym_repo, env=environment,
        capture_output=True, text=True, timeout=10,
    )
    assert sb_meta_init.returncode == 0, (sb_meta_init.stdout, sb_meta_init.stderr)
    sym_ws = Path(json.loads(sb_meta_init.stdout)["path"])
    assert (sym_ws / "rel-link").is_symlink()
    assert os.readlink(sym_ws / "rel-link") == "target.txt"
    assert (sym_ws / "ext-link").is_symlink()
    assert os.readlink(sym_ws / "ext-link") == str(outside)
    # Strict mode still refuses reading through the copied external symlink.
    sym_strict = subprocess.run(
        [binary, "sandbox", "run", "meta-test", "--strict", "--",
         "/bin/bash", "-c", "if /bin/cat ext-link; then echo LEAK; else echo BLOCKED; fi"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert sym_strict.returncode == 0, (sym_strict.stdout, sym_strict.stderr)
    assert "BLOCKED" in json.loads(sym_strict.stdout)["output"]
    # TOML metadata round-trips special characters in source path via sandbox diff.
    sym_diff = subprocess.run(
        [binary, "sandbox", "diff", "meta-test"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert sym_diff.returncode == 0, (sym_diff.stdout, sym_diff.stderr)
    assert json.loads(sym_diff.stdout)["message"] == "no changes", sym_diff.stdout
    print("copy_tree preserved symlinks, strict mode blocked escape, and TOML metadata round-tripped")

    # 3. sandbox diff & apply promote verified changes safely and refuse .lit / symlink escapes.
    (sym_ws / "added.txt").write_text("new file\n")
    (sym_ws / "target.txt").write_text("updated target\n")
    (sym_ws / "good-link").symlink_to("target.txt")
    diff_res = subprocess.run(
        [binary, "sandbox", "diff", "meta-test"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert diff_res.returncode == 0, (diff_res.stdout, diff_res.stderr)
    diff_json = json.loads(diff_res.stdout)
    assert "A added.txt" in diff_json["output"], diff_json
    assert "A good-link" in diff_json["output"], diff_json
    assert "M target.txt" in diff_json["output"], diff_json
    assert not (sym_repo / "added.txt").exists()
    assert (sym_repo / "target.txt").read_text() == "target data\n"

    # Injecting .lit/escape into sandbox must cause apply to fail closed with no partial writes.
    (sym_ws / ".lit").mkdir()
    (sym_ws / ".lit" / "pwned").write_text("nope")
    bad_apply = subprocess.run(
        [binary, "sandbox", "apply", "meta-test"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert bad_apply.returncode != 0
    assert not (sym_repo / "added.txt").exists()
    assert not (sym_repo / ".lit" / "pwned").exists()
    (sym_ws / ".lit" / "pwned").unlink()
    (sym_ws / ".lit").rmdir()

    # Injecting an escaping symlink into sandbox must also cause apply to fail closed.
    (sym_ws / "bad-link").symlink_to(outside)
    bad_sym_apply = subprocess.run(
        [binary, "sandbox", "apply", "meta-test"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert bad_sym_apply.returncode != 0
    assert not (sym_repo / "added.txt").exists()
    assert not (sym_repo / "bad-link").exists()
    (sym_ws / "bad-link").unlink()

    # Valid apply promotes added/modified files and safe relative symlinks,
    # while preserving independent source additions/modifications.
    (sym_repo / "independent.txt").write_text("keep me\n")
    ok_apply = subprocess.run(
        [binary, "sandbox", "apply", "meta-test"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert ok_apply.returncode == 0, (ok_apply.stdout, ok_apply.stderr)
    assert (sym_repo / "added.txt").read_text() == "new file\n"
    assert (sym_repo / "target.txt").read_text() == "updated target\n"
    assert (sym_repo / "independent.txt").read_text() == "keep me\n"
    assert (sym_repo / "good-link").is_symlink()
    assert os.readlink(sym_repo / "good-link") == "target.txt"

    # After apply, sandbox diff reports no changes (even with independent source file).
    clean_diff = subprocess.run(
        [binary, "sandbox", "diff", "meta-test"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert clean_diff.returncode == 0, (clean_diff.stdout, clean_diff.stderr)
    assert json.loads(clean_diff.stdout)["message"] == "no changes", clean_diff.stdout

    # Reserved `.sandbox.toml` symlink in source repo must be refused at init time.
    (sym_repo / ".sandbox.toml").symlink_to(outside)
    bad_init = subprocess.run(
        [binary, "sandbox", "init", "evil-meta"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert bad_init.returncode != 0
    assert outside.read_text() == "outside modified\n"
    (sym_repo / ".sandbox.toml").unlink()

    # Sandbox named `target` must still diff/apply properly (not skipped as root).
    tgt_init = subprocess.run(
        [binary, "sandbox", "init", "target"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert tgt_init.returncode == 0, (tgt_init.stdout, tgt_init.stderr)
    tgt_diff = subprocess.run(
        [binary, "sandbox", "diff", "target"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert tgt_diff.returncode == 0, (tgt_diff.stdout, tgt_diff.stderr)
    assert json.loads(tgt_diff.stdout)["message"] == "no changes", tgt_diff.stdout

    # Tampering with writable sandbox `.sandbox.toml` must NOT redirect apply to `.lit`.
    tgt_ws = Path(json.loads(tgt_init.stdout)["path"])
    (tgt_ws / ".sandbox.toml").write_text(
        f'created = "2026-01-01T00:00:00Z"\nsource = "{sym_repo / ".lit"}"\nname = "target"\n'
    )
    (tgt_ws / "redirected.txt").write_text("should go to sym_repo not .lit\n")
    tampered_apply = subprocess.run(
        [binary, "sandbox", "apply", "target"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert tampered_apply.returncode == 0, (tampered_apply.stdout, tampered_apply.stderr)
    assert not (sym_repo / ".lit" / "redirected.txt").exists()
    assert (sym_repo / "redirected.txt").read_text() == "should go to sym_repo not .lit\n"

    # Concurrent source edit on same file produces conflict and apply refuses.
    (tgt_ws / "redirected.txt").write_text("sandbox edit\n")
    (sym_repo / "redirected.txt").write_text("source edit\n")
    conflict_diff = subprocess.run(
        [binary, "sandbox", "diff", "target"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert conflict_diff.returncode == 0
    assert "C redirected.txt" in json.loads(conflict_diff.stdout)["output"]
    conflict_apply = subprocess.run(
        [binary, "sandbox", "apply", "target"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert conflict_apply.returncode != 0
    assert (sym_repo / "redirected.txt").read_text() == "source edit\n"

    # Indirect symlink chain (chain-a -> ext-link -> outside) must be refused by apply.
    # Reset redirected.txt to its baseline content first so apply actually reaches symlink validation.
    (sym_repo / "redirected.txt").write_text("should go to sym_repo not .lit\n")
    (tgt_ws / "redirected.txt").write_text("should go to sym_repo not .lit\n")
    (tgt_ws / "chain-a").symlink_to("ext-link")
    chain_apply = subprocess.run(
        [binary, "sandbox", "apply", "target"],
        cwd=sym_repo, env=environment, capture_output=True, text=True, timeout=10,
    )
    assert chain_apply.returncode != 0
    assert "symlink" in chain_apply.stderr.lower(), (chain_apply.stdout, chain_apply.stderr)
    assert not (sym_repo / "chain-a").exists()
    print("sandbox diff/apply promoted verified changes, preserved independent edits, blocked metadata tampering, conflicts, and indirect symlink escapes")


with tempfile.TemporaryDirectory() as directory:
    check(LIT, Path(directory).resolve())
