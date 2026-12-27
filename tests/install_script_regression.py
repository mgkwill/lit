"""Check installer paths, failure propagation, verified release installs, and user settings."""

from functools import partial
import hashlib
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_COMMIT = 'a' * 40
WRONG_COMMIT = 'b' * 40


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def make_redirect_handler(target_url):
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header('Location', target_url)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    return RedirectHandler


def make_recording_handler(hits):
    class RecordingHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'unexpected redirect followed')

        def log_message(self, format, *args):
            pass

    return RecordingHandler


def detect_unix_target():
    system = platform.system()
    machine = platform.machine().lower()
    arch = {'arm64': 'aarch64', 'amd64': 'x86_64'}.get(machine, machine)
    if system == 'Darwin':
        return f'{arch}-apple-darwin'
    return f'{arch}-unknown-linux-gnu'


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def make_keypair(folder, name):
    key = folder / f'{name}.key'
    pub = folder / f'{name}.pub'
    subprocess.run(
        ['minisign', '-G', '-W', '-s', str(key), '-p', str(pub)],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    key.chmod(0o600)
    return key, pub


def sign_file(key, path):
    subprocess.run(
        ['minisign', '-S', '-q', '-s', str(key), '-m', str(path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )


def build_tar_gz(path, entries):
    with tarfile.open(path, 'w:gz') as tf:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name=name)
            if kind == 'file':
                info.size = len(payload)
                info.mode = 0o755 if name == 'lit' else 0o644
                tf.addfile(info, io.BytesIO(payload))
            elif kind == 'symlink':
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tf.addfile(info)
            else:
                raise ValueError(f'Unsupported entry kind: {kind}')


def build_zip(path, entries):
    with zipfile.ZipFile(path, 'w') as zf:
        for name, kind, payload in entries:
            info = zipfile.ZipInfo(name)
            if kind == 'file':
                info.external_attr = (0o100644 << 16)
                zf.writestr(info, payload)
            elif kind == 'symlink':
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, payload)
            else:
                raise ValueError(f'Unsupported entry kind: {kind}')


def test_local_checkout_install(checkout, home, fake, outside, root, windows, script, command, env, log, original):
    install_root = root / 'install with spaces'
    expected = ['install', '--locked', '--path', str(checkout), '--bin', 'lit']
    for explicit_root in [False, True]:
        options = (['-InstallRoot' if windows else '--root', str(install_root)]
                   if explicit_root else [])
        cargo_options = ['--root', str(install_root)] if explicit_root else []
        for code in [0, 23]:
            result = subprocess.run(command + options, cwd=outside,
                                    env=dict(env, OPENLIT_TEST_EXIT=str(code)),
                                    capture_output=True, text=True, timeout=20)
            assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
            observed = json.loads(log.read_text())
            wanted = expected + cargo_options
            assert len(observed) == len(wanted), (observed, wanted)
            for actual, intended in zip(observed, wanted):
                if intended in (str(checkout), str(install_root)):
                    # PowerShell can expand the runner's short (8.3) temp path.
                    assert Path(actual).resolve() == Path(intended).resolve(), (actual, intended)
                else:
                    assert actual == intended, (observed, wanted)
            # PowerShell itself creates AppData caches in a fresh profile.
            # Check user settings, not the shell's runtime cache layout.
            assert {name: (home / name).read_bytes() for name in original} == original
            assert not (home / '.config/lit').exists()


def run_release_install(
    command, outside, env, windows, install_root,
    *, version=None, base_url=None, pubkey=None, source_commit=None, target=None,
):
    args = list(command)
    if windows:
        args.append('-FromRelease')
        if version is not None:
            args.extend(['-Version', version])
        if install_root is not None:
            args.extend(['-InstallRoot', str(install_root)])
        if base_url is not None:
            args.extend(['-ReleaseBaseUrl', base_url])
        if pubkey is not None:
            args.extend(['-MinisignPubkey', str(pubkey)])
        if source_commit is not None:
            args.extend(['-SourceCommit', source_commit])
        if target is not None:
            args.extend(['-Target', target])
    else:
        args.append('--from-release')
        if version is not None:
            args.append(version)
        if install_root is not None:
            args.extend(['--root', str(install_root)])
        if base_url is not None:
            args.extend(['--release-base-url', base_url])
        if pubkey is not None:
            args.extend(['--minisign-pubkey', str(pubkey)])
        if source_commit is not None:
            args.extend(['--source-commit', source_commit])
        if target is not None:
            args.extend(['--target', target])
    return subprocess.run(args, cwd=outside, env=env, capture_output=True, text=True, timeout=30)


def test_unix_curl_redirect_and_hardening_flags(checkout, outside, root, env):
    """Verify install.sh invokes curl with -q, --globoff, and HTTPS-only --location."""
    stub_bin = root / 'curl-stub-bin'
    stub_bin.mkdir()
    curl_log = root / 'curl-calls.jsonl'
    helper = stub_bin / 'curl_stub.py'
    helper.write_text(
        'import json, os, sys\n'
        'from pathlib import Path\n'
        'args = sys.argv[1:]\n'
        'with open(os.environ["CURL_LOG"], "a", encoding="utf-8") as fh:\n'
        '    fh.write(json.dumps(args) + "\\n")\n'
        'out = args[args.index("--output") + 1]\n'
        'Path(out).write_bytes(b"stub")\n'
        'sys.exit(0)\n',
        encoding='utf-8',
    )
    stub_curl = stub_bin / 'curl'
    stub_curl.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{helper}" "$@"\n', encoding='utf-8')
    stub_curl.chmod(0o755)
    stub_env = dict(env, PATH=str(stub_bin) + os.pathsep + env['PATH'], CURL_LOG=str(curl_log))
    res = subprocess.run(
        ['bash', str(checkout / 'install.sh'), '--from-release', '0.1.1',
         '--root', str(root / 'curl-stub-dest')],
        cwd=outside, env=stub_env, capture_output=True, text=True, timeout=20,
    )
    # Fails at minisign verification because stub payload is not signed — expected!
    assert res.returncode != 0
    lines = [json.loads(line) for line in curl_log.read_text(encoding='utf-8').splitlines()]
    assert len(lines) == 6, len(lines)
    for args in lines:
        assert args[0] == '-q', args
        assert '--globoff' in args, args
        assert '--location' in args, args
        assert '--proto' in args and args[args.index('--proto') + 1] == '=https', args
        assert '--proto-redir' in args and args[args.index('--proto-redir') + 1] == '=https', args
        assert '--max-redirs' in args and args[args.index('--max-redirs') + 1] == '5', args


def test_from_release_install(checkout, home, outside, root, windows, command, env, original):
    if not shutil.which('minisign'):
        raise RuntimeError('minisign is required to run --from-release installer regression tests')

    version = tomllib.loads((ROOT / 'Cargo.toml').read_text(encoding='utf-8'))['package']['version']
    shutil.copyfile(ROOT / 'Cargo.toml', checkout / 'Cargo.toml')
    (checkout / 'keys').mkdir()
    target = 'x86_64-pc-windows-msvc' if windows else detect_unix_target()
    bin_name = 'lit.exe' if windows else 'lit'
    ext = '.zip' if windows else '.tar.gz'
    archive_name = f'openlit-{version}-{target}{ext}'

    payload_bin = b'#!/bin/sh\necho openlit-fixture\n' if not windows else b'MZopenlit-fixture'
    notice_files = {
        'LICENSE': (ROOT / 'LICENSE').read_bytes(),
        'NOTICE.md': (ROOT / 'NOTICE.md').read_bytes(),
        'THIRD_PARTY_NOTICES.txt': (ROOT / 'THIRD_PARTY_NOTICES.txt').read_bytes(),
    }
    valid_entries = [(bin_name, 'file', payload_bin)] + [
        (name, 'file', data) for name, data in notice_files.items()
    ]

    key_dir = root / 'keys'
    key_dir.mkdir()
    good_key, good_pub = make_keypair(key_dir, 'good')
    _, wrong_pub = make_keypair(key_dir, 'wrong')
    shutil.copyfile(good_pub, checkout / 'keys' / 'openlit.pub')

    def make_release_dir(
        label, entries=None, *, write_sig=True, write_sums=True, write_sums_sig=True,
        write_meta=True, write_meta_sig=True, tamper_archive=False, tamper_sums_sig=False,
        tamper_meta_sig=False, sums_text=None, meta_override=None, meta_version=None,
        meta_purpose='release-candidate', meta_commit=FIXTURE_COMMIT,
    ):
        release_dir = root / label
        release_dir.mkdir(exist_ok=True)
        archive_path = release_dir / archive_name
        chosen = valid_entries if entries is None else entries
        if windows:
            build_zip(archive_path, chosen)
        else:
            build_tar_gz(archive_path, chosen)
        sign_file(good_key, archive_path)
        digest = sha256_bytes(archive_path.read_bytes())
        if tamper_archive:
            archive_path.write_bytes(archive_path.read_bytes() + b'tampered')
        if not write_sig:
            (release_dir / f'{archive_name}.minisig').unlink()

        sums_path = release_dir / 'SHA256SUMS'
        if write_sums:
            text = f'{digest}  {archive_name}\n' if sums_text is None else sums_text
            sums_path.write_bytes(text.encode('utf-8'))
            sign_file(good_key, sums_path)
            if tamper_sums_sig:
                sig_p = release_dir / 'SHA256SUMS.minisig'
                sig_p.write_bytes(b'invalid signature\n')
            if not write_sums_sig:
                (release_dir / 'SHA256SUMS.minisig').unlink()

        meta_path = release_dir / 'RELEASE.json'
        if write_meta:
            meta = meta_override if meta_override is not None else {
                'product': 'OpenLit',
                'version': version if meta_version is None else meta_version,
                'source_commit': meta_commit,
                'purpose': meta_purpose,
                'archives': {archive_name: digest},
            }
            meta_path.write_bytes((json.dumps(meta, indent=2, sort_keys=True) + '\n').encode('utf-8'))
            sign_file(good_key, meta_path)
            if tamper_meta_sig:
                sig_p = release_dir / 'RELEASE.json.minisig'
                sig_p.write_bytes(b'invalid signature\n')
            if not write_meta_sig:
                (release_dir / 'RELEASE.json.minisig').unlink()
        return release_dir, digest

    def serve(folder):
        handler = partial(QuietHandler, directory=str(folder))
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f'http://127.0.0.1:{server.server_port}'

    def assert_installed(dest_root):
        installed_bin = dest_root / 'bin' / bin_name
        assert installed_bin.is_file() and not installed_bin.is_symlink()
        assert installed_bin.read_bytes() == payload_bin
        doc_dir = dest_root / 'share' / 'doc' / 'openlit'
        for name, expected_bytes in notice_files.items():
            assert (doc_dir / name).read_bytes() == expected_bytes
        assert {name: (home / name).read_bytes() for name in original} == original

    def assert_not_installed(dest_root):
        assert not (dest_root / 'bin' / bin_name).exists()

    # 1. Valid release fixture over loopback HTTP (explicit version, commit pin, implicit version).
    valid_dir, valid_digest = make_release_dir('valid-release')
    server, base_url = serve(valid_dir)
    try:
        dest_explicit = root / 'dest-http-explicit'
        res = run_release_install(
            command, outside, env, windows, dest_explicit,
            version=version, base_url=base_url, pubkey=good_pub,
            source_commit=FIXTURE_COMMIT, target=target,
        )
        assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
        assert_installed(dest_explicit)

        # Implicit version read from Cargo.toml and default repo keys/openlit.pub.
        dest_implicit = root / 'dest-http-implicit'
        res = run_release_install(
            command, outside, env, windows, dest_implicit,
            base_url=base_url,
        )
        assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
        assert_installed(dest_implicit)

        # Wrong public key must fail closed.
        dest_wrong_key = root / 'dest-wrong-key'
        res = run_release_install(
            command, outside, env, windows, dest_wrong_key,
            version=version, base_url=base_url, pubkey=wrong_pub, target=target,
        )
        assert res.returncode != 0
        assert_not_installed(dest_wrong_key)

        # Wrong --source-commit pin must fail closed.
        dest_wrong_commit = root / 'dest-wrong-commit'
        res = run_release_install(
            command, outside, env, windows, dest_wrong_commit,
            version=version, base_url=base_url, pubkey=good_pub,
            source_commit=WRONG_COMMIT, target=target,
        )
        assert res.returncode != 0
        assert_not_installed(dest_wrong_commit)
    finally:
        server.shutdown()
        server.server_close()

    # 2. Loopback HTTP redirects must be rejected without contacting the target server.
    target_hits = []
    target_server = ThreadingHTTPServer(('127.0.0.1', 0), make_recording_handler(target_hits))
    target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
    target_thread.start()
    redir_url = f'http://127.0.0.1:{target_server.server_port}/redirected'
    redir_server = ThreadingHTTPServer(('127.0.0.1', 0), make_redirect_handler(redir_url))
    redir_thread = threading.Thread(target=redir_server.serve_forever, daemon=True)
    redir_thread.start()
    try:
        dest_redir = root / 'dest-redirect'
        res = run_release_install(
            command, outside, env, windows, dest_redir,
            version=version, base_url=f'http://127.0.0.1:{redir_server.server_port}',
            pubkey=good_pub, target=target,
        )
        assert res.returncode != 0
        assert target_hits == [], f'Installer followed loopback redirect: {target_hits}'
        assert_not_installed(dest_redir)
    finally:
        redir_server.shutdown()
        redir_server.server_close()
        target_server.shutdown()
        target_server.server_close()

    # 3. Valid release fixture over file:/// URL.
    dest_file = root / 'dest-file'
    res = run_release_install(
        command, outside, env, windows, dest_file,
        version=version, base_url=valid_dir.as_uri(), pubkey=good_pub, target=target,
    )
    assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
    assert_installed(dest_file)

    # 4. Negative security cases: every single one must fail closed without installing.
    bad_cases = [
        ('tampered-archive', dict(tamper_archive=True)),
        ('missing-sig', dict(write_sig=False)),
        ('missing-sums', dict(write_sums=False)),
        ('missing-sums-sig', dict(write_sums_sig=False)),
        ('tampered-sums-sig', dict(tamper_sums_sig=True)),
        ('missing-meta', dict(write_meta=False)),
        ('missing-meta-sig', dict(write_meta_sig=False)),
        ('tampered-meta-sig', dict(tamper_meta_sig=True)),
        ('version-swap', dict(meta_version='0.0.1')),
        ('qualification-purpose', dict(meta_purpose='qualification')),
        ('checksum-mismatch', dict(sums_text=f'{"0" * 64}  {archive_name}\n')),
        ('duplicate-sums', dict(sums_text=f'{valid_digest}  {archive_name}\n{valid_digest}  {archive_name}\n')),
        ('crlf-sums', dict(sums_text=f'{valid_digest}  {archive_name}\r\n')),
        ('traversal-sums', dict(sums_text=f'{valid_digest}  ../{archive_name}\n')),
        ('traversal-archive', dict(entries=valid_entries + [('../escape', 'file', b'bad')])),
        ('subdir-archive', dict(entries=valid_entries + [('sub/extra', 'file', b'bad')])),
        ('symlink-archive', dict(entries=[(bin_name, 'symlink', '/etc/passwd')] + [
            (name, 'file', data) for name, data in notice_files.items()
        ])),
        ('extra-archive-file', dict(entries=valid_entries + [('unexpected', 'file', b'bad')])),
    ]
    for label, kwargs in bad_cases:
        folder, _ = make_release_dir(f'bad-{label}', **kwargs)
        dest_bad = root / f'dest-bad-{label}'
        res = run_release_install(
            command, outside, env, windows, dest_bad,
            version=version, base_url=folder.as_uri(), pubkey=good_pub, target=target,
        )
        assert res.returncode != 0, f'Expected rejection for {label}, got exit 0'
        assert_not_installed(dest_bad)

    # 5. Symlinked install root, trailing /., intermediate component, and descendant symlinks must be refused.
    if not windows:
        dest_sym_outside = root / 'dest-sym-outside'
        dest_sym_outside.mkdir()
        dest_sym_install_root = root / 'dest-sym-install-root'
        dest_sym_install_root.symlink_to(dest_sym_outside)
        for bad_dest in (
            dest_sym_install_root,
            f'{dest_sym_install_root}/.',
            dest_sym_install_root / 'nested' / 'root',
        ):
            res = run_release_install(
                command, outside, env, windows, bad_dest,
                version=version, base_url=valid_dir.as_uri(), pubkey=good_pub, target=target,
            )
            assert res.returncode != 0, f'Expected symlink rejection for {bad_dest}'
        assert not (dest_sym_outside / 'bin' / 'lit').exists()
        assert not (dest_sym_outside / 'nested').exists()

        dest_sym_root = root / 'dest-sym-root'
        dest_sym_root.mkdir()
        (dest_sym_root / 'bin').symlink_to(dest_sym_outside)
        res = run_release_install(
            command, outside, env, windows, dest_sym_root,
            version=version, base_url=valid_dir.as_uri(), pubkey=good_pub, target=target,
        )
        assert res.returncode != 0
        assert not (dest_sym_outside / 'lit').exists()

        # Literal glob-character symlink root must NOT expand against cwd (outside)!
        (outside / 'globdir').mkdir()
        glob_sym = root / 'glob[d]ir'
        glob_sym.symlink_to(dest_sym_outside)
        res = run_release_install(
            command, outside, env, windows, glob_sym,
            version=version, base_url=valid_dir.as_uri(), pubkey=good_pub, target=target,
        )
        assert res.returncode != 0, 'Expected symlink rejection for literal glob root'
        assert not (dest_sym_outside / 'bin' / 'lit').exists()

    # 6. Unsafe URL schemes / query / userinfo / globs / encoded traversal must be rejected.
    bad_urls = [
        'http://example.com/releases',
        'https://example.com/releases?token=1',
        'https://user@example.com/releases',
        'https://example.com/releases/../evil',
        'https://example.com/releases/%2e%2e/evil',
        'https://example.com/releases/.%2e/evil',
        'https://example.com/releases/%5cevil',
        'https://example.com/{one,two}',
        'ftp://example.com/releases',
    ]
    for idx, bad_url in enumerate(bad_urls):
        dest_url = root / f'dest-bad-url-{idx}'
        res = run_release_install(
            command, outside, env, windows, dest_url,
            version=version, base_url=bad_url, pubkey=good_pub, target=target,
        )
        assert res.returncode != 0, f'Expected URL rejection for {bad_url}'
        assert_not_installed(dest_url)

    # 7. Version with '+' build metadata must be rejected consistently (L1).
    dest_build_ver = root / 'dest-build-ver'
    res = run_release_install(
        command, outside, env, windows, dest_build_ver,
        version='0.1.1+build.1', base_url=valid_dir.as_uri(), pubkey=good_pub, target=target,
    )
    assert res.returncode != 0
    assert_not_installed(dest_build_ver)

    # 8. Release-only flags without --from-release must fail.
    if windows:
        flag_res = subprocess.run(
            command + ['-ReleaseBaseUrl', 'https://example.com/releases'],
            cwd=outside, env=env, capture_output=True, text=True, timeout=20,
        )
        assert flag_res.returncode != 0
    else:
        flag_res = subprocess.run(
            command + ['--release-base-url', 'https://example.com/releases'],
            cwd=outside, env=env, capture_output=True, text=True, timeout=20,
        )
        assert flag_res.returncode == 2
        test_unix_curl_redirect_and_hardening_flags(checkout, outside, root, env)


def main():
    windows = os.name == 'nt'
    with tempfile.TemporaryDirectory(prefix='openlit-install-test-') as directory:
        root = Path(directory)
        checkout = root / 'checkout with spaces'
        home = root / 'home'
        fake = root / 'bin'
        outside = root / 'outside'
        for path in [checkout, home, fake, outside]:
            path.mkdir()
        script = 'install.ps1' if windows else 'install.sh'
        shutil.copyfile(ROOT / script, checkout / script)
        for name in ['.profile', '.zshrc', '.litconfig']:
            (home / name).write_text('existing settings\n')
        original = {p.name: p.read_bytes() for p in home.iterdir()}
        log = root / 'cargo-args.json'
        helper = fake / 'cargo_mock.py'
        helper.write_text('import json,os,sys\nfrom pathlib import Path\n'
                          'Path(os.environ["OPENLIT_TEST_LOG"]).write_text(json.dumps(sys.argv[1:]))\n'
                          'sys.exit(int(os.environ.get("OPENLIT_TEST_EXIT", "0")))\n')
        if windows:
            (fake / 'cargo.cmd').write_text(f'@"{sys.executable}" "{helper}" %*\r\n')
        else:
            cargo = fake / 'cargo'
            cargo.write_text('#!/bin/sh\nexec "' + sys.executable + '" "' + str(helper) + '" "$@"\n')
            cargo.chmod(0o755)
        env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
                   PATH=str(fake) + os.pathsep + os.environ['PATH'], OPENLIT_TEST_LOG=str(log))
        command = (['pwsh', '-NoProfile', '-NonInteractive', '-File', str(checkout / script)]
                   if windows else ['bash', str(checkout / script)])

        test_local_checkout_install(checkout, home, fake, outside, root, windows, script, command, env, log, original)
        test_from_release_install(checkout, home, outside, root, windows, command, env, original)

        print(json.dumps({
            'script': script,
            'checkout_with_spaces': True,
            'locked_local_package': True,
            'failure_propagation': True,
            'home_settings_preserved': True,
            'from_release_verified_install': True,
            'from_release_negative_checks': True,
            'from_release_metadata_bound': True,
        }, sort_keys=True))


if __name__ == '__main__':
    main()
