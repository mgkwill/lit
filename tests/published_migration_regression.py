"""Check an already signature-verified historical OpenLit against the candidate."""
import argparse
import os
import shutil
from pathlib import Path
import tempfile

from repository_migration_regression import history, invoke, seed, sha256, tree, verify


def exercise(root, old, new, packed, encrypted):
    source, copy, archive = (root / name for name in ("original", "copy", "archive"))
    source.mkdir()
    key = root / "fixture"
    key.touch(mode=0o600)
    key.write_text("OpenLit-Migration-Fixture-2026!\n")
    creds = {"LIT_PASSPHRASE_FILE": str(key)} if encrypted else {}
    def call(binary, repo, *args):
        return invoke(binary, repo, *args, credentials=creds)
    invoke(old, source, "init")
    if encrypted:
        (source / ".lit/encryption.toml").write_text(
            'enabled = true\nkey_file = ".lit/keys/fixture.key"\nfips_mode = true\n'
        )
    first = seed(old, source, credentials=creds)
    call(old, source, "branch", "side")
    (source / "message").write_text("second revision\n")
    call(old, source, "add", "message")
    second = call(old, source, "commit", "-m", "second")["hash"]
    if packed:
        assert call(old, source, "gc")["objects_packed"] > 0
    (source / "untracked").write_bytes(b"\x00test\xff")
    verify(old, source, creds)
    before = tree(source)
    original = source
    if encrypted:
        # Released binaries wrote plaintext refs. Upgrade only a disposable duplicate.
        source = root / "rotated"
        shutil.copytree(original, source, symlinks=True)
        replacement = root / "replacement"
        replacement.touch(mode=0o600)
        replacement.write_text("OpenLit-Next-Migration-Fixture-2026!\n")
        invoke(new, source, "rotate-key", credentials=dict(creds, LIT_NEW_PASSPHRASE_FILE=str(replacement)))
        creds = {"LIT_PASSPHRASE_FILE": str(replacement)}
    snapshot = tree(source)
    assert call(new, root, "migrate-repo", "inspect", source)["verification"]["valid"]
    assert call(new, root, "migrate-repo", "copy", source, copy)["verification"]["valid"]
    assert before == tree(original) and snapshot == tree(source)
    # The cutover is one-way. Only the current binary operates on the destination.
    verify(new, copy, creds)
    assert history(new, copy, creds) == [second, first]
    assert (copy / "untracked").read_bytes() == b"\x00test\xff"
    (copy / "message").write_text("third revision\n")
    call(new, copy, "add", "message")
    third = call(new, copy, "commit", "-m", "third")["hash"]
    verify(new, copy, creds)
    assert history(new, copy, creds) == [third, second, first]
    call(new, root, "migrate-repo", "rollback", source, copy, archive)
    assert before == tree(original) and snapshot == tree(source) and not copy.exists()
    assert history(old, original, {"LIT_PASSPHRASE_FILE": str(key)} if encrypted else {}) == [second, first]
    assert history(new, archive, creds) == [third, second, first]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(sha256(args.old), sha256(args.candidate), flush=True)
    for encrypted in (False, True):
        for packed in (False, True):
            with tempfile.TemporaryDirectory() as folder:
                os.environ["HOME"] = folder
                exercise(Path(folder), args.old.resolve(), args.candidate.resolve(), packed, encrypted)
                print(f"PASS {encrypted=} {packed=}", flush=True)
