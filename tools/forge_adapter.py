# SPDX-License-Identifier: MIT
"""Forge-agnostic integration adapters and verified integration receipts.

Separates provider-specific evidence from a common VerifiedIntegrationReceipt
shape while preserving strict cryptographic and provenance boundaries between
providers. A local sandbox receipt can never impersonate a GitHub receipt.
"""
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit


RECEIPT_SCHEMA_VERSION = 1
GITHUB_RECEIPT_KIND = "github_verified_integration"
LOCAL_SANDBOX_RECEIPT_KIND = "local_sandbox_integration"
GITHUB_ACTIONS_APP_ID = 15368
REQUIRED_STRICT_CONTROLS = frozenset((
    "environment-scrub",
    "filesystem-isolation",
    "network-deny",
))
SANDBOX_SKIP_DIRS = frozenset((".lit", ".git", ".hg", "node_modules", "target"))

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$")
_FORBIDDEN_BRANCH_CHARS = set(" ~^:?*[\\")


class ForgeError(RuntimeError):
    """Base error for forge adapter failures."""


class StaleBaseError(ForgeError):
    """Raised when the target branch no longer matches the pinned base OID."""


class MergeConflictError(ForgeError):
    """Raised when a proposal conflicts with the pinned base."""


class VerificationFailedError(ForgeError):
    """Raised when candidate verification fails inside the sandbox."""


class ReceiptVerificationError(ValueError):
    """Raised when an integration receipt fails validation or proof-boundary checks."""


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def canonical_bytes(value):
    return canonical_json(value).encode("utf-8")


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def validate_repo_slug(repo):
    """Validate owner/repository for both org and personal GitHub accounts."""
    if not isinstance(repo, str) or not _REPO_SLUG_RE.fullmatch(repo):
        raise ValueError("expected owner/repository")
    owner, name = repo.split("/", 1)
    if (owner in (".", "..") or name in (".", "..")
            or owner.startswith(".") or name.startswith(".")
            or name.endswith(".git")):
        raise ValueError("invalid owner/repository slug")
    return repo


def validate_target_branch(branch):
    """Validate a target branch short name (never refs/heads/...)."""
    if not isinstance(branch, str) or not branch or len(branch) > 255:
        raise ValueError("invalid target branch")
    if branch.startswith("refs/"):
        raise ValueError("target branch must be a short branch name, not a full ref")
    if (branch.startswith("/") or branch.endswith("/") or branch.endswith(".")
            or branch.endswith(".lock") or "//" in branch or ".." in branch
            or "@{" in branch or branch == "@"):
        raise ValueError("invalid target branch")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f or ch in _FORBIDDEN_BRANCH_CHARS for ch in branch):
        raise ValueError("invalid target branch")
    if any(part.startswith(".") or part.endswith(".lock") for part in branch.split("/")):
        raise ValueError("invalid target branch")
    return branch


def validate_github_api_url(url):
    """Validate GitHub.com, GHES HTTPS API base URL, or explicit loopback fixture.

    Rejects plain HTTP for all non-loopback hosts, rejects userinfo, query
    strings, fragments, trailing slashes, and non-canonical API paths.
    """
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise ValueError("invalid GitHub API URL")
    parsed = urlsplit(url)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("GitHub API URL must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("GitHub API URL must not contain query or fragment")
    if parsed.scheme == "http":
        if (parsed.hostname == "127.0.0.1" and parsed.port
                and parsed.path == ""):
            return url
        raise ValueError("API must be HTTPS (GitHub or GHES) or an explicit 127.0.0.1 loopback test server")
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("API must be HTTPS (GitHub or GHES) or an explicit 127.0.0.1 loopback test server")
    if parsed.hostname == "api.github.com":
        if parsed.port is not None or parsed.path != "":
            raise ValueError("canonical GitHub API URL must be https://api.github.com")
        return url
    # GitHub Enterprise Server (GHES) REST API prefix is /api/v3.
    if parsed.path != "/api/v3":
        raise ValueError("GHES API base URL must end with /api/v3")
    return url


def is_loopback_api_url(url):
    parsed = urlsplit(url)
    return parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and bool(parsed.port)


def github_graphql_url(api_base_url):
    validate_github_api_url(api_base_url)
    if api_base_url.endswith("/api/v3"):
        return api_base_url[:-len("/api/v3")] + "/api/graphql"
    return api_base_url + "/graphql"


def github_rest_url(api_base_url, path):
    validate_github_api_url(api_base_url)
    return api_base_url + "/" + path.lstrip("/")


def github_git_origin(api_base_url, repo):
    validate_github_api_url(api_base_url)
    validate_repo_slug(repo)
    parsed = urlsplit(api_base_url)
    if is_loopback_api_url(api_base_url):
        raise ValueError("a test Git remote is required with a loopback API fixture")
    if parsed.hostname == "api.github.com":
        return f"https://github.com/{repo}.git"
    host = parsed.netloc
    return f"https://{host}/{repo}.git"


def target_ref(branch):
    return "refs/heads/" + validate_target_branch(branch)


def _check_hmac_key(hmac_key):
    if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < 16:
        raise ValueError("local sandbox HMAC key must be bytes of at least 16 bytes")
    return bytes(hmac_key)


def _unsigned_receipt_body(receipt_dict):
    body = dict(receipt_dict)
    evidence = dict(body.get("evidence") or {})
    evidence.pop("signature", None)
    body["evidence"] = evidence
    return body


@dataclass(frozen=True)
class VerifiedIntegrationReceipt:
    """Common provider-independent integration receipt with typed evidence."""

    schema_version: int
    receipt_kind: str
    provider: str
    base: dict
    proposal: dict
    candidate: dict
    tested_identity: dict
    integration_identity: dict
    policy_identity: dict
    evidence: dict
    verified_at: float

    def to_dict(self):
        return {
            "schema_version": self.schema_version,
            "receipt_kind": self.receipt_kind,
            "provider": self.provider,
            "base": dict(self.base),
            "proposal": dict(self.proposal),
            "candidate": dict(self.candidate),
            "tested_identity": dict(self.tested_identity),
            "integration_identity": dict(self.integration_identity),
            "policy_identity": dict(self.policy_identity),
            "evidence": dict(self.evidence),
            "verified_at": self.verified_at,
        }

    @classmethod
    def from_github_legacy(cls, legacy_receipt, *, api_base_url="https://api.github.com",
                           target_branch="main", main_ruleset=None, freeze_ruleset=None,
                           required_check=None):
        """Wrap a legacy GitHub integration receipt into the common schema."""
        validate_github_api_url(api_base_url)
        branch = validate_target_branch(target_branch)
        repo = validate_repo_slug(legacy_receipt["repository"])
        actions = dict(legacy_receipt.get("actions") or {})
        if actions.get("app_id") != GITHUB_ACTIONS_APP_ID or actions.get("event") != "merge_group":
            raise ReceiptVerificationError("GitHub receipt lacks trusted merge_group Actions evidence")
        base_ref = legacy_receipt.get("base_ref") or target_ref(branch)
        if base_ref != target_ref(branch):
            raise ReceiptVerificationError("GitHub receipt base_ref differs from target branch")
        proposal = dict(legacy_receipt["proposal"])
        merge_commit = legacy_receipt["merge_commit"]
        first_parent = legacy_receipt["first_parent"]
        evidence = {
            "provider": "github",
            "pull_request_id": legacy_receipt["pull_request_id"],
            "merge_event_id": legacy_receipt["merge_event_id"],
            "merged_at": legacy_receipt.get("merged_at"),
            "observed_main": legacy_receipt.get("observed_main"),
            "forge_summary_commit": legacy_receipt.get("forge_summary_commit"),
            "forge_summary_matches": legacy_receipt.get("forge_summary_matches"),
            "actions": actions,
        }
        for key in ("merge_event_kind", "queue_closure_commit", "queue_closure_at", "queue_removal_event_id"):
            if key in legacy_receipt:
                evidence[key] = legacy_receipt[key]
        return cls(
            schema_version=RECEIPT_SCHEMA_VERSION,
            receipt_kind=GITHUB_RECEIPT_KIND,
            provider="github",
            base={"ref": base_ref, "oid": first_parent},
            proposal=proposal,
            candidate={"oid": merge_commit, "first_parent": first_parent, "head": proposal["head"]},
            tested_identity={
                "kind": "github_actions_merge_group",
                "app_id": actions["app_id"],
                "run_id": actions["run_id"],
                "run_attempt": actions.get("run_attempt"),
                "check_suite_id": actions["check_suite_id"],
                "check_run_id": actions["check_run_id"],
                "event": actions["event"],
            },
            integration_identity={
                "repository": repo,
                "number": legacy_receipt["number"],
                "ref": base_ref,
                "merge_commit": merge_commit,
                "first_parent": first_parent,
            },
            policy_identity={
                "provider": "github",
                "api_base_url": api_base_url,
                "repository": repo,
                "target_branch": branch,
                "main_ruleset": main_ruleset,
                "freeze_ruleset": freeze_ruleset,
                "required_check": required_check,
                "required_app_id": GITHUB_ACTIONS_APP_ID,
            },
            evidence=evidence,
            verified_at=float(legacy_receipt["verified_at"]),
        )


def sign_local_receipt(receipt_dict, hmac_key):
    key = _check_hmac_key(hmac_key)
    unsigned = _unsigned_receipt_body(receipt_dict)
    if unsigned.get("provider") != "local_sandbox" or unsigned.get("receipt_kind") != LOCAL_SANDBOX_RECEIPT_KIND:
        raise ReceiptVerificationError("refusing to sign non-local receipt with local HMAC key")
    unsigned["evidence"] = dict(unsigned["evidence"], signature_alg="hmac-sha256")
    sig = hmac.new(key, canonical_bytes(unsigned), hashlib.sha256).hexdigest()
    signed = dict(unsigned)
    signed["evidence"] = dict(unsigned["evidence"], signature=sig)
    return signed


def attest_github_receipt(receipt_dict, authority_hmac_key):
    """Attach a broker authority HMAC-SHA256 attestation to a verified GitHub receipt."""
    key = _check_hmac_key(authority_hmac_key)
    unsigned = dict(receipt_dict)
    unsigned.pop("authority_attestation", None)
    if unsigned.get("provider") != "github" or unsigned.get("receipt_kind") != GITHUB_RECEIPT_KIND:
        raise ReceiptVerificationError("refusing to attest non-GitHub receipt as GitHub")
    sig = hmac.new(key, canonical_bytes(unsigned), hashlib.sha256).hexdigest()
    attested = dict(unsigned)
    attested["authority_attestation"] = {"alg": "hmac-sha256", "signature": sig}
    return attested


def verify_integration_receipt(receipt, *, expected_provider, hmac_key=None,
                               github_verifier=None, authority_hmac_key=None,
                               expected_target_branch=None, expected_repo=None,
                               expected_api_base_url=None, expected_policy_id=None,
                               require_strict_sandbox=True):
    """Strictly verify a VerifiedIntegrationReceipt and enforce proof boundaries.

    Guarantees a local_sandbox receipt can NEVER satisfy expected_provider='github'
    (and vice versa), rejects forged/tampered fields, and requires independent
    provider revalidation or trusted authority attestation for GitHub receipts.
    """
    if expected_provider not in ("github", "local_sandbox"):
        raise ReceiptVerificationError("unknown expected provider")
    if isinstance(receipt, VerifiedIntegrationReceipt):
        data = receipt.to_dict()
    elif isinstance(receipt, dict):
        data = receipt
    else:
        raise ReceiptVerificationError("receipt must be a dict or VerifiedIntegrationReceipt")

    required_keys = {
        "schema_version", "receipt_kind", "provider", "base", "proposal",
        "candidate", "tested_identity", "integration_identity",
        "policy_identity", "evidence", "verified_at",
    }
    if not required_keys <= set(data.keys()):
        raise ReceiptVerificationError("receipt is missing required fields")
    if data.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        raise ReceiptVerificationError("unsupported receipt schema version")
    if data.get("provider") != expected_provider:
        raise ReceiptVerificationError(
            f"receipt provider {data.get('provider')!r} does not match expected {expected_provider!r}"
        )

    policy = data.get("policy_identity") or {}
    evidence = data.get("evidence") or {}
    tested = data.get("tested_identity") or {}
    base = data.get("base") or {}
    candidate = data.get("candidate") or {}
    integration = data.get("integration_identity") or {}
    if not all(isinstance(section, dict) for section in (policy, evidence, tested, base, candidate, integration)):
        raise ReceiptVerificationError("receipt sections must be objects")
    if policy.get("provider") != expected_provider or evidence.get("provider") != expected_provider:
        raise ReceiptVerificationError("receipt provider mismatch across nested identity sections")

    if expected_target_branch is not None:
        branch = validate_target_branch(expected_target_branch)
        if policy.get("target_branch") != branch or base.get("ref") != target_ref(branch):
            raise ReceiptVerificationError("receipt target branch does not match expected branch")
    if expected_repo is not None and policy.get("repository") != expected_repo:
        raise ReceiptVerificationError("receipt repository does not match expected repository")
    if expected_api_base_url is not None and policy.get("api_base_url") != expected_api_base_url:
        raise ReceiptVerificationError("receipt API base URL does not match expected origin")
    if expected_policy_id is not None and policy.get("policy_id") != expected_policy_id:
        raise ReceiptVerificationError("receipt policy_id does not match expected policy")

    if expected_provider == "github":
        if data.get("receipt_kind") != GITHUB_RECEIPT_KIND:
            raise ReceiptVerificationError("expected GitHub receipt kind")
        if "signature" in evidence or "signature_alg" in evidence:
            raise ReceiptVerificationError("GitHub receipt must not carry local HMAC evidence")
        actions = evidence.get("actions")
        if not isinstance(actions, dict):
            raise ReceiptVerificationError("GitHub receipt evidence.actions must be an object")
        if (actions.get("app_id") != GITHUB_ACTIONS_APP_ID
                or actions.get("event") != "merge_group"
                or not actions.get("check_run_id")
                or tested.get("kind") != "github_actions_merge_group"
                or tested.get("app_id") != GITHUB_ACTIONS_APP_ID
                or tested.get("event") != "merge_group"):
            raise ReceiptVerificationError("GitHub receipt lacks verified Actions merge_group evidence")
        if actions.get("run_id") is not None and tested.get("run_id") != actions.get("run_id"):
            raise ReceiptVerificationError("GitHub receipt tested/actions run_id mismatch")
        if actions.get("check_suite_id") is not None and tested.get("check_suite_id") != actions.get("check_suite_id"):
            raise ReceiptVerificationError("GitHub receipt tested/actions check_suite_id mismatch")
        if candidate.get("first_parent") is not None and candidate.get("first_parent") != base.get("oid"):
            raise ReceiptVerificationError("GitHub receipt candidate first_parent does not match base OID")
        if integration.get("repository") is not None and integration.get("repository") != policy.get("repository"):
            raise ReceiptVerificationError("GitHub receipt integration repository mismatch")
        if not _HEX40_RE.fullmatch(str(candidate.get("oid", ""))):
            raise ReceiptVerificationError("GitHub receipt missing valid candidate OID")
        if not _HEX40_RE.fullmatch(str(base.get("oid", ""))):
            raise ReceiptVerificationError("GitHub receipt missing valid base OID")
        if integration.get("merge_commit") != candidate.get("oid"):
            raise ReceiptVerificationError("GitHub receipt candidate/integration merge commit mismatch")
        if integration.get("ref") != base.get("ref"):
            raise ReceiptVerificationError("GitHub receipt base/integration ref mismatch")
        proposal = data.get("proposal") or {}
        if isinstance(proposal, dict) and "number" in proposal and integration.get("number") != proposal.get("number"):
            raise ReceiptVerificationError("GitHub receipt proposal/integration number mismatch")
        if tested.get("run_id") is None or tested.get("check_suite_id") is None:
            raise ReceiptVerificationError("GitHub receipt missing Actions run_id or check_suite_id")
        if not evidence.get("merge_event_id"):
            raise ReceiptVerificationError("GitHub receipt missing merge_event_id")
        # Never trust unauthenticated caller-supplied GitHub receipt assertions.
        if github_verifier is None and authority_hmac_key is None:
            raise ReceiptVerificationError(
                "GitHub receipt requires independent provider revalidation (github_verifier) "
                "or trusted broker attestation (authority_hmac_key)"
            )
        if authority_hmac_key is not None:
            att = data.get("authority_attestation")
            if not isinstance(att, dict) or att.get("alg") != "hmac-sha256":
                raise ReceiptVerificationError("GitHub receipt missing valid authority_attestation")
            sig = att.get("signature")
            if not isinstance(sig, str) or not _HEX64_RE.fullmatch(sig):
                raise ReceiptVerificationError("GitHub receipt authority_attestation signature is malformed")
            body_without_att = dict(data)
            body_without_att.pop("authority_attestation", None)
            expected_sig = hmac.new(
                _check_hmac_key(authority_hmac_key),
                canonical_bytes(body_without_att),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(sig, expected_sig):
                raise ReceiptVerificationError("GitHub receipt authority_attestation verification failed")
        if github_verifier is not None:
            if not callable(github_verifier) or github_verifier(data) is not True:
                raise ReceiptVerificationError("GitHub receipt failed independent provider revalidation")
        return True

    # local_sandbox proof verification
    if data.get("receipt_kind") != LOCAL_SANDBOX_RECEIPT_KIND:
        raise ReceiptVerificationError("expected local_sandbox receipt kind")
    if tested.get("app_id") == GITHUB_ACTIONS_APP_ID or "actions" in evidence:
        raise ReceiptVerificationError("local sandbox receipt must not claim GitHub Actions evidence")
    if evidence.get("signature_alg") != "hmac-sha256":
        raise ReceiptVerificationError("local sandbox receipt requires hmac-sha256 signature")
    sig = evidence.get("signature")
    if not isinstance(sig, str) or not _HEX64_RE.fullmatch(sig):
        raise ReceiptVerificationError("local sandbox receipt signature is malformed")
    key = _check_hmac_key(hmac_key)
    expected_sig = hmac.new(key, canonical_bytes(_unsigned_receipt_body(data)), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise ReceiptVerificationError("local sandbox receipt HMAC signature verification failed")
    sandbox_mode = policy.get("sandbox_mode")
    if sandbox_mode not in ("strict", "test_hook") or tested.get("sandbox_mode") != sandbox_mode:
        raise ReceiptVerificationError("local sandbox receipt has invalid sandbox_mode")
    if require_strict_sandbox:
        if sandbox_mode != "strict":
            raise ReceiptVerificationError("local sandbox receipt was not produced in strict sandbox mode")
        if type(tested.get("exit_code")) is not int or tested.get("exit_code") != 0:
            raise ReceiptVerificationError("local sandbox receipt lacks verified zero exit code")
        enforced = evidence.get("controls_enforced")
        if not isinstance(enforced, list) or not REQUIRED_STRICT_CONTROLS <= set(enforced):
            raise ReceiptVerificationError(
                "local sandbox receipt lacks affirmative strict isolation controls"
            )
    if not _HEX64_RE.fullmatch(str(candidate.get("digest", ""))):
        raise ReceiptVerificationError("local sandbox receipt missing valid candidate digest")
    if evidence.get("candidate_digest") != candidate.get("digest"):
        raise ReceiptVerificationError("local sandbox receipt candidate digest mismatch")
    if not integration.get("cas_verified") or integration.get("old_oid") != base.get("oid") or integration.get("new_oid") != candidate.get("oid"):
        raise ReceiptVerificationError("local sandbox receipt CAS integration mismatch")
    return True


class ForgeAdapter(ABC):
    """Abstract forge adapter separating provider mechanics from queue receipts."""

    provider: str

    @property
    @abstractmethod
    def target_branch(self):
        raise NotImplementedError

    @abstractmethod
    def receipt_kind(self):
        raise NotImplementedError


class GitHubForgeAdapter(ForgeAdapter):
    """GitHub.com and GitHub Enterprise Server (GHES) forge adapter.

    Supports configurable HTTPS API base URL, configurable target branch, and
    both org and personal account repositories while preserving replica
    authority fencing hooks.
    """

    provider = "github"

    def __init__(self, api_base_url="https://api.github.com", *, repo, target_branch="main",
                 client=None, replica_fence=None, main_ruleset=None, freeze_ruleset=None,
                 required_check="Agent workflow candidate"):
        self.api_base_url = validate_github_api_url(api_base_url)
        self.repo = validate_repo_slug(repo)
        self._target_branch = validate_target_branch(target_branch)
        self.owner, self.name = self.repo.split("/", 1)
        self.local = is_loopback_api_url(self.api_base_url)
        self.client = client
        self.replica_fence = replica_fence
        self.main_ruleset = main_ruleset
        self.freeze_ruleset = freeze_ruleset
        self.required_check = required_check

    @property
    def target_branch(self):
        return self._target_branch

    @property
    def target_ref(self):
        return target_ref(self._target_branch)

    def receipt_kind(self):
        return GITHUB_RECEIPT_KIND

    def graphql_url(self):
        return github_graphql_url(self.api_base_url)

    def git_origin(self, test_git_remote=None):
        if self.local:
            if not test_git_remote:
                raise ValueError("a test Git remote is required with a loopback API fixture")
            return test_git_remote
        if test_git_remote:
            raise ValueError("a test Git remote is allowed only with a loopback API fixture")
        return github_git_origin(self.api_base_url, self.repo)

    def ensure_replica_fenced(self):
        if self.replica_fence is not None:
            self.replica_fence()

    def build_receipt(self, legacy_receipt):
        if legacy_receipt.get("repository") != self.repo:
            raise ReceiptVerificationError("legacy GitHub receipt repository differs from adapter repository")
        return VerifiedIntegrationReceipt.from_github_legacy(
            legacy_receipt,
            api_base_url=self.api_base_url,
            target_branch=self._target_branch,
            main_ruleset=self.main_ruleset,
            freeze_ruleset=self.freeze_ruleset,
            required_check=self.required_check,
        )


def _clean_git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
        LC_ALL="C",
        PATH=os.environ.get("PATH", "/usr/bin:/bin"),
    )
    return env


def _run_git(cwd, *args, check=True, timeout=90):
    env = _clean_git_env()
    result = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=lit-local-forge",
         "-c", "user.email=local-forge@invalid", *args],
        cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if check and result.returncode != 0:
        raise ForgeError(f"git {args[0]} failed (exit {result.returncode}): {result.stderr.strip()[:400]}")
    return result


def _candidate_tree_entries(repo_dir, candidate_tree, *, strict_sandbox=False):
    # Read raw bytes so Python universal-newline decoding cannot rewrite filenames.
    res = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "ls-tree", "-r", "-z", candidate_tree],
        cwd=str(repo_dir), env=_clean_git_env(), stdin=subprocess.DEVNULL,
        capture_output=True, text=False, timeout=90, check=False,
    )
    if res.returncode != 0:
        raise ForgeError(f"git ls-tree failed (exit {res.returncode})")
    entries = []
    for raw in res.stdout.split(b"\0"):
        if not raw:
            continue
        header, _, raw_path = raw.partition(b"\t")
        if b"\r" in raw_path or b"\n" in raw_path:
            raise ForgeError("candidate tree path contains forbidden newline characters")
        try:
            rel_path = raw_path.decode("utf-8")
            parts = header.decode("ascii").split()
        except UnicodeDecodeError as error:
            raise ForgeError("candidate tree contains non-UTF-8 path") from error
        if len(parts) != 3 or parts[1] != "blob":
            raise ForgeError(f"unsupported non-blob candidate tree entry: {rel_path}")
        mode, _, oid = parts
        if mode not in ("100644", "100755"):
            raise ForgeError(f"unsupported candidate tree entry mode {mode} for {rel_path}")
        if not _HEX40_RE.fullmatch(oid):
            raise ForgeError("invalid blob OID in candidate tree")
        if not rel_path or rel_path.startswith("/") or "\\" in rel_path or "\0" in rel_path:
            raise ForgeError(f"unsafe candidate path: {rel_path}")
        segments = rel_path.split("/")
        if any(seg in ("", ".", "..") for seg in segments):
            raise ForgeError(f"unsafe candidate path component: {rel_path}")
        if strict_sandbox and (
            any(seg in SANDBOX_SKIP_DIRS for seg in segments)
            or segments[-1] == ".sandbox.toml"
        ):
            raise ForgeError(
                f"candidate path {rel_path} conflicts with strict sandbox reserved metadata or skip list"
            )
        entries.append((rel_path, mode, oid))
    entries.sort(key=lambda item: item[0])
    return entries


def _materialize_verified_tree(clone_dir, entries, dest_dir):
    expected_digests = {}
    for rel_path, mode, oid in entries:
        blob = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "cat-file", "blob", oid],
            cwd=str(clone_dir), env=_clean_git_env(),
            capture_output=True, timeout=60, check=False,
        )
        if blob.returncode != 0:
            raise ForgeError(f"failed to read candidate blob {oid}")
        target = dest_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
        fd = os.open(target, flags, 0o755 if mode == "100755" else 0o644)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(blob.stdout)
        except BaseException:
            raise
        expected_digests[rel_path] = sha256_hex(blob.stdout)
    return expected_digests


def _verify_tree_digests(root_dir, expected_digests, *, ignore_sandbox_meta=False):
    actual = {}
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if d != ".lit"]
        for name in filenames:
            if ignore_sandbox_meta and Path(dirpath) == root_dir and name == ".sandbox.toml":
                continue
            full = Path(dirpath) / name
            info = full.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise VerificationFailedError(f"unexpected non-regular file in verification tree: {full}")
            rel = full.relative_to(root_dir).as_posix()
            actual[rel] = sha256_hex(full.read_bytes())
    if actual != expected_digests:
        raise VerificationFailedError("verification tree bytes do not match candidate commit tree")


def _candidate_tree_digest(repo_dir, base_oid, proposal_oid, candidate_commit, candidate_tree):
    listing = _run_git(repo_dir, "ls-tree", "-r", "-z", candidate_tree).stdout
    entries = sorted(part for part in listing.split("\0") if part)
    payload = {
        "base_oid": base_oid,
        "proposal_oid": proposal_oid,
        "candidate_commit": candidate_commit,
        "candidate_tree": candidate_tree,
        "tree_entries_sha256": sha256_hex("\n".join(entries)),
    }
    return sha256_hex(canonical_bytes(payload))


class LocalSandboxForgeAdapter(ForgeAdapter):
    """Zero-GitHub local forge adapter with strict sandbox verification and CAS ref updates.

    Materializes the exact pinned merge candidate in a temporary clone, executes
    the configured verification command inside `lit sandbox run --strict` (or an
    explicitly opted-in test hook), verifies the candidate digest remained
    unchanged, atomically CAS-updates refs/heads/<target_branch> against the
    unchanged base OID, and emits an HMAC-SHA256 signed local receipt.
    """

    provider = "local_sandbox"

    def __init__(self, repo_path, *, hmac_key, verify_command=None, lit_binary=None,
                 target_branch="main", policy_id="local-strict-v1",
                 test_runner=None, allow_test_hook=False, timeout_seconds=120):
        self.repo_path = Path(repo_path)
        if self.repo_path.is_symlink() or not self.repo_path.is_dir():
            raise ValueError("local forge repo_path must be an existing non-symlink directory")
        self.repo_path = self.repo_path.resolve(strict=True)
        self.hmac_key = _check_hmac_key(hmac_key)
        self._target_branch = validate_target_branch(target_branch)
        if not isinstance(policy_id, str) or not policy_id or len(policy_id) > 128:
            raise ValueError("policy_id must be a non-empty string up to 128 chars")
        self.policy_id = policy_id
        self.timeout_seconds = float(timeout_seconds)
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if test_runner is not None:
            if not allow_test_hook:
                raise ValueError("test_runner requires allow_test_hook=True")
            if not callable(test_runner):
                raise ValueError("test_runner must be callable")
            self.test_runner = test_runner
            self.sandbox_mode = "test_hook"
            self.verify_command = tuple(verify_command or ("test-hook",))
            self.lit_binary = None
        else:
            if not verify_command or not isinstance(verify_command, (list, tuple)) or not all(
                    isinstance(arg, str) and arg for arg in verify_command):
                raise ValueError("strict sandbox adapter requires a non-empty verify_command sequence")
            if not lit_binary:
                raise ValueError("strict sandbox adapter requires lit_binary")
            resolved = Path(lit_binary).resolve(strict=True)
            if not resolved.is_file():
                raise ValueError("lit_binary must be an existing file")
            self.lit_binary = resolved
            self.verify_command = tuple(verify_command)
            self.test_runner = None
            self.sandbox_mode = "strict"
        self._lock_path = self.repo_path.parent / f".{self.repo_path.name}.lit-local-forge.lock"

    @property
    def target_branch(self):
        return self._target_branch

    @property
    def target_ref(self):
        return target_ref(self._target_branch)

    def receipt_kind(self):
        return LOCAL_SANDBOX_RECEIPT_KIND

    @contextmanager
    def _repo_lock(self):
        fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _current_target_oid(self):
        res = _run_git(self.repo_path, "rev-parse", "--verify", self.target_ref, check=False)
        if res.returncode != 0:
            raise StaleBaseError(f"target ref {self.target_ref} not found")
        oid = res.stdout.strip()
        if not _HEX40_RE.fullmatch(oid):
            raise ForgeError("target ref does not resolve to a valid commit OID")
        return oid

    def _ensure_commit(self, oid, label):
        if not isinstance(oid, str) or not _HEX40_RE.fullmatch(oid):
            raise ValueError(f"{label} must be a full 40-hex commit OID")
        res = _run_git(self.repo_path, "cat-file", "-t", oid, check=False)
        if res.returncode != 0 or res.stdout.strip() != "commit":
            raise ForgeError(f"{label} commit {oid} is not present in repository")
        return oid

    def _run_strict_sandbox(self, work_dir, expected_digests):
        sandbox_name = f"verify-{os.getpid()}-{int(time.time() * 1000)}"
        # Initialize a minimal local Lit repo inside the materialized candidate
        # directory (outside the target repo) so `lit sandbox run --strict`
        # confines execution to the exact candidate tree.
        def lit_cmd(*args, allow_fail=False):
            result = subprocess.run(
                [str(self.lit_binary), "--json", *args],
                cwd=str(work_dir), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=self.timeout_seconds, check=False,
            )
            if not allow_fail and result.returncode != 0:
                raise VerificationFailedError(
                    f"lit {args[0]} failed (exit {result.returncode}): {(result.stderr or result.stdout)[:400]}"
                )
            return result

        lit_cmd("init")
        lit_cmd("add", ".")
        lit_cmd("commit", "-m", "sandbox candidate")
        init_res = lit_cmd("sandbox", "init", sandbox_name)
        try:
            init_body = json.loads(init_res.stdout)
            sandbox_path = Path(init_body["path"])
            _verify_tree_digests(sandbox_path, expected_digests, ignore_sandbox_meta=True)
            res = lit_cmd("sandbox", "run", sandbox_name, "--strict", "--", *self.verify_command, allow_fail=True)
            if res.returncode != 0:
                raise VerificationFailedError(f"strict sandbox execution failed (exit {res.returncode})")
            try:
                body = json.loads(res.stdout)
            except json.JSONDecodeError as error:
                raise VerificationFailedError("strict sandbox returned invalid JSON") from error
            if body.get("status") != "ok":
                raise VerificationFailedError("strict sandbox reported non-ok status")
            if type(body.get("exit_code")) is not int or body.get("exit_code") != 0:
                raise VerificationFailedError(f"verification command exited with {body.get('exit_code')}")
            unenforced = body.get("controls_unenforced")
            if unenforced not in (None, []):
                raise VerificationFailedError("strict sandbox reported unenforced controls")
            enforced = body.get("controls_enforced")
            if not isinstance(enforced, list) or not REQUIRED_STRICT_CONTROLS <= set(enforced):
                raise VerificationFailedError(
                    "strict sandbox did not affirmatively report all required isolation controls"
                )
            output_text = body.get("output") or ""
            return {
                "exit_code": 0,
                "output_sha256": sha256_hex(output_text),
                "controls_enforced": list(enforced),
            }
        finally:
            lit_cmd("sandbox", "destroy", sandbox_name, allow_fail=True)

    def _verify_candidate(self, work_dir, candidate_commit, candidate_tree, candidate_digest, expected_digests):
        if self.sandbox_mode == "test_hook":
            result = self.test_runner(Path(work_dir), {
                "candidate_commit": candidate_commit,
                "candidate_tree": candidate_tree,
                "candidate_digest": candidate_digest,
                "target_branch": self._target_branch,
                "verify_command": list(self.verify_command),
            })
            if not isinstance(result, dict):
                raise VerificationFailedError("test_runner must return a dict with exit_code")
            exit_code = result.get("exit_code")
            if exit_code != 0:
                raise VerificationFailedError(f"test_runner verification failed (exit {exit_code})")
            return {
                "exit_code": 0,
                "output_sha256": sha256_hex(str(result.get("output", ""))),
                "controls_enforced": [],
            }
        return self._run_strict_sandbox(work_dir, expected_digests)

    def integrate_proposal(self, *, base_oid, proposal_oid, proposal_id,
                           proposal_branch="", proposal_author="local-agent"):
        """Materialize, verify, CAS-update target_branch, and sign a local receipt."""
        self._ensure_commit(base_oid, "base_oid")
        self._ensure_commit(proposal_oid, "proposal_oid")
        if not isinstance(proposal_id, (str, int)) or str(proposal_id) == "":
            raise ValueError("proposal_id must be non-empty")

        with self._repo_lock():
            observed_base = self._current_target_oid()
            if observed_base != base_oid:
                raise StaleBaseError(
                    f"target {self.target_ref} is at {observed_base}, expected pinned base {base_oid}"
                )

            with tempfile.TemporaryDirectory(prefix="lit-local-forge-") as tmp:
                clone_dir = Path(tmp) / "candidate"
                _run_git(
                    tmp, "clone", "--no-hardlinks", "--no-checkout", "--quiet",
                    str(self.repo_path), str(clone_dir),
                )
                _run_git(clone_dir, "checkout", "--detach", "--quiet", base_oid)
                _run_git(clone_dir, "fetch", "--no-tags", "--quiet", str(self.repo_path), proposal_oid)
                merge = _run_git(
                    clone_dir, "merge", "--no-ff", "--no-edit", "--quiet", proposal_oid,
                    check=False,
                )
                if merge.returncode != 0:
                    _run_git(clone_dir, "merge", "--abort", check=False)
                    raise MergeConflictError(f"proposal {proposal_oid} conflicts with base {base_oid}")

                candidate_commit = _run_git(clone_dir, "rev-parse", "HEAD").stdout.strip()
                candidate_tree = _run_git(clone_dir, "rev-parse", "HEAD^{tree}").stdout.strip()
                parents = _run_git(clone_dir, "rev-list", "--parents", "-n", "1", candidate_commit).stdout.split()[1:]
                if parents != [base_oid, proposal_oid]:
                    raise ForgeError("materialized merge candidate has unexpected parents")

                # Materialize exact Git blob bytes directly (no git archive export-ignore/export-subst)
                # and reject unsupported entries or directories skipped by `lit sandbox init`.
                entries = _candidate_tree_entries(
                    clone_dir, candidate_tree, strict_sandbox=(self.sandbox_mode == "strict")
                )
                digest_before = _candidate_tree_digest(
                    clone_dir, base_oid, proposal_oid, candidate_commit, candidate_tree
                )
                verify_dir = Path(tmp) / "verify-tree"
                verify_dir.mkdir(mode=0o700)
                expected_digests = _materialize_verified_tree(clone_dir, entries, verify_dir)
                _verify_tree_digests(verify_dir, expected_digests)
                verify_meta = self._verify_candidate(
                    verify_dir, candidate_commit, candidate_tree, digest_before, expected_digests
                )
                _verify_tree_digests(verify_dir, expected_digests)

                # Confirm the candidate commit/tree objects were not mutated during verification.
                post_commit = _run_git(clone_dir, "rev-parse", "HEAD").stdout.strip()
                post_tree = _run_git(clone_dir, "rev-parse", "HEAD^{tree}").stdout.strip()
                digest_after = _candidate_tree_digest(
                    clone_dir, base_oid, proposal_oid, post_commit, post_tree
                )
                if digest_after != digest_before:
                    raise VerificationFailedError("candidate tree digest changed during verification")

                # Re-check target ref and import the candidate object WITHOUT moving any branch ref.
                if self._current_target_oid() != base_oid:
                    raise StaleBaseError(
                        f"target {self.target_ref} moved during verification (expected {base_oid})"
                    )
                _run_git(self.repo_path, "fetch", "--no-tags", "--quiet", str(clone_dir), candidate_commit)

                # Atomic Compare-And-Swap ref update against the unchanged base OID.
                cas = _run_git(
                    self.repo_path, "update-ref", self.target_ref, candidate_commit, base_oid,
                    check=False,
                )
                if cas.returncode != 0:
                    raise StaleBaseError(
                        f"CAS update of {self.target_ref} from {base_oid} to {candidate_commit} failed"
                    )

        cmd_sha256 = sha256_hex(canonical_bytes(list(self.verify_command)))
        unsigned = {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "receipt_kind": LOCAL_SANDBOX_RECEIPT_KIND,
            "provider": "local_sandbox",
            "base": {"ref": self.target_ref, "oid": base_oid},
            "proposal": {
                "id": proposal_id,
                "head": proposal_oid,
                "branch": proposal_branch,
                "author": proposal_author,
            },
            "candidate": {
                "oid": candidate_commit,
                "tree": candidate_tree,
                "digest": digest_before,
            },
            "tested_identity": {
                "kind": "local_sandbox_verification",
                "command_sha256": cmd_sha256,
                "sandbox_mode": self.sandbox_mode,
                "exit_code": verify_meta["exit_code"],
            },
            "integration_identity": {
                "ref": self.target_ref,
                "old_oid": base_oid,
                "new_oid": candidate_commit,
                "cas_verified": True,
            },
            "policy_identity": {
                "provider": "local_sandbox",
                "repository": str(self.repo_path),
                "target_branch": self._target_branch,
                "policy_id": self.policy_id,
                "sandbox_mode": self.sandbox_mode,
                "verify_command_sha256": cmd_sha256,
            },
            "evidence": {
                "provider": "local_sandbox",
                "candidate_digest": digest_before,
                "verify_output_sha256": verify_meta["output_sha256"],
                "controls_enforced": verify_meta["controls_enforced"],
            },
            "verified_at": time.time(),
        }
        return sign_local_receipt(unsigned, self.hmac_key)
