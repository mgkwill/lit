"""Centralized SQLite schema initialization, busy timeout, and mutation revision tracking.

SQLite WAL mode is intentionally NOT used. Authority state relies on rollback
journal mode with synchronous=FULL so sidecars (-wal, -shm, -journal) remain
detectable and rejected by checkpoint, replica, and failover invariants.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

_ASCII_UINT_RE = re.compile(r'^[0-9]+$')

SCHEMA_VERSION = 3
CORE_SCHEMA_VERSION = 1
BUSY_TIMEOUT_MS = 5000

CORE_TABLES = (
    'metadata',
    'proposals',
    'actions',
    'integrations',
    'events',
    'tasks',
    'claims',
    'task_dependencies',
    'task_path_hints',
)

ADMISSION_TABLES = (
    'publication_jobs',
    'registration_jobs',
    'publication_heads',
)

ARTIFACT_TABLES = (
    'artifact_manifests',
)

BROKER_TABLES = CORE_TABLES + ('publications',) + ADMISSION_TABLES + ARTIFACT_TABLES

SIDECAR_SUFFIXES = ('-wal', '-shm', '-journal')

_CORE_DDL = """
CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS proposals (
    number INTEGER PRIMARY KEY, spec TEXT NOT NULL, phase TEXT NOT NULL,
    stale_since REAL, entry_id TEXT);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY, number INTEGER NOT NULL, kind TEXT NOT NULL,
    status TEXT NOT NULL, entry_id TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS integrations (
    number INTEGER PRIMARY KEY, receipt TEXT, reason TEXT, retry_after REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, number INTEGER, kind TEXT NOT NULL,
    data TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(task TEXT PRIMARY KEY, generation INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS claims(
    claim TEXT PRIMARY KEY, task TEXT NOT NULL, generation INTEGER NOT NULL,
    owner TEXT NOT NULL, base TEXT NOT NULL, phase TEXT NOT NULL,
    proposal INTEGER UNIQUE, request TEXT UNIQUE NOT NULL, request_spec TEXT NOT NULL,
    UNIQUE(task,generation));
CREATE TABLE IF NOT EXISTS task_dependencies(
    task TEXT NOT NULL, prerequisite TEXT NOT NULL, PRIMARY KEY(task,prerequisite));
CREATE TABLE IF NOT EXISTS task_path_hints(
    task TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY(task,path));
"""

_PUBLICATION_DDL = """
CREATE TABLE IF NOT EXISTS publications(
    claim TEXT PRIMARY KEY, request TEXT UNIQUE NOT NULL,
    digest TEXT NOT NULL, phase TEXT NOT NULL, receipt TEXT);
"""

_ADMISSION_DDL = """
CREATE TABLE IF NOT EXISTS publication_jobs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, claim TEXT UNIQUE NOT NULL,
    owner TEXT NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL,
    phase TEXT NOT NULL, error TEXT, next_at REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS registration_jobs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, claim TEXT UNIQUE NOT NULL,
    owner TEXT NOT NULL, spec TEXT NOT NULL, phase TEXT NOT NULL, error TEXT);
CREATE TABLE IF NOT EXISTS publication_heads(
    claim TEXT PRIMARY KEY, head TEXT NOT NULL);
"""

_ARTIFACT_DDL = """
CREATE TABLE IF NOT EXISTS artifact_manifests(
    artifact_id TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL,
    sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
    commit_count INTEGER NOT NULL DEFAULT 1, metadata TEXT NOT NULL,
    phase TEXT NOT NULL, created_at REAL NOT NULL, claim TEXT,
    UNIQUE(owner, sha256));
"""

_BUMP_SQL = (
    "INSERT INTO metadata(key, value) VALUES ('mutation_revision', '1') "
    "ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(metadata.value AS INTEGER) + 1 AS TEXT);"
)


def _expected_triggers(table):
    if table == 'metadata':
        return {
            f'tr_mutrev_{table}_ins': (
                "CREATE TRIGGER tr_mutrev_metadata_ins AFTER INSERT ON metadata "
                "WHEN NEW.key != 'mutation_revision' BEGIN " + _BUMP_SQL + " END"
            ),
            f'tr_mutrev_{table}_upd': (
                "CREATE TRIGGER tr_mutrev_metadata_upd AFTER UPDATE ON metadata "
                "WHEN NEW.key != 'mutation_revision' OR OLD.key != 'mutation_revision' BEGIN " + _BUMP_SQL + " END"
            ),
            f'tr_mutrev_{table}_del': (
                "CREATE TRIGGER tr_mutrev_metadata_del AFTER DELETE ON metadata "
                "WHEN OLD.key != 'mutation_revision' BEGIN " + _BUMP_SQL + " END"
            ),
        }
    return {
        f'tr_mutrev_{table}_ins': (
            f"CREATE TRIGGER tr_mutrev_{table}_ins AFTER INSERT ON {table} BEGIN " + _BUMP_SQL + " END"
        ),
        f'tr_mutrev_{table}_upd': (
            f"CREATE TRIGGER tr_mutrev_{table}_upd AFTER UPDATE ON {table} BEGIN " + _BUMP_SQL + " END"
        ),
        f'tr_mutrev_{table}_del': (
            f"CREATE TRIGGER tr_mutrev_{table}_del AFTER DELETE ON {table} BEGIN " + _BUMP_SQL + " END"
        ),
    }


def _normalize_sql(sql):
    return ' '.join((sql or '').split()).rstrip(';')


def has_sidecars(db_path):
    path = Path(db_path)
    return any(os.path.lexists(path.with_name(path.name + suffix)) for suffix in SIDECAR_SUFFIXES)


def connect(root, *, readonly=False):
    root = Path(root)
    if readonly:
        path = (root / 'queue.sqlite').resolve()
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    else:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root.chmod(0o700)
        db_path = root / 'queue.sqlite'
        db = sqlite3.connect(db_path)
        if db_path.exists() and not db_path.is_symlink():
            db_path.chmod(0o600)
    db.row_factory = sqlite3.Row
    db.execute(f'PRAGMA busy_timeout={BUSY_TIMEOUT_MS}')
    if not readonly:
        db.execute('PRAGMA synchronous=FULL')
    return db


def read_journal_mode(db):
    row = db.execute('PRAGMA journal_mode').fetchone()
    return row[0].lower() if row and row[0] else ''


def read_user_version(db):
    row = db.execute('PRAGMA user_version').fetchone()
    return int(row[0]) if row else 0


def read_schema_version(db):
    try:
        row = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
    except sqlite3.OperationalError:
        return None
    if not row:
        return None
    try:
        return int(row[0])
    except (TypeError, ValueError):
        return None


def read_mutation_revision(db):
    try:
        row = db.execute("SELECT value FROM metadata WHERE key='mutation_revision'").fetchone()
    except sqlite3.OperationalError:
        return None
    if not row or not isinstance(row[0], str) or not _ASCII_UINT_RE.fullmatch(row[0]):
        return None
    return int(row[0])


def read_mutation_revision_strict(db):
    """Return int revision, None ONLY if table/row is absent, or raise on malformed/unreadable data."""
    if not _table_exists(db, 'metadata'):
        return None
    row = db.execute("SELECT value FROM metadata WHERE key='mutation_revision'").fetchone()
    if not row:
        return None
    if not isinstance(row[0], str) or not _ASCII_UINT_RE.fullmatch(row[0]):
        raise ValueError('malformed mutation_revision')
    return int(row[0])


def read_mutation_revision_path_strict(db_path):
    path = Path(db_path)
    if not path.is_file():
        return None
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute(f'PRAGMA busy_timeout={BUSY_TIMEOUT_MS}')
        return read_mutation_revision_strict(db)


def read_mutation_revision_path(db_path):
    path = Path(db_path)
    if not path.is_file():
        return None
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute(f'PRAGMA busy_timeout={BUSY_TIMEOUT_MS}')
        return read_mutation_revision(db)


def logical_digest(db_path):
    """Compute a deterministic SHA-256 over SQLite schema and table rows.

    Ignores physical page/header differences produced by sqlite3.backup() so
    equal-revision checkpoints can distinguish harmless rewrites from divergence.
    """
    path = Path(db_path)
    hasher = hashlib.sha256()
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        db.execute(f'PRAGMA busy_timeout={BUSY_TIMEOUT_MS}')
        schema_rows = db.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ).fetchall()
        hasher.update(json.dumps(schema_rows, separators=(',', ':')).encode('utf-8'))
        hasher.update(b'\n')
        tables = [
            name for (name,) in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        for table in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            hasher.update(table.encode('utf-8'))
            hasher.update(b'\n')
            rows = []
            for row in db.execute(f'SELECT * FROM {quoted}'):
                encoded = []
                for col in row:
                    if isinstance(col, bytes):
                        encoded.append({'b': col.hex()})
                    else:
                        encoded.append(col)
                rows.append(json.dumps(encoded, sort_keys=True, separators=(',', ':')))
            for line in sorted(rows):
                hasher.update(line.encode('utf-8'))
                hasher.update(b'\n')
    return hasher.hexdigest()


def bump_mutation_revision(db):
    db.execute(_BUMP_SQL)


def _install_triggers(db, tables, *, treat_missing_as_repair=False):
    existing_tables = {
        name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    existing_triggers = {
        name: sql
        for name, sql in db.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'")
    }
    repaired = False
    for table in tables:
        if table not in existing_tables:
            continue
        for tname, expected_sql in _expected_triggers(table).items():
            actual_sql = existing_triggers.get(tname)
            if actual_sql is None or _normalize_sql(actual_sql) != _normalize_sql(expected_sql):
                db.execute(f'DROP TRIGGER IF EXISTS {tname}')
                db.execute(expected_sql)
                if actual_sql is not None or treat_missing_as_repair:
                    repaired = True
    return repaired


def _ensure_metadata_defaults(db, version):
    db.execute("INSERT OR IGNORE INTO metadata(key, value) VALUES ('mutation_revision', '0')")
    current = read_schema_version(db)
    if current is None:
        db.execute("INSERT INTO metadata(key, value) VALUES ('schema_version', ?)", (str(version),))
    elif current < version:
        db.execute("UPDATE metadata SET value=? WHERE key='schema_version'", (str(version),))


def _needs_trigger_install(db, tables):
    existing_tables = {
        name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    existing_triggers = {
        name: sql
        for name, sql in db.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'")
    }
    for table in tables:
        if table not in existing_tables:
            return True
        for tname, expected_sql in _expected_triggers(table).items():
            actual_sql = existing_triggers.get(tname)
            if actual_sql is None or _normalize_sql(actual_sql) != _normalize_sql(expected_sql):
                return True
    return False


def initialize_core(db):
    """Initialize core coordinator + ownership tables and mutation triggers once."""
    if read_journal_mode(db) == 'wal':
        raise ValueError('SQLite WAL mode is not permitted for broker authority state')
    current_user_ver = read_user_version(db)
    current_schema_ver = read_schema_version(db)
    if (current_user_ver >= CORE_SCHEMA_VERSION
            and current_schema_ver is not None
            and current_schema_ver >= CORE_SCHEMA_VERSION
            and not _needs_trigger_install(db, CORE_TABLES)):
        return
    with db:
        db.executescript(_CORE_DDL)
        _ensure_metadata_defaults(db, CORE_SCHEMA_VERSION)
        repaired = _install_triggers(
            db, CORE_TABLES, treat_missing_as_repair=(current_schema_ver is not None)
        )
        if repaired:
            bump_mutation_revision(db)
        if current_user_ver < CORE_SCHEMA_VERSION:
            db.execute(f'PRAGMA user_version={CORE_SCHEMA_VERSION}')


def initialize_admission(db):
    """Initialize admission tables and attach mutation triggers to existing broker tables."""
    if read_journal_mode(db) == 'wal':
        raise ValueError('SQLite WAL mode is not permitted for broker authority state')
    existing_schema = read_schema_version(db)
    existing_tables = {
        name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    with db:
        db.executescript(_ADMISSION_DDL)
        db.executescript(_ARTIFACT_DDL)
        if existing_schema is None and _table_exists(db, 'metadata'):
            db.execute("INSERT OR IGNORE INTO metadata(key, value) VALUES ('mutation_revision', '0')")
        preexisting = tuple(t for t in ('publications',) + ADMISSION_TABLES + ARTIFACT_TABLES if t in existing_tables)
        fresh = tuple(t for t in ('publications',) + ADMISSION_TABLES + ARTIFACT_TABLES if t not in existing_tables)
        repaired_old = _install_triggers(db, preexisting, treat_missing_as_repair=(existing_schema is not None))
        repaired_new = _install_triggers(db, fresh, treat_missing_as_repair=(existing_schema is not None))
        if (repaired_old or repaired_new) and _table_exists(db, 'metadata'):
            bump_mutation_revision(db)


def _table_exists(db, table):
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone() is not None


def initialize_broker(db):
    """Initialize full broker schema, triggers, and metadata under the exclusive authority lock."""
    if read_journal_mode(db) == 'wal':
        raise ValueError('SQLite WAL mode is not permitted for broker authority state')
    previous_version = read_schema_version(db)
    had_mutation_revision = read_mutation_revision(db) is not None
    existing_tables = {
        name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    with db:
        db.executescript(_CORE_DDL)
        db.executescript(_PUBLICATION_DDL)
        db.executescript(_ADMISSION_DDL)
        db.executescript(_ARTIFACT_DDL)
        _ensure_metadata_defaults(db, SCHEMA_VERSION)
        preexisting = tuple(t for t in BROKER_TABLES if t in existing_tables)
        fresh = tuple(t for t in BROKER_TABLES if t not in existing_tables)
        repaired_old = _install_triggers(db, preexisting, treat_missing_as_repair=(previous_version is not None))
        repaired_new = _install_triggers(db, fresh, treat_missing_as_repair=(previous_version is not None))
        # Advance mutation_revision when upgrading schema (including pre-versioned DBs
        # that already tracked mutation_revision) or repairing drifted/missing triggers
        # or recreating dropped tables so the next replica sync persists the repaired state.
        upgraded = (previous_version is not None and previous_version < SCHEMA_VERSION) or (
            previous_version is None and had_mutation_revision
        )
        if repaired_old or repaired_new or upgraded:
            bump_mutation_revision(db)
        if read_user_version(db) < SCHEMA_VERSION:
            db.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
    return read_mutation_revision(db)
