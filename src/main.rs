use clap::{Parser, Subcommand};
use lit::commands;
use lit::config;
use lit::core;
use lit::crypto;
use lit::errors;
use lit::formatter::{self, Format};
use lit::network;
use lit::ontology;
use lit::response;
use lit::{BisectCommands, ConfigCommands, RemoteCommands, StashCommands};
use std::process;

#[derive(Parser)]
#[command(name = "lit", version)]
#[command(about = "OpenLit - Version control for people and coding agents", long_about = None)]
struct Cli {
    /// Enable airgap mode (blocks all network protocols, allows only physical transports)
    #[arg(long, global = true)]
    airgapped: bool,

    /// Output as JSON (default for agents)
    #[arg(long, global = true)]
    json: bool,

    /// Output as human-readable text
    #[arg(long, global = true)]
    human: bool,

    /// Output format: json, human, msgpack
    #[arg(long, global = true, env = "LIT_OUTPUT", value_parser = ["json", "human", "text", "msgpack"])]
    output: Option<String>,

    /// Passphrase for encrypted repositories (avoids interactive prompt)
    #[arg(long, global = true, env = "LIT_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,

    /// Path to file containing passphrase (avoids interactive prompt)
    #[arg(long, global = true, env = "LIT_PASSPHRASE_FILE")]
    passphrase_file: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new OpenLit repository
    Init {
        /// Create a bare repository
        #[arg(long)]
        bare: bool,

        /// Enable AES-256-GCM at-rest encryption with a managed key
        #[arg(long)]
        encrypt: bool,

        /// Path to initialize (defaults to current directory)
        path: Option<String>,
    },

    /// Add file contents to the staging area
    Add {
        /// Files to add
        files: Vec<String>,
    },

    /// Record changes to the repository
    Commit {
        /// Commit message
        #[arg(short, long)]
        message: String,

        /// Author name (optional)
        #[arg(short, long)]
        author: Option<String>,

        /// Sign commit with persistent ML-DSA-87 signing key
        #[arg(long)]
        sign: bool,

        /// Signing key name (overrides default / LIT_SIGNING_KEY)
        #[arg(long, requires = "sign")]
        key: Option<String>,

        /// Use a one-shot ephemeral signing key (explicit opt-in only)
        #[arg(long, requires = "sign", conflicts_with = "key")]
        ephemeral: bool,
    },

    /// Show the working tree status
    Status,

    /// Show commit logs
    Log {
        /// Number of commits to show
        #[arg(short, long, default_value = "10")]
        count: usize,

        /// Show one line per commit
        #[arg(long)]
        oneline: bool,
    },

    /// List, create, rename, or delete branches
    Branch {
        /// Branch name to create, delete, or rename
        name: Option<String>,

        /// New branch name when renaming with -m
        new_name: Option<String>,

        /// Delete branch
        #[arg(short, long)]
        delete: bool,

        /// List all branches (including remotes)
        #[arg(short, long)]
        all: bool,

        /// Rename a branch
        #[arg(short = 'm', long = "move", conflicts_with = "delete")]
        rename: bool,
    },

    /// Switch branches or restore working tree files
    Checkout {
        /// Branch, commit, or ref to checkout
        #[arg(required_unless_present = "paths")]
        target: Option<String>,

        /// Create new branch
        #[arg(short, long)]
        b: bool,

        /// File paths to restore (after --)
        #[arg(last = true)]
        paths: Vec<String>,
    },

    /// Join two or more development histories together
    Merge {
        /// Branch to merge into current branch
        #[arg(required_unless_present = "abort")]
        branch: Option<String>,

        /// Merge strategy (recursive, ours, theirs)
        #[arg(long, default_value = "recursive")]
        strategy: Option<String>,

        /// Write conflict markers (<<<<<<<, =======, >>>>>>>) into conflicting UTF-8 text files
        #[arg(long)]
        markers: bool,

        /// Always create a merge commit even when a fast-forward is possible
        #[arg(long)]
        no_ff: bool,

        /// Refuse to merge unless a fast-forward is possible
        #[arg(long, conflicts_with = "no_ff")]
        ff_only: bool,

        /// Custom merge commit message
        #[arg(short, long)]
        message: Option<String>,

        /// Abort the active merge and restore its changes
        #[arg(long, conflicts_with_all = ["branch", "strategy", "markers", "no_ff", "ff_only", "message"])]
        abort: bool,

        /// Sign merge commit with persistent ML-DSA-87 signing key
        #[arg(long)]
        sign: bool,

        /// Signing key name (overrides default / LIT_SIGNING_KEY)
        #[arg(long, requires = "sign")]
        key: Option<String>,

        /// Use a one-shot ephemeral signing key (explicit opt-in only)
        #[arg(long, requires = "sign", conflicts_with = "key")]
        ephemeral: bool,
    },

    /// Resolve merge conflicts
    Resolve {
        /// File to resolve
        file: Option<String>,

        /// Resolution strategy (ours or theirs)
        #[arg(long)]
        strategy: Option<String>,

        /// Resolve all conflicting files
        #[arg(long)]
        all: bool,

        /// Accept manual working-tree edits after removing conflict markers
        #[arg(long, conflicts_with_all = ["strategy", "finish"])]
        manual: bool,

        /// Finalize merge after resolving all conflicts
        #[arg(long = "continue", visible_alias = "finish")]
        finish: bool,

        /// Abort the active merge and restore its changes
        #[arg(long, conflicts_with_all = ["file", "strategy", "all", "manual", "finish"])]
        abort: bool,
    },

    /// Show various types of objects
    Show {
        /// Object hash or reference
        object: String,
    },

    /// Manage set of tracked repositories
    Remote {
        #[command(subcommand)]
        command: Option<CliRemoteCommands>,
    },

    /// Update remote refs along with associated objects
    Push {
        /// Remote name
        remote: String,

        /// Branch name
        branch: String,

        /// Force push
        #[arg(short, long)]
        force: bool,
    },

    /// Fetch from and integrate with another repository
    Pull {
        /// Remote name
        remote: String,

        /// Branch name
        branch: String,
    },

    /// Download objects and refs from a remote repository
    Fetch {
        /// Remote name
        remote: String,

        /// Branch name (fetch all if omitted)
        branch: Option<String>,
    },

    /// Clone a repository into a new directory
    Clone {
        /// Repository URL (use git+https:// or git+ssh:// for authenticated Git)
        url: String,

        /// Directory name
        directory: Option<String>,
    },

    /// Show configuration settings
    Config {
        #[command(subcommand)]
        command: Option<CliConfigCommands>,
    },

    /// Show changes between commits, working tree, and index
    Diff {
        /// Show staged changes (index vs HEAD)
        #[arg(long)]
        staged: bool,

        /// Show diffstat summary only
        #[arg(long)]
        stat: bool,

        /// Show word-level inline diff
        #[arg(long)]
        word_diff: bool,

        /// First ref (commit or branch)
        ref1: Option<String>,

        /// Second ref (commit or branch, defaults to HEAD)
        ref2: Option<String>,
    },

    /// Create, list, delete, or verify tags
    Tag {
        /// Tag name (for create/delete/verify)
        name: Option<String>,

        /// Create annotated tag
        #[arg(short, long)]
        annotate: bool,

        /// Tag message (implies annotated)
        #[arg(short, long)]
        message: Option<String>,

        /// Delete a tag
        #[arg(short, long, conflicts_with = "verify")]
        delete: bool,

        /// Sign tag with post-quantum signature (ML-DSA-87)
        #[arg(long)]
        sign: bool,

        /// Verify tag signature
        #[arg(long, conflicts_with = "delete")]
        verify: bool,

        /// List all tags
        #[arg(short, long)]
        list: bool,

        /// Target commit (defaults to HEAD)
        #[arg(long)]
        commit: Option<String>,

        /// Use a one-shot ephemeral signing key (explicit opt-in only)
        #[arg(long, requires = "sign", conflicts_with = "key")]
        ephemeral: bool,

        /// Signing key name (overrides default / LIT_SIGNING_KEY)
        #[arg(long, requires = "sign")]
        key: Option<String>,

        /// Explicit operator allowed_signers path for --verify
        #[arg(long)]
        allowed_signers: Option<std::path::PathBuf>,
    },

    /// Manage ML-DSA-87 signing keys, trust store, and encryption recipients
    Key {
        #[command(subcommand)]
        command: CliKeyCommands,
    },

    /// Manage repository encryption lifecycle
    Encrypt {
        #[command(subcommand)]
        command: CliEncryptCommands,
    },

    /// Rotate encryption passphrase
    RotateKey,

    /// Inspect, copy, or roll back a native OpenLit repository migration
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    MigrateRepo {
        #[command(subcommand)]
        command: commands::migrate_repo::Action,
    },

    /// Create and inspect independent agent workspaces
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommands,
    },

    // --- Phase 1.5-1.8 ---
    /// Stash changes temporarily
    Stash {
        #[command(subcommand)]
        command: Option<CliStashCommands>,
    },

    /// Reset current HEAD to a specified state
    Reset {
        /// Target commit
        target: String,

        /// Keep changes in staging
        #[arg(long, conflicts_with = "hard")]
        soft: bool,

        /// Discard all changes
        #[arg(long, conflicts_with = "soft")]
        hard: bool,
    },

    /// Revert a commit by creating a new inverse commit
    Revert {
        /// Commit hash to revert
        target: String,
    },

    /// Apply a commit from another branch
    CherryPick {
        /// Commit hash to cherry-pick
        target: String,
    },

    /// Rebase current branch onto another base
    Rebase {
        /// Base branch or commit
        #[arg(required_unless_present_any = ["abort", "cont"])]
        base: Option<String>,

        /// Interactive rebase
        #[arg(short, long)]
        interactive: bool,

        /// Rebase onto a specific commit
        #[arg(long)]
        onto: Option<String>,

        /// Abort an in-progress rebase
        #[arg(long)]
        abort: bool,

        /// Continue a paused rebase
        #[arg(long = "continue")]
        cont: bool,
    },

    /// Show what revision and author last modified each line of a file
    Blame {
        /// File to blame
        file: String,
    },

    /// Binary search to find the commit that introduced a bug
    Bisect {
        #[command(subcommand)]
        command: Option<CliBisectCommands>,
    },

    /// Show reference log history
    Reflog {
        /// Reference name (default: HEAD)
        #[arg(long)]
        ref_name: Option<String>,

        /// Number of entries to show
        #[arg(short, long, default_value = "20")]
        count: usize,
    },

    // --- Phase 2: Agentic Features ---
    /// Execute multiple operations from JSONL stdin
    Batch {
        /// Stop on first failure
        #[arg(long)]
        atomic: bool,

        /// Roll back staged changes and commits if any operation fails
        #[arg(long, conflicts_with = "atomic")]
        rollback_on_error: bool,

        /// Validate without executing
        #[arg(long)]
        dry_run: bool,

        /// Exit with status 1 if any operation fails, after writing the batch result
        #[arg(long)]
        fail_on_error: bool,
    },

    /// Transaction operations (begin/commit/rollback)
    Tx {
        #[command(subcommand)]
        command: CliTxCommands,
    },

    /// Atomic add-all + commit in one step
    Snapshot {
        /// Commit message
        #[arg(short, long)]
        message: String,

        /// Author name
        #[arg(short, long)]
        author: Option<String>,

        /// Agent metadata as JSON string
        #[arg(long)]
        metadata: Option<String>,

        /// Sign snapshot commit with persistent ML-DSA-87 signing key
        #[arg(long)]
        sign: bool,

        /// Signing key name (overrides default / LIT_SIGNING_KEY)
        #[arg(long, requires = "sign")]
        key: Option<String>,

        /// Use a one-shot ephemeral signing key (explicit opt-in only)
        #[arg(long, requires = "sign", conflicts_with = "key")]
        ephemeral: bool,
    },

    /// Search file contents, commit messages, or metadata
    Search {
        /// Search query
        query: String,

        /// Search commit messages instead of files
        #[arg(long)]
        messages: bool,

        /// Search metadata (key=value)
        #[arg(long)]
        metadata: Option<String>,

        /// Maximum results
        #[arg(long, default_value = "100")]
        max_results: usize,
    },

    /// Monitor filesystem for changes (emit JSONL events)
    Watch {
        /// Debounce interval in milliseconds
        #[arg(long, default_value = "500")]
        debounce: u64,

        /// Filter pattern (glob)
        #[arg(long)]
        filter: Option<String>,
    },

    /// Run full repository integrity check
    Verify {
        /// Also verify the tamper-evident audit log
        #[arg(long)]
        audit: bool,

        /// Explicit operator allowed_signers path for signature trust checks
        #[arg(long)]
        allowed_signers: Option<std::path::PathBuf>,
    },

    /// Inspect and verify tamper-evident security audit logs
    Audit {
        #[command(subcommand)]
        command: CliAuditCommands,
    },

    // --- Phase 3: API Server & MCP ---
    /// Start the OpenLit REST API server
    Serve {
        /// Port to listen on (defaults to 9418 with --daemon, 3000 otherwise)
        #[arg(short, long)]
        port: Option<u16>,

        /// Host or IP address to bind (non-loopback requires --token)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Bearer token for authentication
        #[arg(long)]
        token: Option<String>,

        /// Authorized repository mapping (name=/path), repeatable
        #[arg(long = "repo")]
        repos: Vec<String>,

        /// Use stdio transport (for SSH pipe mode)
        #[arg(long)]
        stdio: bool,

        /// Run as lit:// protocol daemon (TCP, port 9418 default)
        #[arg(long)]
        daemon: bool,
    },

    /// Create, verify, or apply versioned offline airgap bundles
    Bundle {
        #[command(subcommand)]
        command: CliBundleCommands,
    },

    /// Start the MCP (Model Context Protocol) tool server
    McpServe {
        /// Use stdio transport (default)
        #[arg(long)]
        stdio: bool,

        /// Use HTTP transport on specified port
        #[arg(long)]
        port: Option<u16>,

        /// Bearer token for HTTP authentication
        #[arg(long)]
        token: Option<String>,

        /// Authorized repository mapping (name=/path), repeatable
        #[arg(long = "repo")]
        repos: Vec<String>,

        /// Allowed HTTP Origin header value, repeatable
        #[arg(long = "allowed-origin")]
        allowed_origins: Vec<String>,
    },

    /// Multi-agent swarm coordination
    Swarm {
        #[command(subcommand)]
        command: CliSwarmCommands,
    },

    // --- Phase 4: Git Interop ---
    /// Import a Git repository into OpenLit format
    ImportGit {
        /// Path to Git repository (directory containing .git)
        source: String,
    },

    /// Export a OpenLit repository to Git format
    ExportGit {
        /// Destination path for Git repository
        destination: String,
    },

    // --- Phase 5: Performance ---
    /// Garbage collection - pack loose objects
    Gc {
        /// Remove provably unreachable objects after marking from all roots
        #[arg(long)]
        prune: bool,

        /// Consolidate multiple packs into a single verified pack
        #[arg(long)]
        repack: bool,

        /// Report reachability and potential reclamation without mutating the repository
        #[arg(long)]
        dry_run: bool,
    },

    /// Large File Storage operations
    Lfs {
        #[command(subcommand)]
        command: CliLfsCommands,
    },
    /// Output the OpenLit ontology for agent discovery
    Ontology,
    /// Generate JSON Schema from the ontology for agent SDK discovery
    Schema {
        /// Optional command ID to generate schema for a single command
        #[arg(long)]
        command: Option<String>,
    },

    // --- Sandbox ---
    /// Run repos in an isolated sandbox (restricted filesystem, env, and network)
    Sandbox {
        #[command(subcommand)]
        command: SandboxCommands,
    },
}

#[derive(Subcommand)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
enum WorkspaceCommands {
    /// Create a private checkout at an exact OpenLit commit
    Create {
        destination: std::path::PathBuf,
        /// Full OpenLit commit ID
        #[arg(long)]
        base: String,
        /// Initial branch in the workspace
        #[arg(long, default_value = "main")]
        branch: String,
    },
    /// Show this workspace's pinned base and current HEAD
    Info,
    /// List pinned workspaces under a root directory
    List {
        /// Directory to scan for workspaces (defaults to repo parent)
        #[arg(long)]
        root: Option<std::path::PathBuf>,
    },
    /// Safely remove a pinned workspace directory
    Destroy {
        /// Workspace directory path to destroy
        path: std::path::PathBuf,
        /// Allow removing a dirty workspace or one with commits above its base
        #[arg(long)]
        force: bool,
    },
    /// Submit a pinned workspace proposal to the mTLS task broker
    Propose(Box<WorkspaceProposeArgs>),
}

#[derive(clap::Args)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct WorkspaceProposeArgs {
    /// Broker HTTPS origin URL
    #[arg(long)]
    broker_url: String,
    /// Optional standby broker HTTPS origin URL
    #[arg(long)]
    standby_url: Option<String>,
    /// Client mTLS certificate PEM path
    #[arg(long)]
    cert: std::path::PathBuf,
    /// Client mTLS private key PEM path (mode 0600 or 0400)
    #[arg(long)]
    key: std::path::PathBuf,
    /// Broker CA certificate PEM path
    #[arg(long)]
    ca: std::path::PathBuf,
    /// Workspace directory (defaults to current repo root)
    #[arg(long)]
    workspace: Option<std::path::PathBuf>,
    /// Assigned task name
    #[arg(long)]
    task: String,
    /// Assignment generation number
    #[arg(long)]
    generation: u64,
    /// 32-hex assignment claim ID
    #[arg(long)]
    claim: String,
    /// Full 40-hex Git base commit ID
    #[arg(long)]
    base: String,
    /// Idempotency request ID
    #[arg(long)]
    request: String,
    /// Private file containing the broker capability token
    #[arg(long)]
    capability_file: Option<std::path::PathBuf>,
    /// Environment variable containing the broker capability token
    #[arg(long)]
    capability_env: Option<String>,
    /// Read the broker capability token from stdin
    #[arg(long)]
    capability_stdin: bool,
    /// Do not wait for broker publication polling
    #[arg(long)]
    no_wait: bool,
}

#[derive(Subcommand)]
enum CliBundleCommands {
    /// Create a versioned airgap bundle
    Create {
        /// Output bundle file path
        file: String,
        /// Optional ref or incremental range (base..tip)
        range: Option<String>,
    },
    /// Verify bundle integrity, checksums, and prerequisites
    Verify {
        /// Bundle file path
        file: String,
    },
    /// Unbundle objects and refs offline into the current repository
    Unbundle {
        /// Bundle file path
        file: String,
        /// Allow non-fast-forward branch or existing tag updates
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum CliRemoteCommands {
    /// Add a remote
    Add {
        /// Remote name
        name: String,
        /// Remote URL (use git+https:// or git+ssh:// for authenticated Git)
        url: String,
    },

    /// Remove a remote
    Remove {
        /// Remote name
        name: String,
    },

    /// List remotes
    List {
        /// Show URLs
        #[arg(short, long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
enum CliAuditCommands {
    /// Verify the HMAC hash-chained audit log integrity
    Verify {
        /// Optional path to an audit log file (defaults to ~/.lit/audit.log)
        #[arg(long)]
        log: Option<String>,
    },
}

#[derive(Subcommand)]
enum CliConfigCommands {
    /// Show all configuration
    Show,

    /// Get a configuration value
    Get {
        /// Configuration key
        key: String,
    },

    /// Set a configuration value
    Set {
        /// Configuration key
        key: String,
        /// Configuration value
        value: String,
    },
}

#[derive(Subcommand)]
enum CliStashCommands {
    /// Save changes to stash
    Push {
        /// Stash message
        #[arg(short, long)]
        message: Option<String>,
    },
    /// Pop the latest stash entry
    Pop,
    /// Apply a stash entry without removing it
    Apply {
        /// Stash index
        index: Option<usize>,
    },
    /// List all stash entries
    List,
    /// Drop a stash entry
    Drop {
        /// Stash index
        index: Option<usize>,
    },
}

#[derive(Subcommand)]
enum CliBisectCommands {
    /// Start bisecting
    Start,
    /// Mark current commit as good
    Good {
        /// Commit hash
        commit: String,
    },
    /// Mark current commit as bad
    Bad {
        /// Commit hash
        commit: String,
    },
    /// End bisect session
    Reset,
}

#[derive(Subcommand)]
enum CliTxCommands {
    /// Begin a new transaction
    Begin,
    /// Commit the current transaction
    Commit,
    /// Rollback the current transaction
    Rollback,
}

#[derive(Subcommand)]
enum CliSwarmCommands {
    /// Register an agent in the swarm
    Register {
        /// Unique agent identifier
        agent_id: String,
    },
    /// Unregister an agent with no active leases
    Unregister {
        /// Unique agent identifier
        agent_id: String,
    },
    /// List registered agents
    List,
    /// Acquire exclusive file lease
    LeaseAcquire {
        /// Agent ID
        #[arg(long)]
        agent: String,
        /// File path to lease
        #[arg(long)]
        path: String,
        /// Lease duration in seconds
        #[arg(long, default_value = "300")]
        duration: u64,
    },
    /// Release a file lease
    LeaseRelease {
        /// Agent ID
        #[arg(long)]
        agent: String,
        /// File path to release
        #[arg(long)]
        path: String,
    },
    /// List all active leases
    LeaseList,
}

#[derive(Subcommand)]
enum CliKeyCommands {
    /// Generate a new encrypted ML-DSA-87 signing key
    Generate {
        /// Key identifier (stored in ~/.lit/signing-keys/<name>.key)
        #[arg(long, default_value = "default")]
        name: String,
        /// Set this key as the default signing key
        #[arg(long)]
        default: bool,
    },
    /// List local signing keys and their trust status
    List {
        /// Explicit operator allowed_signers path
        #[arg(long)]
        allowed_signers: Option<std::path::PathBuf>,
    },
    /// Export the public half of a signing key as JSON
    Export {
        /// Key name (defaults to configured default key)
        name: Option<String>,
    },
    /// Trust a signer public key in the operator allowed_signers store
    Trust {
        /// Signer identity label
        #[arg(long)]
        identity: String,
        /// Trust a key from ~/.lit/signing-keys by name
        #[arg(long)]
        local_key: Option<String>,
        /// Trust a raw hex-encoded ML-DSA-87 public key
        #[arg(long)]
        public_key: Option<String>,
        /// Trust a public key JSON/hex file
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Explicit operator allowed_signers path
        #[arg(long)]
        allowed_signers: Option<std::path::PathBuf>,
    },
    /// Revoke a signer in the operator allowed_signers store
    Revoke {
        /// Identity, full fingerprint, or >= 16-char fingerprint prefix
        selector: String,
        /// Optional revocation reason
        #[arg(long)]
        reason: Option<String>,
        /// Explicit operator allowed_signers path
        #[arg(long)]
        allowed_signers: Option<std::path::PathBuf>,
    },
    /// Enable encryption on an existing plaintext repository
    EnableEncryption,
    /// Add a wrapped-DEK recipient to the repository encryption key
    AddRecipient {
        /// Recipient identifier
        recipient: String,
    },
    /// Remove a wrapped-DEK recipient from the repository encryption key
    RemoveRecipient {
        /// Recipient identifier
        recipient: String,
    },
    /// List recipients configured in the repository encryption key
    ListRecipients,
}

#[derive(Subcommand)]
enum CliEncryptCommands {
    /// Enable encryption on an existing plaintext repository
    Enable,
}

#[derive(Subcommand)]
enum CliLfsCommands {
    /// Track file patterns for LFS
    Track {
        /// Glob patterns to track (e.g., "*.bin", "*.dat")
        patterns: Vec<String>,
    },
    /// Migrate existing large files to LFS
    Migrate {
        /// Size threshold in bytes (default: 10MB)
        #[arg(long)]
        threshold: Option<u64>,
    },
}

#[derive(Subcommand)]
enum SandboxCommands {
    /// Create a new sandbox from the current repo
    Init {
        /// Sandbox name (auto-generated if omitted)
        name: Option<String>,
    },
    /// Run a command inside a sandbox with restricted environment
    Run {
        /// Sandbox name
        name: String,
        /// Require OS-enforced filesystem confinement and deny network access
        #[arg(long)]
        strict: bool,
        /// Maximum wall-clock runtime in seconds (kills the process group on expiry)
        #[arg(long, value_name = "SECS")]
        timeout: Option<u64>,
        /// Maximum memory limit in megabytes (RLIMIT_AS on Linux, Job Object on Windows)
        #[arg(long, value_name = "MB")]
        max_memory: Option<u64>,
        /// Maximum process limit (RLIMIT_NPROC on Unix, Job Object on Windows)
        #[arg(long, value_name = "N")]
        max_pids: Option<u64>,
        /// Command and arguments to run (after --)
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Show added, modified, and deleted files/symlinks compared to the source repo
    Diff {
        /// Sandbox name
        name: String,
    },
    /// Safely promote verified sandbox changes back into the source repo
    Apply {
        /// Sandbox name
        name: String,
    },
    /// List all sandboxes
    List,
    /// Destroy a sandbox
    Destroy {
        /// Sandbox name
        name: String,
    },
}

fn main() {
    // Use a thread with a larger stack to avoid stack overflow in debug builds.
    // The Commands enum + route_request match arms produce large stack frames
    // that exceed the default 8 MB stack in unoptimized debug builds on Windows.
    const STACK_SIZE: usize = 16 * 1024 * 1024; // 16 MB

    let builder = std::thread::Builder::new()
        .name("lit-main".to_string())
        .stack_size(STACK_SIZE);

    let handler = builder.spawn(run).expect("Failed to spawn main thread");

    if let Err(e) = handler.join() {
        // Re-panic on the main thread so the exit code is non-zero
        std::panic::resume_unwind(e);
    }
}

fn run() {
    // Scope per-process DEK memoization to the lifetime of this command so all
    // memoized key material is immediately zeroized on exit.
    let _dek_scope = crypto::encryption::DekMemoScope::new();

    // FIPS 140-3 IG 9.6: Run power-on self-tests before any crypto operations
    let crypto_config = crypto::CryptoConfig::load();
    if crypto_config.enable_self_tests {
        let mut fips = crypto::fips::FipsModule::new();
        if let Err(e) = fips.power_on_self_test() {
            eprintln!("FATAL: FIPS power-on self-test failed: {}", e);
            eprintln!("Cryptographic module integrity cannot be verified. Aborting.");
            process::exit(1);
        }
    }

    let cli = Cli::parse();

    // Enable airgap mode if flag is set (banner printed only in Human mode after format resolution).
    if cli.airgapped {
        network::AirgapConfig::enable_airgap_mode();
    }

    // Store CLI passphrase overrides in a thread-safe zeroizing in-process slot
    // instead of mutating process environment variables across worker threads.
    let _passphrase_cleaner = crypto::encryption::CliPassphraseGuard::install(
        cli.passphrase.as_deref(),
        cli.passphrase_file.as_deref(),
    );

    // Load hierarchical two-class config (preferences + monotonically tightened policy).
    let (loaded_config, loaded_policy) =
        match config::LitConfig::load_with_policy(core::find_repo_root().ok().as_deref()) {
            Ok(pair) => pair,
            Err(e) => {
                let early_format = Format::resolve(cli.json, cli.human, cli.output.as_deref());
                let output = formatter::format_error(&e, "lit", early_format);
                use std::io::Write;
                let _ = std::io::stderr().write_all(&output);
                if early_format != Format::MsgPack {
                    let _ = std::io::stderr().write_all(b"\n");
                }
                process::exit(1);
            }
        };

    // Enforce unified policy airgap mode immediately across existing validators.
    if loaded_policy.airgap_enabled {
        network::AirgapConfig::enable_airgap_mode();
    }

    let format = Format::resolve(
        cli.json,
        cli.human,
        cli.output
            .as_deref()
            .or(Some(loaded_config.core.default_output.as_str())),
    );
    if cli.airgapped && format == Format::Human {
        eprintln!("🔒 AIRGAP MODE ENABLED - Network protocols blocked");
    }
    if loaded_policy.fips_mode && format == Format::Human {
        eprintln!("Warning: security.fips_mode is legacy/unenforced; OpenLit is not a FIPS-validated module.");
    }

    let cmd_name = cli_command_name(&cli.command);

    // Helper macro to run a command, render its response, and handle errors
    // Structured error output uses LitError for machine-readable codes and suggestions
    macro_rules! run {
        ($expr:expr) => {
            run!($expr, true)
        };
        ($expr:expr, $print_response:expr) => {
            match $expr {
                Ok(resp) if $print_response => {
                    let output = formatter::format_response(&resp, format);
                    use std::io::Write;
                    if std::io::stdout().write_all(&output).is_err() {
                        crypto::encryption::clear_dek_cache();
                        process::exit(1);
                    }
                    if format != Format::MsgPack {
                        println!();
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let output = formatter::format_error(&e, cmd_name, format);
                    use std::io::Write;
                    let _ = std::io::stderr().write_all(&output);
                    if format != Format::MsgPack {
                        let _ = std::io::stderr().write_all(b"\n");
                    }
                    crypto::encryption::clear_dek_cache();
                    process::exit(1);
                }
            }
        };
    }

    match cli.command {
        Commands::Init {
            bare,
            encrypt,
            path,
        } => run!(commands::init::execute_with_options(bare, path, encrypt)),
        Commands::Add { files } => run!(commands::add::execute(files)),
        Commands::Commit {
            message,
            author,
            sign,
            key,
            ephemeral,
        } => {
            // Only explicit --sign or operator-controlled auto-sign may use the operator key.
            let want_sign = sign || commands::key::operator_auto_sign();
            if want_sign {
                let sign_opts = commands::key::SigningOptions {
                    sign: true,
                    key,
                    ephemeral,
                };
                run!(commands::key::create_signed_commit(
                    message, author, &sign_opts
                ));
            } else {
                run!(commands::commit::execute(message, author));
            }
        }
        Commands::Status => run!(commands::status::execute()),
        Commands::Log { count, oneline } => run!(commands::log::execute(count, oneline)),
        Commands::Branch {
            name,
            new_name,
            delete,
            all,
            rename,
        } => {
            run!(commands::branch::execute_with_options(
                name, new_name, delete, all, rename
            ))
        }
        Commands::Checkout { target, b, paths } => {
            run!(commands::checkout::execute_with_paths(target, b, paths))
        }
        Commands::Merge {
            branch,
            strategy,
            markers,
            no_ff,
            ff_only,
            message,
            abort,
            sign,
            key,
            ephemeral,
        } => {
            if abort {
                run!(commands::merge::abort())
            } else {
                let want_sign = sign || commands::key::operator_auto_sign();
                let result = (|| -> Result<response::MergeResponse, errors::LitError> {
                    // Unlock signing key BEFORE mutating repository state.
                    let unlocked = if want_sign {
                        Some(commands::key::resolve_signing_keypair(
                            key.as_deref(),
                            ephemeral,
                        )?)
                    } else {
                        None
                    };
                    let resp = commands::merge::execute_with_options_and_key(
                        branch.expect("branch required for merge"),
                        strategy,
                        commands::merge::MergeOptions {
                            markers,
                            no_ff,
                            ff_only,
                            message,
                        },
                        unlocked.as_ref().map(|(_, kp, _)| kp),
                    )?;
                    Ok(resp)
                })();
                run!(result);
            }
        }
        Commands::Resolve {
            file,
            strategy,
            all,
            manual,
            finish,
            abort,
        } => {
            if abort {
                run!(commands::resolve::abort())
            } else {
                run!(commands::resolve::execute_with_options(
                    file, strategy, all, finish, manual
                ))
            }
        }
        Commands::Show { object } => run!(commands::show::execute(object)),
        Commands::Remote { command } => {
            let mapped = command.map(|c| match c {
                CliRemoteCommands::Add { name, url } => RemoteCommands::Add { name, url },
                CliRemoteCommands::Remove { name } => RemoteCommands::Remove { name },
                CliRemoteCommands::List { verbose } => RemoteCommands::List { verbose },
            });
            run!(commands::remote::execute(mapped))
        }
        Commands::Push {
            remote,
            branch,
            force,
        } => run!(commands::push::execute(remote, branch, force)),
        Commands::Pull { remote, branch } => run!(commands::pull::execute(remote, branch)),
        Commands::Fetch { remote, branch } => run!(commands::fetch::execute(remote, branch)),
        Commands::Clone { url, directory } => run!(commands::clone::execute(url, directory)),
        Commands::Config { command } => {
            let mapped = command.map(|c| match c {
                CliConfigCommands::Show => ConfigCommands::Show,
                CliConfigCommands::Get { key } => ConfigCommands::Get { key },
                CliConfigCommands::Set { key, value } => ConfigCommands::Set { key, value },
            });
            run!(commands::config::execute(mapped))
        }
        Commands::Diff {
            staged,
            stat,
            word_diff,
            ref1,
            ref2,
        } => run!(commands::diff::execute(staged, stat, word_diff, ref1, ref2)),
        Commands::Tag {
            name,
            message,
            annotate,
            delete,
            sign,
            verify,
            list,
            commit,
            ephemeral,
            key,
            allowed_signers,
        } => {
            let want_sign = sign
                || (commands::key::operator_auto_sign()
                    && !verify
                    && !delete
                    && !list
                    && name.is_some());
            let mut exit_code = 0;
            run!(commands::tag::execute_with_options(
                name,
                message,
                annotate,
                delete,
                want_sign,
                verify,
                list,
                commit,
                ephemeral,
                key,
                allowed_signers,
                true,
            )
            .inspect(|resp| {
                if let response::TagResponse::Verify {
                    valid: false,
                    signature_status,
                    ..
                } = resp
                {
                    if signature_status.as_deref() != Some("unsigned") {
                        exit_code = 1;
                    }
                }
            }));
            if exit_code != 0 {
                crypto::encryption::clear_dek_cache();
                process::exit(exit_code);
            }
        }
        Commands::Key { command } => match command {
            CliKeyCommands::Generate { name, default } => {
                run!(commands::key::execute_generate(name, default))
            }
            CliKeyCommands::List { allowed_signers } => {
                run!(commands::key::execute_list(allowed_signers))
            }
            CliKeyCommands::Export { name } => run!(commands::key::execute_export(name)),
            CliKeyCommands::Trust {
                identity,
                local_key,
                public_key,
                file,
                allowed_signers,
            } => run!(commands::key::execute_trust(
                identity,
                local_key,
                public_key,
                file,
                allowed_signers,
            )),
            CliKeyCommands::Revoke {
                selector,
                reason,
                allowed_signers,
            } => run!(commands::key::execute_revoke(
                selector,
                reason,
                allowed_signers
            )),
            CliKeyCommands::EnableEncryption => run!(commands::key::execute_enable_encryption()),
            CliKeyCommands::AddRecipient { recipient } => {
                run!(commands::key::execute_add_recipient(recipient))
            }
            CliKeyCommands::RemoveRecipient { recipient } => {
                run!(commands::key::execute_remove_recipient(recipient))
            }
            CliKeyCommands::ListRecipients => run!(commands::key::execute_list_recipients()),
        },
        Commands::Encrypt { command } => match command {
            CliEncryptCommands::Enable => run!(commands::key::execute_enable_encryption()),
        },
        Commands::RotateKey => run!(commands::rotate_key::rotate_key()),

        // Phase 1.5-1.8
        Commands::Stash { command } => {
            let mapped = command.map(|c| match c {
                CliStashCommands::Push { message } => StashCommands::Push { message },
                CliStashCommands::Pop => StashCommands::Pop,
                CliStashCommands::Apply { index } => StashCommands::Apply { index },
                CliStashCommands::List => StashCommands::List,
                CliStashCommands::Drop { index } => StashCommands::Drop { index },
            });
            run!(commands::stash::execute(mapped))
        }
        Commands::Reset { target, soft, hard } => {
            run!(commands::reset::execute(target, soft, hard))
        }
        Commands::Revert { target } => run!(commands::revert::execute(target)),
        Commands::CherryPick { target } => run!(commands::cherry_pick::execute(target)),
        Commands::Rebase {
            base,
            interactive,
            onto,
            abort,
            cont,
        } => {
            run!(commands::rebase::execute_with_options(
                base,
                interactive,
                onto,
                abort,
                cont
            ))
        }
        Commands::Blame { file } => run!(commands::blame::execute(file)),
        Commands::Bisect { command } => {
            let mapped = command.map(|c| match c {
                CliBisectCommands::Start => BisectCommands::Start,
                CliBisectCommands::Good { commit } => BisectCommands::Good { commit },
                CliBisectCommands::Bad { commit } => BisectCommands::Bad { commit },
                CliBisectCommands::Reset => BisectCommands::Reset,
            });
            run!(commands::bisect::execute(mapped))
        }
        Commands::Reflog { ref_name, count } => run!(commands::reflog::execute(ref_name, count)),

        // Phase 2
        Commands::Batch {
            atomic,
            dry_run,
            fail_on_error,
            rollback_on_error,
        } => {
            let mut failed = false;
            let result = if rollback_on_error {
                commands::batch::execute_with_rollback(dry_run)
            } else {
                commands::batch::execute(atomic, dry_run)
            };
            run!(result.inspect(|response| {
                failed = response.failed != 0;
            }));
            if (fail_on_error || rollback_on_error) && failed {
                crypto::encryption::clear_dek_cache();
                process::exit(1);
            }
        }
        Commands::Tx { command } => match command {
            CliTxCommands::Begin => run!(commands::transaction::execute_begin()),
            CliTxCommands::Commit => run!(commands::transaction::execute_commit_tx()),
            CliTxCommands::Rollback => run!(commands::transaction::execute_rollback()),
        },
        Commands::Snapshot {
            message,
            author,
            metadata,
            sign,
            key,
            ephemeral,
        } => {
            let meta = match metadata
                .map(|s| serde_json::from_str::<serde_json::Value>(&s))
                .transpose()
            {
                Ok(v) => v,
                Err(e) => {
                    let lit_err =
                        errors::LitError::general(format!("Invalid metadata JSON: {}", e));
                    let output = formatter::format_error(&lit_err, "snapshot", format);
                    use std::io::Write;
                    let _ = std::io::stderr().write_all(&output);
                    let _ = std::io::stderr().write_all(b"\n");
                    process::exit(1);
                }
            };
            let want_sign = sign || commands::key::operator_auto_sign();
            if want_sign {
                let sign_opts = commands::key::SigningOptions {
                    sign: true,
                    key,
                    ephemeral,
                };
                run!(commands::key::create_signed_snapshot(
                    message, author, meta, &sign_opts
                ));
            } else {
                run!(commands::snapshot::execute(message, author, meta));
            }
        }
        Commands::Search {
            query,
            messages,
            metadata,
            max_results,
        } => {
            run!(commands::search::execute(
                query,
                messages,
                metadata,
                max_results
            ))
        }
        Commands::Watch { debounce, filter } => {
            run!(commands::watch::execute(debounce, filter), false)
        }
        Commands::Verify {
            audit,
            allowed_signers,
        } => {
            let mut valid = true;
            run!(
                commands::verify::execute_with_full_options(audit, allowed_signers.as_deref())
                    .inspect(|resp| {
                        valid = resp.valid;
                    })
            );
            if !valid {
                crypto::encryption::clear_dek_cache();
                process::exit(1);
            }
        }
        Commands::Audit { command } => match command {
            CliAuditCommands::Verify { log } => {
                let mut valid = true;
                run!(commands::audit::verify(log).inspect(|response| {
                    valid = response.valid;
                }));
                if !valid {
                    crypto::encryption::clear_dek_cache();
                    process::exit(1);
                }
            }
        },
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Commands::MigrateRepo { command } => run!(commands::migrate_repo::execute(command)),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Commands::Workspace { command } => match command {
            WorkspaceCommands::Create {
                destination,
                base,
                branch,
            } => {
                run!(commands::workspace::create(&destination, &base, &branch))
            }
            WorkspaceCommands::Info => run!(commands::workspace::info()),
            WorkspaceCommands::List { root } => run!(commands::workspace::list(root.as_deref())),
            WorkspaceCommands::Destroy { path, force } => {
                run!(commands::workspace::destroy(&path, force))
            }
            WorkspaceCommands::Propose(args) => run!(commands::workspace::propose(
                commands::workspace::ProposeOptions {
                    broker_url: args.broker_url,
                    standby_url: args.standby_url,
                    cert: args.cert,
                    key: args.key,
                    ca: args.ca,
                    workspace: args.workspace,
                    task: args.task,
                    generation: args.generation,
                    claim: args.claim,
                    base: args.base,
                    request: args.request,
                    capability_file: args.capability_file,
                    capability_env: args.capability_env,
                    capability_stdin: args.capability_stdin,
                    no_wait: args.no_wait,
                }
            )),
        },

        // Phase 3
        Commands::Serve {
            port,
            host,
            token,
            repos,
            stdio,
            daemon,
        } => {
            if stdio {
                if !repos.is_empty() || token.is_some() || host != "127.0.0.1" {
                    run!(Err::<crate::response::ServeResponse, _>(
                        crate::errors::LitError::with_code(
                            crate::errors::ErrorCode::InvalidInput,
                            "--repo, --token, and --host are not supported with --stdio",
                        )
                    ));
                }
                run!(commands::serve::execute_stdio(), false)
            } else if daemon {
                if !repos.is_empty() || host != "127.0.0.1" {
                    run!(Err::<crate::response::ServeResponse, _>(
                        crate::errors::LitError::with_code(
                            crate::errors::ErrorCode::InvalidInput,
                            "--repo and non-loopback --host are not supported with --daemon",
                        )
                    ));
                }
                let effective_token = token.or_else(|| {
                    std::env::var("LIT_API_TOKEN")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
                let port = port.unwrap_or(network::lit_protocol::DEFAULT_PORT);
                run!(commands::transport_server::execute_daemon(
                    port,
                    effective_token
                ))
            } else {
                let effective_token = token.or_else(|| {
                    std::env::var("LIT_API_TOKEN")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
                let port = port.unwrap_or(3000);
                run!(commands::serve::execute_with_options(
                    port,
                    &host,
                    effective_token,
                    repos
                ))
            }
        }
        Commands::Bundle { command } => match command {
            CliBundleCommands::Create { file, range } => {
                run!(commands::bundle::execute_create(file, range))
            }
            CliBundleCommands::Verify { file } => {
                let mut valid = true;
                run!(commands::bundle::execute_verify(file).inspect(|resp| {
                    if let response::BundleResponse::Verify { valid: v, .. } = resp {
                        valid = *v;
                    }
                }));
                if !valid {
                    process::exit(1);
                }
            }
            CliBundleCommands::Unbundle { file, force } => {
                run!(commands::bundle::execute_unbundle(file, force))
            }
        },
        Commands::McpServe {
            stdio,
            port,
            token,
            repos,
            allowed_origins,
        } => {
            if stdio && port.is_some() {
                run!(Err::<crate::response::McpServeResponse, _>(
                    crate::errors::LitError::with_code(
                        crate::errors::ErrorCode::InvalidInput,
                        "Cannot combine --stdio with --port",
                    )
                ));
            }
            if let Some(p) = port {
                let effective_token = token.or_else(|| {
                    std::env::var("LIT_MCP_TOKEN")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
                run!(commands::mcp_serve::execute_http_with_options(
                    p,
                    effective_token,
                    repos,
                    allowed_origins
                ))
            } else {
                if token.is_some() || !allowed_origins.is_empty() {
                    run!(Err::<crate::response::McpServeResponse, _>(
                        crate::errors::LitError::with_code(
                            crate::errors::ErrorCode::InvalidInput,
                            "--token and --allowed-origin are only supported with --port",
                        )
                    ));
                }
                run!(
                    commands::mcp_serve::execute_stdio_with_options(repos),
                    false
                )
            }
        }
        Commands::Swarm { command } => match command {
            CliSwarmCommands::Register { agent_id } => {
                run!(commands::swarm::execute_register(agent_id))
            }
            CliSwarmCommands::Unregister { agent_id } => {
                run!(commands::swarm::execute_unregister(agent_id))
            }
            CliSwarmCommands::List => run!(commands::swarm::execute_list()),
            CliSwarmCommands::LeaseAcquire {
                agent,
                path,
                duration,
            } => {
                run!(commands::swarm::execute_lease_acquire(
                    agent, path, duration
                ))
            }
            CliSwarmCommands::LeaseRelease { agent, path } => {
                run!(commands::swarm::execute_lease_release(agent, path))
            }
            CliSwarmCommands::LeaseList => run!(commands::swarm::execute_lease_list()),
        },
        // Phase 4: Git Interop
        Commands::ImportGit { source } => run!(commands::import_git::execute(source)),
        Commands::ExportGit { destination } => run!(commands::export_git::execute(destination)),

        // Phase 5: Performance
        Commands::Gc {
            prune,
            repack,
            dry_run,
        } => {
            if prune || repack || dry_run {
                run!(commands::gc::execute_with_options(prune, repack, dry_run))
            } else {
                run!(commands::gc::execute())
            }
        }
        Commands::Lfs { command } => match command {
            CliLfsCommands::Track { patterns } => run!(commands::lfs::execute_track(patterns)),
            CliLfsCommands::Migrate { threshold } => {
                run!(commands::lfs::execute_migrate(threshold))
            }
        },

        Commands::Ontology => {
            let ont = ontology::get_ontology();
            let resp = response::OntologyResponse {
                ontology: serde_json::to_value(&ont).unwrap_or_default(),
            };
            let output = formatter::format_response(&resp, format);
            use std::io::Write;
            if std::io::stdout().write_all(&output).is_err() {
                process::exit(1);
            }
            println!();
        }

        Commands::Schema { command } => {
            let schema = if let Some(ref cmd_id) = command {
                match ontology::generate_command_schema(cmd_id) {
                    Some(s) => s,
                    None => {
                        let err = errors::LitError::general(format!("unknown command: {cmd_id}"));
                        let output = formatter::format_error(&err, "schema", format);
                        use std::io::Write;
                        let _ = std::io::stderr().write_all(&output);
                        eprintln!();
                        process::exit(1);
                    }
                }
            } else {
                ontology::generate_schemas()
            };
            let resp = response::SchemaResponse { schema };
            let output = formatter::format_response(&resp, format);
            use std::io::Write;
            if std::io::stdout().write_all(&output).is_err() {
                process::exit(1);
            }
            println!();
        }

        // Sandbox
        Commands::Sandbox { command } => match command {
            SandboxCommands::Init { name } => run!(commands::sandbox::execute_init(name)),
            SandboxCommands::Run {
                name,
                strict,
                timeout,
                max_memory,
                max_pids,
                cmd,
            } => {
                run!(commands::sandbox::execute_run_with_limits(
                    name,
                    cmd,
                    commands::sandbox::RunOptions {
                        strict,
                        timeout_secs: timeout,
                        max_memory_mb: max_memory,
                        max_pids,
                    },
                ))
            }
            SandboxCommands::Diff { name } => run!(commands::sandbox::execute_diff(name)),
            SandboxCommands::Apply { name } => run!(commands::sandbox::execute_apply(name)),
            SandboxCommands::List => run!(commands::sandbox::execute_list()),
            SandboxCommands::Destroy { name } => run!(commands::sandbox::execute_destroy(name)),
        },
    }
}

fn cli_command_name(command: &Commands) -> &'static str {
    match command {
        Commands::Init { .. } => "init",
        Commands::Add { .. } => "add",
        Commands::Commit { .. } => "commit",
        Commands::Status => "status",
        Commands::Log { .. } => "log",
        Commands::Branch { .. } => "branch",
        Commands::Checkout { .. } => "checkout",
        Commands::Merge { .. } => "merge",
        Commands::Resolve { .. } => "resolve",
        Commands::Show { .. } => "show",
        Commands::Remote { .. } => "remote",
        Commands::Push { .. } => "push",
        Commands::Pull { .. } => "pull",
        Commands::Fetch { .. } => "fetch",
        Commands::Clone { .. } => "clone",
        Commands::Config { .. } => "config",
        Commands::Diff { .. } => "diff",
        Commands::Tag { .. } => "tag",
        Commands::Key { .. } => "key",
        Commands::Encrypt { .. } => "encrypt",
        Commands::RotateKey => "rotate-key",
        Commands::Stash { .. } => "stash",
        Commands::Reset { .. } => "reset",
        Commands::Revert { .. } => "revert",
        Commands::CherryPick { .. } => "cherry-pick",
        Commands::Rebase { .. } => "rebase",
        Commands::Blame { .. } => "blame",
        Commands::Bisect { .. } => "bisect",
        Commands::Reflog { .. } => "reflog",
        Commands::Batch { .. } => "batch",
        Commands::Tx { .. } => "tx",
        Commands::Snapshot { .. } => "snapshot",
        Commands::Search { .. } => "search",
        Commands::Watch { .. } => "watch",
        Commands::Verify { .. } => "verify",
        Commands::Audit { .. } => "audit",
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Commands::MigrateRepo { .. } => "migrate-repo",
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Commands::Workspace { .. } => "workspace",
        Commands::Serve { .. } => "serve",
        Commands::Bundle { .. } => "bundle",
        Commands::McpServe { .. } => "mcp-serve",
        Commands::Swarm { .. } => "swarm",
        Commands::ImportGit { .. } => "import-git",
        Commands::ExportGit { .. } => "export-git",
        Commands::Gc { .. } => "gc",
        Commands::Lfs { .. } => "lfs",
        Commands::Ontology => "ontology",
        Commands::Schema { .. } => "schema",
        Commands::Sandbox { .. } => "sandbox",
    }
}
