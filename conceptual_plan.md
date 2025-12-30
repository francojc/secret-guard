# Secret-Guard: Audited Implementation Plan

## About

### Overview

**Secret-Guard** is a command-line tool designed to protect sensitive credentials and secrets in your codebase, with a special focus on enabling safe collaboration with AI coding assistants and LLM-powered development tools.

In an era where developers increasingly rely on AI tools like Claude Code, GitHub Copilot, and other agentic coding assistants, sharing your entire codebase—including configuration files—has become necessary for effective AI assistance. Secret-Guard solves the critical problem of accidentally exposing API keys, database credentials, and other secrets to AI systems, logs, screenshots, or shared codebases.

### The Problem

Modern development workflows create multiple exposure vectors for secrets:

- **AI Coding Tools**: LLM assistants need to read your entire codebase, including configuration files that contain secrets
- **Code Sharing**: Quickly sharing code snippets, logs, or screenshots that inadvertently include credentials
- **Collaboration**: Working with contractors, open-source contributors, or team members who don't need production credentials
- **Documentation**: Creating tutorials, blog posts, or documentation using real project files
- **Debugging**: Sharing error logs or configuration files with support teams

Traditional secret management tools focus on *storage* (vaults, encrypted repositories) or *detection* (scanning for leaked secrets), but few address the use case of *temporary transformation* for safe processing and sharing.

### The Solution

Secret-Guard provides a surgical approach to secret protection through a simple workflow:

1. **Scan**: Intelligently detect secrets using pattern matching and entropy analysis
2. **Review**: Interactively confirm detections and manage false positives
3. **Protect**: Temporarily encrypt secrets in-place with crash-resistant atomic operations
4. **Work**: Use AI tools, share files, or collaborate safely with sanitized versions
5. **Restore**: Seamlessly return secrets to their original state with recovery guarantees

Unlike secret vaults that require workflow changes or git-based tools that operate only on committed files, Secret-Guard works on your active working directory—protecting secrets exactly when and where you need them, with enterprise-grade reliability.

### Key Features

#### Intelligent Detection
- **Built-in patterns** for common secrets (AWS keys, GitHub tokens, JWTs, database URLs, private keys)
- **Entropy analysis** to catch high-randomness strings that pattern matching might miss
- **Format-aware parsing** that understands .env, YAML, JSON, and configuration file structures
- **Context preservation** that maintains variable names and structure while encrypting values
- **Interactive review** to confirm detections and eliminate false positives

#### Safe Transformation
- **In-place protection** that modifies files directly or creates sanitized copies
- **Atomic file operations** with write-ahead logging for crash safety
- **File locking** to prevent concurrent modification conflicts
- **Session-based operations** that track state and enable reliable restoration
- **Automatic encrypted backups** before any modification
- **Transaction logs** for guaranteed recovery from crashes

#### Robust Key Management
- **Multiple key storage backends**: system keyring, encrypted file, environment variable
- **Key rotation** with automatic re-encryption of active sessions
- **Recovery procedures** for lost keys with emergency access
- **Secure key derivation** using PBKDF2 with configurable iterations
- **Master password fallback** when keyring unavailable (CI/CD, headless systems)

#### Developer-Friendly
- **Zero-config start** with sensible defaults and automatic detection
- **Interactive mode** for reviewing and confirming detections before protection
- **Persistent allowlist** to suppress known-safe false positives
- **Flexible workflows** supporting one-off sanitization or persistent protection sessions
- **Session repair** tools for recovering from interrupted operations
- **Integration hooks** for git, CI/CD, and AI coding tools
- **Rich reporting** with text, JSON, and HTML output formats

#### Production-Ready Security & Reliability
- **AES-256-GCM encryption** with industry-standard key derivation
- **Secure key management** with multiple backend options
- **Encrypted session storage** ensuring mapping data is never exposed
- **Memory safety** with automatic cleanup of sensitive data
- **Crash recovery** via transaction logs and atomic operations
- **File locking** to prevent race conditions
- **Large file streaming** to handle codebases of any size

## Critical Improvements

This audited plan addresses essential security and reliability concerns:

**Security Hardening**:
- Key recovery mechanisms to prevent permanent data loss
- Multiple key storage backends for different deployment scenarios
- Secure fallback options when system keyring unavailable

**Reliability Guarantees**:
- File locking prevents concurrent modification corruption
- Atomic write operations ensure files never left in corrupted state
- Transaction logs enable crash recovery
- Session repair tools for interrupted operations

**Usability Enhancements**:
- Interactive review mode eliminates false positive frustration
- Persistent allowlist reduces noise from test data and examples
- Streaming support for large files prevents memory issues
- Comprehensive edge case handling with clear scope boundaries

**Quality Assurance**:
- Security testing and fuzzing in test strategy
- Crash recovery integration tests
- Performance benchmarks for large codebases
- Property-based testing for encryption roundtrips

## Usage Documentation

```bash
# Installation (recommended)
uv tool install secret-guard

# Or add to project
uv add secret-guard

# Alternative with pip
pip install secret-guard

# Initialize in a project (creates .secret-guard.yml config)
secret-guard init

# Scan for secrets without making changes
secret-guard scan [path]
secret-guard scan .                    # Current directory
secret-guard scan src/ --report=json   # Specific directory with JSON output

# Interactive scan with review (recommended for first use)
secret-guard scan . --interactive      # Review each detection

# Start a protection session (encrypt secrets in-place)
secret-guard protect [path]
secret-guard protect .                 # Protect current directory
secret-guard protect .env config/      # Protect specific files/directories
secret-guard protect --exclude="*.test.js"
secret-guard protect --interactive     # Review before protecting

# Restore secrets to original state
secret-guard restore [path]
secret-guard restore .
secret-guard restore --session=abc123  # Restore specific session

# Quick sanitize for sharing (creates sanitized copy)
secret-guard sanitize file.env --output=file.safe.env
secret-guard sanitize . --output=./sanitized/

# Session management
secret-guard sessions list             # Show active sessions
secret-guard sessions clean            # Clean up old sessions
secret-guard sessions status           # Current session info
secret-guard sessions repair           # Repair corrupted session

# Allowlist management
secret-guard allowlist add "test_api_key_12345"  # Add false positive
secret-guard allowlist remove "test_api_key_12345"
secret-guard allowlist list            # Show all allowlisted values
secret-guard allowlist clear           # Remove all entries

# Key management
secret-guard keys rotate               # Rotate encryption key
secret-guard keys backup               # Backup key securely
secret-guard keys recover              # Recover from emergency backup
secret-guard keys status               # Show key storage backend

# Configuration
secret-guard config set encryption.algorithm aes-256-gcm
secret-guard config set patterns.custom "MY_API_.*"
secret-guard config set detection.interactive true
secret-guard config show

# Hooks for integration with other tools
secret-guard hook install git          # Install git pre-commit hook
secret-guard hook install pre-command  # Wrapper for CLI tools

# Examples
secret-guard protect . && npm test && secret-guard restore
secret-guard protect --interactive . && claude-code "refactor auth" && secret-guard restore
```

## Configuration File: `.secret-guard.yml`

```yaml
version: 1

# File patterns to scan
include:
  - "**/.env*"
  - "**/*.yml"
  - "**/*.yaml"
  - "**/*.json"
  - "**/*.conf"
  - "**/*.config.js"
  - "**/*.config.ts"

# File patterns to ignore
exclude:
  - "**/node_modules/**"
  - "**/.git/**"
  - "**/dist/**"
  - "**/build/**"
  - "**/*.min.js"
  - "**/test/**"
  - "**/*.test.*"

# Detection patterns
patterns:
  # High-confidence patterns (will always flag)
  high_confidence:
    - name: "AWS Access Key"
      regex: "AKIA[0-9A-Z]{16}"
    - name: "GitHub Token"
      regex: "gh[pousr]_[A-Za-z0-9_]{36,}"
    - name: "Private Key"
      regex: "-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"
    - name: "JWT Token"
      regex: "eyJ[A-Za-z0-9-_=]+\\.eyJ[A-Za-z0-9-_=]+\\.[A-Za-z0-9-_.+/=]+"

  # Medium-confidence patterns (require entropy check or interactive review)
  medium_confidence:
    - name: "Generic API Key"
      regex: "(api[_-]?key|apikey|api[_-]?secret)\\s*[:=]\\s*['\"]?([A-Za-z0-9_\\-]{20,})['\"]?"
    - name: "Database URL"
      regex: "(postgres|mysql|mongodb)://[^\\s]+"

  # Custom patterns (user-defined)
  custom: []

# Entropy threshold for detecting random strings
entropy:
  threshold: 4.5  # Shannon entropy threshold
  min_length: 16  # Minimum length to check entropy

# Detection behavior
detection:
  interactive: false           # Prompt for confirmation on each detection
  auto_allowlist: false        # Automatically allowlist items marked as false positives
  context_lines: 2             # Lines of context to show in interactive mode

# Allowlist for false positives
allowlist:
  enabled: true
  storage: ".secret-guard/allowlist.json"  # Persistent allowlist file
  patterns: []                 # User-added patterns (managed via CLI)
  hashes: []                   # SHA256 hashes of allowlisted values

# Encryption settings
encryption:
  algorithm: "aes-256-gcm"
  key_derivation: "pbkdf2"
  iterations: 100000

# Key management
key_management:
  # Preferred storage backend: keyring, file, env
  backend: "keyring"           # Try system keyring first
  fallback: "file"             # Fall back to encrypted file if keyring unavailable

  # Encrypted file storage (when backend=file or as fallback)
  file_storage:
    path: ".secret-guard/keyfile.enc"
    require_password: true     # Require master password for file backend

  # Key rotation
  rotation:
    auto_rotate_days: 90       # Suggest rotation after N days (0 = disabled)
    keep_old_keys: 2           # Number of old keys to retain for decryption

  # Recovery options
  recovery:
    emergency_backup: true     # Create encrypted emergency key backup
    backup_path: ".secret-guard/recovery.enc"

# Placeholder format for encrypted values
placeholder:
  format: "SECRET_GUARD_{id}_{hint}"  # e.g., SECRET_GUARD_abc123_AWS
  preserve_context: true              # Keep key names visible

# File safety and concurrency
file_safety:
  use_locking: true            # File locking for concurrent access protection
  lock_timeout: 30             # Seconds to wait for lock
  atomic_writes: true          # Use atomic write operations
  transaction_log: true        # Enable write-ahead logging for crash recovery

  # Large file handling
  streaming:
    enabled: true              # Stream large files instead of loading into memory
    threshold_mb: 10           # File size threshold for streaming
    chunk_size_kb: 64          # Chunk size for streaming operations

# Session settings
session:
  storage: ".secret-guard/"    # Local storage directory
  auto_cleanup_days: 7
  backup: true                 # Create backups before protecting
  backup_compression: true     # Compress backup files
  encrypt_backups: true        # Encrypt backup files

  # Session validation
  validation:
    check_modified_files: true # Warn if protected files modified outside session
    strict_mode: false         # Error on validation failures instead of warning

# Output settings
output:
  verbosity: "normal"          # quiet, normal, verbose
  color: true
  report_format: "text"        # text, json, html

  # Progress indicators
  progress:
    show_spinner: true         # Show spinner for long operations
    show_percentage: true      # Show percentage for multi-file operations
```

## Project Scaffold

```
secret-guard/
├── src/
│   ├── core/
│   │   ├── scanner.py              # File scanning and traversal
│   │   ├── detector.py             # Secret detection logic
│   │   ├── encryptor.py            # Encryption/decryption
│   │   ├── session.py              # Session management
│   │   ├── config.py               # Configuration handling
│   │   ├── file_locker.py          # File locking for concurrency
│   │   ├── transaction_log.py      # Write-ahead logging for crash recovery
│   │   └── allowlist.py            # False positive allowlist management
│   │
│   ├── parsers/                    # Format-specific parsers
│   │   ├── base.py                 # Base parser interface
│   │   ├── env_parser.py           # .env file parser
│   │   ├── yaml_parser.py          # YAML parser
│   │   ├── json_parser.py          # JSON parser
│   │   └── generic_parser.py       # Text/config file parser
│   │
│   ├── patterns/
│   │   ├── registry.py             # Pattern registry
│   │   ├── builtin.py              # Built-in patterns
│   │   └── entropy.py              # Entropy calculation
│   │
│   ├── storage/
│   │   ├── session_store.py        # Session data storage
│   │   ├── backup.py               # Backup management
│   │   ├── keyring.py              # Encryption key management
│   │   ├── file_backend.py         # Encrypted file key storage
│   │   └── recovery.py             # Key recovery mechanisms
│   │
│   ├── commands/                   # CLI commands
│   │   ├── init.py
│   │   ├── scan.py
│   │   ├── protect.py
│   │   ├── restore.py
│   │   ├── sanitize.py
│   │   ├── sessions.py
│   │   ├── config.py
│   │   ├── hook.py
│   │   ├── allowlist.py            # Allowlist management commands
│   │   └── keys.py                 # Key management commands
│   │
│   ├── integrations/               # Tool integrations
│   │   ├── git_hooks.py
│   │   └── cli_wrapper.py
│   │
│   ├── reporters/                  # Output formatters
│   │   ├── text_reporter.py
│   │   ├── json_reporter.py
│   │   └── html_reporter.py
│   │
│   ├── interactive/
│   │   ├── review.py               # Interactive review UI
│   │   └── prompts.py              # User prompts and confirmations
│   │
│   ├── utils/
│   │   ├── crypto.py               # Cryptographic utilities
│   │   ├── file_utils.py           # File operations (atomic writes, streaming)
│   │   ├── logger.py               # Logging
│   │   ├── exceptions.py           # Custom exceptions
│   │   └── encoding.py             # Encoding detection and handling
│   │
│   ├── cli.py                      # Main CLI entry point
│   └── __init__.py
│
├── tests/
│   ├── unit/
│   │   ├── test_detector.py
│   │   ├── test_encryptor.py
│   │   ├── test_parsers.py
│   │   ├── test_session.py
│   │   ├── test_file_locker.py
│   │   ├── test_transaction_log.py
│   │   ├── test_allowlist.py
│   │   ├── test_key_management.py
│   │   └── test_recovery.py
│   ├── integration/
│   │   ├── test_protect_restore.py
│   │   ├── test_sanitize.py
│   │   ├── test_crash_recovery.py
│   │   ├── test_concurrent_access.py
│   │   └── test_large_files.py
│   ├── security/
│   │   ├── test_encryption.py      # Property-based encryption tests
│   │   ├── test_key_security.py
│   │   └── fuzzing/                # Fuzzing tests for parsers
│   ├── performance/
│   │   ├── test_large_codebases.py
│   │   └── benchmarks.py
│   └── fixtures/
│       ├── sample.env
│       ├── sample.yml
│       ├── sample_with_secrets.json
│       ├── large_file.json         # For streaming tests
│       └── multiline_secrets.pem   # For edge case tests
│
├── docs/
│   ├── README.md
│   ├── ARCHITECTURE.md
│   ├── PATTERNS.md                 # Secret pattern documentation
│   ├── INTEGRATION.md              # Integration guide
│   ├── RECOVERY.md                 # Crash recovery and troubleshooting
│   └── SECURITY.md                 # Security model and best practices
│
├── .secret-guard.yml.example       # Example configuration
├── pyproject.toml                  # Python package config
├── setup.py
├── requirements.txt
└── README.md
```

## Core Module Specifications

### 1. `scanner.py` - File Scanner

```python
class FileScanner:
    """
    Traverses directories and identifies files to scan.
    Respects .gitignore, .secret-guard-ignore, and config patterns.
    """

    def __init__(self, config: Config):
        pass

    def scan_path(self, path: str) -> Iterator[FileInfo]:
        """
        Yield files matching include/exclude patterns.
        Uses streaming for large directory trees.
        """
        pass

    def should_scan(self, filepath: str) -> bool:
        """Check if file should be scanned"""
        pass

    def get_file_info(self, filepath: str) -> FileInfo:
        """
        Get file metadata including size, encoding.
        Returns FileInfo with streaming flag for large files.
        """
        pass
```

### 2. `detector.py` - Secret Detector

```python
class SecretDetector:
    """
    Detects secrets in file content using patterns and entropy analysis.
    Supports streaming for large files and interactive review.
    """

    def __init__(self, pattern_registry: PatternRegistry,
                 allowlist: AllowlistManager):
        pass

    def detect(self, content: str, parser: Parser,
               interactive: bool = False) -> List[Detection]:
        """
        Returns list of Detection objects with:
        - line_number
        - column_start, column_end
        - matched_text
        - pattern_name
        - confidence (high/medium/low)
        - context (surrounding key name if applicable)
        - is_multiline (for secrets spanning multiple lines)

        If interactive=True, prompts user to confirm each detection.
        Checks allowlist before returning detections.
        """
        pass

    def detect_streaming(self, file_handle: IO, parser: Parser,
                        chunk_size: int) -> Iterator[Detection]:
        """
        Stream-based detection for large files.
        Handles secrets that might span chunk boundaries.
        """
        pass

    def calculate_entropy(self, text: str) -> float:
        """Shannon entropy calculation"""
        pass

    def is_allowlisted(self, detection: Detection) -> bool:
        """Check if detection matches allowlist"""
        pass
```

### 3. `encryptor.py` - Encryption Handler

```python
class Encryptor:
    """
    Handles encryption/decryption with key management.
    Supports atomic operations and crash recovery.
    """

    def __init__(self, config: Config, key_manager: KeyManager):
        pass

    def protect(self, detections: List[Detection], content: str,
                transaction_log: TransactionLog = None) -> Tuple[str, Mapping]:
        """
        Replace secrets with placeholders.
        Logs operations to transaction_log for crash recovery.
        Returns: (protected_content, secret_mapping)
        """
        pass

    def restore(self, content: str, mapping: Mapping) -> str:
        """Restore original secrets from mapping"""
        pass

    def encrypt_value(self, value: str) -> str:
        """Encrypt a single value"""
        pass

    def decrypt_value(self, encrypted: str) -> str:
        """Decrypt a single value"""
        pass

    def rotate_encryption_key(self, old_key: bytes, new_key: bytes,
                             sessions: List[Session]):
        """
        Rotate encryption key and re-encrypt all session data.
        Uses transaction log for atomic operation.
        """
        pass
```

### 4. `session.py` - Session Manager

```python
class SessionManager:
    """
    Manages protection sessions with state tracking.
    Includes validation and repair capabilities.
    """

    def __init__(self, storage_path: str, transaction_log: TransactionLog):
        pass

    def create_session(self) -> Session:
        """Create new session with unique ID"""
        pass

    def save_mapping(self, session_id: str, filepath: str,
                    mapping: Mapping):
        """
        Save file mapping to session.
        Uses atomic write with transaction logging.
        """
        pass

    def load_mapping(self, session_id: str, filepath: str) -> Mapping:
        """Load file mapping from session"""
        pass

    def list_sessions(self) -> List[Session]:
        """List all active sessions"""
        pass

    def cleanup_old_sessions(self, days: int):
        """Remove sessions older than N days"""
        pass

    def validate_session(self, session_id: str) -> ValidationResult:
        """
        Validate session integrity:
        - Check if protected files have been modified
        - Verify mapping file integrity
        - Check for missing backup files
        """
        pass

    def repair_session(self, session_id: str) -> RepairResult:
        """
        Attempt to repair corrupted session using:
        - Transaction log replay
        - Backup file recovery
        - Partial mapping reconstruction
        """
        pass
```

### 5. `file_locker.py` - File Locking

```python
class FileLocker:
    """
    Provides file locking for concurrent access protection.
    Uses platform-appropriate locking mechanisms.
    """

    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self.locks: Dict[str, FileLock] = {}

    def acquire(self, filepath: str) -> FileLock:
        """
        Acquire exclusive lock on file.
        Raises TimeoutError if lock cannot be acquired.
        """
        pass

    def release(self, filepath: str):
        """Release lock on file"""
        pass

    @contextmanager
    def locked(self, filepath: str):
        """
        Context manager for locked file operations:

        with file_locker.locked('config.yml'):
            # Perform file operations safely
            pass
        """
        pass

    def is_locked(self, filepath: str) -> bool:
        """Check if file is currently locked"""
        pass
```

### 6. `transaction_log.py` - Transaction Logging

```python
class TransactionLog:
    """
    Write-ahead logging for crash recovery.
    Ensures atomic multi-file operations.
    """

    def __init__(self, log_path: str):
        self.log_path = log_path
        self.current_transaction: Optional[Transaction] = None

    def begin_transaction(self, operation: str) -> Transaction:
        """Start new transaction"""
        pass

    def log_operation(self, transaction: Transaction,
                     operation_type: str, filepath: str,
                     metadata: Dict):
        """
        Log individual operation within transaction:
        - FILE_PROTECT: (filepath, original_hash, backup_path)
        - FILE_RESTORE: (filepath, session_id, mapping_hash)
        - KEY_ROTATE: (old_key_id, new_key_id, affected_sessions)
        """
        pass

    def commit_transaction(self, transaction: Transaction):
        """Mark transaction as complete"""
        pass

    def rollback_transaction(self, transaction: Transaction):
        """Rollback incomplete transaction"""
        pass

    def recover_from_crash(self) -> RecoveryResult:
        """
        Replay transaction log to recover from crash:
        1. Find incomplete transactions
        2. Determine safe rollback point
        3. Restore files from backups
        4. Clean up partial operations
        """
        pass

    def get_incomplete_transactions(self) -> List[Transaction]:
        """Find transactions that were not committed"""
        pass
```

### 7. `allowlist.py` - Allowlist Manager

```python
class AllowlistManager:
    """
    Manages false positive allowlist.
    Supports both pattern-based and hash-based allowlisting.
    """

    def __init__(self, config: Config):
        self.storage_path = config.allowlist.storage
        self.patterns: List[Pattern] = []
        self.hashes: Set[str] = set()

    def add_pattern(self, pattern: str, description: str = ""):
        """Add regex pattern to allowlist"""
        pass

    def add_value(self, value: str, description: str = ""):
        """
        Add specific value to allowlist (stored as SHA256 hash).
        Never stores plaintext secrets.
        """
        pass

    def is_allowlisted(self, value: str, context: str = "") -> bool:
        """
        Check if value matches allowlist.
        Uses both pattern matching and hash comparison.
        """
        pass

    def remove(self, identifier: str):
        """Remove pattern or hash from allowlist"""
        pass

    def list_entries(self) -> List[AllowlistEntry]:
        """List all allowlist entries with metadata"""
        pass

    def clear(self):
        """Remove all allowlist entries"""
        pass

    def save(self):
        """Persist allowlist to disk"""
        pass

    def load(self):
        """Load allowlist from disk"""
        pass
```

### 8. `recovery.py` - Key Recovery

```python
class KeyRecoveryManager:
    """
    Handles encryption key backup and recovery.
    Provides emergency access when primary key is lost.
    """

    def __init__(self, config: Config):
        self.backup_path = config.key_management.recovery.backup_path

    def create_emergency_backup(self, key: bytes,
                               password: str) -> BackupInfo:
        """
        Create encrypted emergency backup of encryption key.
        Uses separate password from primary key storage.
        """
        pass

    def recover_key(self, password: str) -> bytes:
        """
        Recover encryption key from emergency backup.
        Requires emergency backup password.
        """
        pass

    def rotate_with_recovery(self, old_password: str,
                            new_password: str) -> RotationResult:
        """
        Rotate emergency backup encryption.
        Keeps old backup until new one verified.
        """
        pass

    def verify_backup(self, password: str) -> bool:
        """Verify emergency backup can be decrypted"""
        pass
```

### 9. Parser Interface

```python
class Parser(ABC):
    """
    Base interface for format-specific parsers.
    Parsers understand file structure to preserve context.
    Enhanced to support streaming and multi-line secrets.
    """

    @abstractmethod
    def parse(self, content: str) -> ParsedContent:
        """Parse file into structured format"""
        pass

    @abstractmethod
    def parse_streaming(self, file_handle: IO,
                       chunk_size: int) -> Iterator[ParsedChunk]:
        """
        Parse large files in chunks.
        Handles constructs that span chunk boundaries.
        """
        pass

    @abstractmethod
    def replace_secrets(self, parsed: ParsedContent,
                       replacements: List[Replacement]) -> str:
        """Replace secrets while preserving structure"""
        pass

    @abstractmethod
    def extract_context(self, line: str, match: Match) -> str:
        """Extract context (e.g., variable name) for a match"""
        pass

    @abstractmethod
    def detect_encoding(self, file_path: str) -> str:
        """
        Detect file encoding.
        Returns encoding name or raises EncodingError.
        """
        pass

    @abstractmethod
    def handle_multiline_secret(self, start_line: int,
                               content: str) -> Optional[Detection]:
        """
        Detect secrets spanning multiple lines (e.g., PEM keys).
        Returns Detection with multiline metadata.
        """
        pass
```

## File Safety & Concurrency

### Design Principles

1. **No Corrupted Files**: Every write operation is atomic - files are never left in partial/corrupted state
2. **No Lost Data**: Transaction logs enable recovery from crashes at any point
3. **No Race Conditions**: File locking prevents concurrent modification
4. **No Memory Exhaustion**: Streaming support for files of any size

### Atomic Write Operations

All file modifications use this pattern:

```python
def atomic_write(filepath: str, content: str,
                transaction_log: TransactionLog):
    """
    Atomic write implementation:
    1. Write to temp file in same directory (ensures same filesystem)
    2. Log operation to transaction log
    3. Set correct permissions on temp file
    4. Atomic rename temp -> target (OS-level atomic operation)
    5. Commit transaction
    """
    temp_path = f"{filepath}.tmp.{uuid.uuid4()}"

    try:
        # Log operation before making changes
        txn = transaction_log.begin_transaction("FILE_WRITE")
        transaction_log.log_operation(txn, "WRITE", filepath, {
            "temp_file": temp_path,
            "original_hash": hash_file(filepath) if exists(filepath) else None
        })

        # Write to temp file
        with open(temp_path, 'w', encoding='utf-8') as f:
            f.write(content)

        # Preserve permissions
        if exists(filepath):
            shutil.copystat(filepath, temp_path)

        # Atomic rename
        os.replace(temp_path, filepath)

        # Commit transaction
        transaction_log.commit_transaction(txn)

    except Exception as e:
        # Clean up temp file
        if exists(temp_path):
            os.remove(temp_path)
        transaction_log.rollback_transaction(txn)
        raise
```

### File Locking Strategy

Uses platform-appropriate locking:
- **Unix**: `fcntl.flock()` for advisory locks
- **Windows**: `msvcrt.locking()` for mandatory locks

Lock scope:
- **Read operations** (scan, detect): Shared lock (multiple readers OK)
- **Write operations** (protect, restore): Exclusive lock (no concurrent access)

### Transaction Log Format

JSON-lines format for easy parsing and recovery:

```json
{"timestamp": "2025-01-15T10:30:00Z", "txn_id": "abc123", "operation": "BEGIN", "type": "PROTECT_SESSION"}
{"timestamp": "2025-01-15T10:30:01Z", "txn_id": "abc123", "operation": "BACKUP", "file": ".env", "backup_path": ".secret-guard/backups/env_abc123.bak"}
{"timestamp": "2025-01-15T10:30:02Z", "txn_id": "abc123", "operation": "PROTECT", "file": ".env", "session": "abc123", "mapping_hash": "def456"}
{"timestamp": "2025-01-15T10:30:03Z", "txn_id": "abc123", "operation": "COMMIT"}
```

### Crash Recovery Process

1. **Detect**: Check for uncommitted transactions in log
2. **Analyze**: Determine which operations completed successfully
3. **Decision**:
   - If BACKUP completed but PROTECT failed → restore from backup
   - If PROTECT completed but COMMIT missing → validate file integrity, commit or rollback
   - If multiple files in session → restore all to consistent state
4. **Execute**: Perform recovery operations with new transaction
5. **Verify**: Check file hashes match expected state
6. **Report**: Inform user of recovery actions taken

### Large File Streaming

Files exceeding `file_safety.streaming.threshold_mb` are processed in chunks:

```python
def stream_file(filepath: str, chunk_size: int = 65536):
    """
    Stream file in chunks with overlap to handle secrets
    spanning chunk boundaries.
    """
    overlap = 1024  # Bytes to overlap between chunks
    buffer = ""

    with open(filepath, 'r', encoding='utf-8') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break

            # Combine with overlap from previous chunk
            combined = buffer + chunk

            # Process combined chunk
            yield combined

            # Keep end of chunk as buffer for next iteration
            buffer = combined[-overlap:] if len(combined) > overlap else combined
```

## Key Management & Recovery

### Key Storage Backends

**Priority**: Try backends in order until one succeeds

1. **System Keyring** (default)
   - macOS: Keychain
   - Linux: Secret Service API (GNOME Keyring, KWallet)
   - Windows: Credential Manager
   - **Pros**: Secure, OS-integrated, no password needed
   - **Cons**: May not be available in headless/CI environments

2. **Encrypted File** (fallback)
   - File: `.secret-guard/keyfile.enc`
   - Encrypted with user-provided master password
   - **Pros**: Works everywhere, portable
   - **Cons**: Requires password entry

3. **Environment Variable** (CI/CD only)
   - Variable: `SECRET_GUARD_KEY`
   - Base64-encoded encryption key
   - **Pros**: Works in automated environments
   - **Cons**: Less secure, visible in process listings
   - **Limitation**: Restore operations only (never generate new keys)

### Key Derivation

Master password → encryption key:

```python
def derive_key(password: str, salt: bytes, iterations: int = 100000) -> bytes:
    """
    PBKDF2-HMAC-SHA256 key derivation.

    - Salt: 32 random bytes, stored with encrypted data
    - Iterations: Configurable, default 100k (adjust based on security needs)
    - Output: 32-byte key for AES-256
    """
    return hashlib.pbkdf2_hmac('sha256',
                               password.encode('utf-8'),
                               salt,
                               iterations,
                               dklen=32)
```

### Key Rotation

Periodic key rotation for enhanced security:

```python
def rotate_encryption_key():
    """
    Key rotation process:
    1. Generate new encryption key
    2. Re-encrypt all active session mappings
    3. Update emergency backup
    4. Keep old key for N days (decrypt-only)
    5. After grace period, purge old key
    """
    # Transaction-based for crash safety
    txn = transaction_log.begin_transaction("KEY_ROTATION")

    try:
        # Generate new key
        new_key = generate_key()

        # Re-encrypt all sessions
        for session in list_active_sessions():
            for filepath, mapping in session.mappings.items():
                old_encrypted = mapping.encrypted_secrets
                decrypted = decrypt(old_encrypted, old_key)
                new_encrypted = encrypt(decrypted, new_key)
                mapping.encrypted_secrets = new_encrypted
                save_mapping(session.id, filepath, mapping)

        # Update key storage
        key_manager.save_key(new_key)
        key_manager.mark_old_key(old_key, retention_days=7)

        # Update emergency backup
        recovery_manager.create_emergency_backup(new_key, password)

        transaction_log.commit_transaction(txn)

    except Exception as e:
        transaction_log.rollback_transaction(txn)
        raise KeyRotationError(f"Rotation failed: {e}")
```

### Recovery Procedures

**Scenario 1: Lost Master Password**

```bash
# Use emergency recovery backup (requires emergency password)
secret-guard keys recover --emergency

# If emergency backup also lost: PERMANENT DATA LOSS
# Prevention: Backup emergency password in password manager
```

**Scenario 2: Corrupted Keyring**

```bash
# Fallback to encrypted file storage
secret-guard keys migrate --from=keyring --to=file

# Requires master password to re-encrypt
```

**Scenario 3: Session Encrypted with Old Key**

```bash
# Tool automatically tries recent keys
# If key not found, prompts for recovery

secret-guard restore .
# > Warning: Encryption key not found
# > Attempt recovery? [Y/n]
```

### Key Security Best Practices

1. **Never log encryption keys** - only log key IDs/hashes
2. **Clear keys from memory** - zero out bytes after use
3. **Secure file permissions** - 0600 for keyfile.enc
4. **Emergency backup offline** - store emergency password in password manager
5. **Regular rotation** - rotate keys every 90 days in high-security environments

## Interactive Review & Allowlisting

### Interactive Mode UX

When `--interactive` flag is used or `detection.interactive: true` in config:

```
Scanning for secrets in .env...

[1/3] Potential secret detected:
  File: .env:12
  Pattern: Generic API Key
  Confidence: medium

  Context:
  10: # Authentication
  11: AUTH_PROVIDER=oauth
  12: API_KEY=sk_live_abc123def456ghi789
  13: API_SECRET=sk_test_xyz789

  Is this a real secret? [Y/n/allowlist]: y

[2/3] Potential secret detected:
  File: .env:25
  Pattern: High Entropy String
  Confidence: medium

  Context:
  23: # Test configuration
  24: TEST_MODE=true
  25: TEST_API_KEY=test_mock_key_12345
  26:

  Is this a real secret? [Y/n/allowlist]: allowlist

  ✓ Added to allowlist (will be ignored in future scans)

[3/3] Potential secret detected:
  File: .env:30
  Pattern: Database URL
  Confidence: high

  Context:
  28: # Database
  29: DB_HOST=localhost
  30: DATABASE_URL=postgres://user:pass@localhost/db
  31:

  Is this a real secret? [Y/n/allowlist]: y

Summary:
  2 secrets to protect
  1 false positive allowlisted

Proceed with protection? [Y/n]: y
```

### Allowlist Storage

Allowlist stored in `.secret-guard/allowlist.json`:

```json
{
  "version": 1,
  "entries": [
    {
      "type": "hash",
      "hash": "sha256:abc123...",
      "description": "Test API key used in unit tests",
      "added": "2025-01-15T10:30:00Z",
      "context": ".env:25"
    },
    {
      "type": "pattern",
      "pattern": "test_mock_.*",
      "description": "Mock credentials for testing",
      "added": "2025-01-15T10:35:00Z"
    }
  ]
}
```

**Security note**: Actual secret values are NEVER stored in plaintext. Hash-based allowlisting uses SHA256(value) to check matches without storing the secret itself.

### Allowlist Management Commands

```bash
# Add specific value (stores hash only)
secret-guard allowlist add "test_api_key_12345" --description "Test mock key"

# Add pattern
secret-guard allowlist add-pattern "MOCK_.*" --description "Mock credentials"

# List all entries
secret-guard allowlist list
# Output:
# Hash entries:
#   1. sha256:abc123... - Test API key used in unit tests (.env:25)
# Pattern entries:
#   2. MOCK_.* - Mock credentials

# Remove entry
secret-guard allowlist remove 1

# Clear all (with confirmation)
secret-guard allowlist clear
```

### Auto-Allowlist in Interactive Mode

When `detection.auto_allowlist: true`:

- Items marked as false positives in interactive review automatically added to allowlist
- Applies to future scans
- User notified when previously-allowlisted items encountered

## Edge Case Handling

### Multi-Line Secrets

**Challenge**: PEM keys, certificates, and JSON strings span multiple lines

**Solution**: Format-specific multi-line detection

```python
# In parsers/generic_parser.py
def handle_multiline_secret(self, content: str, start_pos: int) -> Optional[Detection]:
    """
    Detect multi-line secrets like PEM keys:

    -----BEGIN PRIVATE KEY-----
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7...
    (multiple lines)
    -----END PRIVATE KEY-----
    """
    # Look for BEGIN marker
    if "-----BEGIN" in content[start_pos:start_pos+100]:
        # Find matching END marker
        end_marker = "-----END"
        end_pos = content.find(end_marker, start_pos)
        if end_pos != -1:
            # Extract full multi-line secret
            full_secret = content[start_pos:end_pos + len(end_marker)]
            return Detection(
                start_line=count_lines(content[:start_pos]),
                end_line=count_lines(content[:end_pos]),
                matched_text=full_secret,
                pattern_name="Private Key",
                confidence="high",
                is_multiline=True
            )
    return None
```

### Large File Handling

**Threshold**: Files > 10 MB trigger streaming mode

**Streaming Process**:
1. Process file in 64 KB chunks
2. Maintain 1 KB overlap between chunks to catch secrets spanning boundaries
3. Use iterator pattern to avoid loading entire file into memory
4. Parsers implement `parse_streaming()` method

**Memory bounds**: O(chunk_size) instead of O(file_size)

### Character Encoding

**Detection Strategy**:
1. Try UTF-8 (most common)
2. Use `chardet` library for detection if UTF-8 fails
3. Fall back to latin-1 (never fails, but may be incorrect)
4. Store detected encoding in session metadata
5. Restore using same encoding

**Preservation**:
```python
class FileInfo:
    path: str
    encoding: str  # Detected encoding
    line_ending: str  # \n, \r\n, \r
    has_bom: bool  # Byte order mark presence

# Restore exactly as original
def restore_file(file_info: FileInfo, content: str):
    """Preserve encoding, line endings, BOM"""
    if file_info.has_bom:
        content = '\ufeff' + content  # Add BOM

    content = content.replace('\n', file_info.line_ending)

    with open(file_info.path, 'w', encoding=file_info.encoding) as f:
        f.write(content)
```

### Explicit Scope Limitations

**Out of Scope** (documented, graceful errors):

1. **Binary file formats**: `.pdf`, `.docx`, `.xlsx`
   - Error: "Binary files not supported. Extract text first."

2. **Compiled/minified code**: `.min.js`, `.pyc`
   - Warning: "Minified files may produce false positives"

3. **Large binary blobs in text files**: Base64 > 10 KB
   - Skip detection, too many false positives

4. **Secrets in code logic**: `password = "".join([chr(x) for x in [72,101,108,108,111]])`
   - Requires static analysis, out of scope

5. **Encrypted/encoded secrets**: Already encrypted values
   - Detection would be double-encryption

**Handling**:
```python
def should_scan_file(filepath: str) -> Tuple[bool, Optional[str]]:
    """
    Returns: (should_scan, skip_reason)
    """
    # Binary file check
    if is_binary(filepath):
        return False, "Binary file format"

    # Size check
    if get_file_size(filepath) > MAX_FILE_SIZE:
        return False, f"File exceeds maximum size ({MAX_FILE_SIZE})"

    # Encoding check
    try:
        detect_encoding(filepath)
    except EncodingError:
        return False, "Unable to detect text encoding"

    return True, None
```

## Implementation Phases

**Priority**: Safety and reliability first, features second

### Phase 1: Foundation & Safety (Weeks 1-2)

**Core Infrastructure**:
- File scanner with glob pattern matching
- Pattern registry with built-in patterns
- Entropy-based detection
- Basic parsers (env, yaml, json)
- **File locking mechanism**
- **Atomic write operations**
- **Transaction logging**

**Deliverable**: Safe file scanning and modification without protection features

### Phase 2: Key Management (Week 2-3)

**Key Infrastructure**:
- **Multiple key storage backends** (keyring, file, env)
- **Key derivation** (PBKDF2)
- **Emergency backup and recovery**
- **Key rotation support**

**Deliverable**: Robust key management system ready for encryption

### Phase 3: Protection & Encryption (Week 3-4)

**Core Features**:
- Encryption/decryption with AES-256-GCM
- Session management with validation
- **Crash recovery from transaction logs**
- File backup system (encrypted)
- Protect/restore commands
- Context-preserving placeholders

**Deliverable**: Working protect/restore workflow with crash safety

### Phase 4: Interactive Review & Allowlisting (Week 4)

**User Experience**:
- **Interactive review UI**
- **Allowlist management** (storage, CLI commands)
- **Auto-allowlist from interactive mode**
- Enhanced detection with allowlist checking

**Deliverable**: Production-ready detection with false positive management

### Phase 5: CLI & Advanced Features (Week 5)

**Polish**:
- Complete CLI with all commands
- Configuration management
- JSON/HTML reporters
- Progress indicators
- **Session repair command**
- **Large file streaming support**

**Deliverable**: Full-featured CLI tool

### Phase 6: Testing & Documentation (Week 6+)

**Quality Assurance**:
- **Comprehensive unit tests**
- **Crash recovery integration tests**
- **Security testing and fuzzing**
- **Performance benchmarks** for large codebases
- **Concurrent access tests**
- Complete documentation
- Integration guides

**Deliverable**: Production-ready release

## Testing Strategy

### Unit Tests

**Coverage targets**: >90% for core modules

**Key areas**:
- Pattern matching accuracy
- Entropy calculation
- Encryption/decryption roundtrips (property-based testing)
- Key derivation
- Allowlist matching (hash and pattern)
- File locking (mock concurrent access)
- Transaction log operations

**Property-based testing** (using `hypothesis`):
```python
@given(st.text(min_size=1))
def test_encryption_roundtrip(plaintext):
    """Any text should decrypt to original after encryption"""
    encrypted = encryptor.encrypt_value(plaintext)
    decrypted = encryptor.decrypt_value(encrypted)
    assert decrypted == plaintext

@given(st.text(min_size=16))
def test_entropy_calculation(text):
    """Entropy should be between 0 and 8 bits per character"""
    entropy = detector.calculate_entropy(text)
    assert 0 <= entropy <= 8
```

### Integration Tests

**Scenarios**:

1. **Full protect/restore cycle**
   - Protect directory with multiple file types
   - Verify secrets replaced with placeholders
   - Restore and verify exact original content
   - Check file permissions preserved

2. **Crash recovery**
   - Simulate crash at various points during protect
   - Run recovery procedure
   - Verify files in consistent state
   - Test recovery from partial multi-file operations

3. **Concurrent access**
   - Multiple processes attempting to protect same files
   - Verify proper locking behavior
   - Ensure no corruption or race conditions

4. **Large file handling**
   - Test with files > 100 MB
   - Verify streaming works correctly
   - Check memory usage stays bounded
   - Test secrets spanning chunk boundaries

5. **Session validation and repair**
   - Corrupt session metadata
   - Test validation detection
   - Verify repair functionality
   - Test with missing backup files

6. **Key rotation**
   - Rotate key with active sessions
   - Verify all sessions still restorable
   - Test rollback on rotation failure

### Security Tests

**Penetration testing**:
- Attempt to extract plaintext from encrypted session data
- Test key derivation strength (timing attacks)
- Verify secure memory cleanup
- Check file permissions on sensitive files

**Fuzzing**:
```python
# Fuzz parsers with malformed input
@given(st.binary())
def test_parser_doesnt_crash(binary_data):
    """Parser should handle any input without crashing"""
    try:
        parser.parse(binary_data.decode('utf-8', errors='ignore'))
    except ParserError:
        pass  # Expected for malformed input
    except Exception as e:
        pytest.fail(f"Unexpected exception: {e}")
```

**Dependency scanning**:
- Regular `safety check` for known vulnerabilities
- `bandit` for security issues in code
- Automated security advisories

### Performance Benchmarks

**Test scenarios**:

1. **Large codebase scanning**
   - 10,000 files, 1 GB total size
   - Target: < 60 seconds for full scan
   - Memory: < 500 MB peak usage

2. **Large file processing**
   - Single 500 MB JSON file
   - Target: < 30 seconds streaming scan
   - Memory: < 100 MB (verify streaming works)

3. **Protection operations**
   - 1,000 files with 10 secrets each
   - Target: < 30 seconds for protect
   - Target: < 10 seconds for restore

**Benchmarking tool**:
```bash
secret-guard benchmark --suite=full
# Output:
# Scan (10K files): 45.2s ✓
# Large file (500MB): 28.3s ✓
# Protect (1K files): 22.1s ✓
# Restore (1K files): 8.7s ✓
```

### Chaos Engineering

**Failure injection tests**:

```python
def test_crash_during_protect(tmp_path):
    """Simulate crash at random point during protect"""
    files = create_test_files(tmp_path, count=10)

    # Start protect operation
    session = SessionManager(tmp_path / ".secret-guard")
    transaction_log = TransactionLog(tmp_path / ".secret-guard" / "txn.log")

    # Inject crash at random operation
    with inject_crash_after_random_operation():
        try:
            protect_files(files, session, transaction_log)
        except SimulatedCrash:
            pass

    # Verify recovery works
    recovery_result = transaction_log.recover_from_crash()
    assert recovery_result.success

    # Verify files in consistent state (either all protected or all original)
    verify_file_consistency(files)
```

## Future Considerations

These enhancements are documented for potential future implementation but are not required for initial release:

### Pattern Auto-Updates

**Concept**: Keep secret detection patterns current with emerging formats

**Approach**:
- Community-maintained pattern repository (similar to virus definitions)
- `secret-guard patterns update` command to fetch latest
- Semantic versioning for pattern compatibility
- User review before auto-applying new patterns

**Challenges**:
- Pattern quality control
- False positive rate management
- Backwards compatibility

**Timeline**: Consider for v2.0 after user feedback on initial patterns

### Security Audit

**Scope**: Third-party security review of cryptographic implementation

**Areas**:
- Encryption algorithm usage
- Key derivation parameters
- Random number generation
- Memory handling of sensitive data
- Side-channel attack resistance

**Providers**: Trail of Bits, NCC Group, or similar

**Timeline**: Before v1.0 production release if budget allows

### Internationalization (i18n)

**Scope**: Multi-language support for error messages and CLI output

**Approach**:
- GNU gettext or similar i18n framework
- Start with English, Spanish, Chinese
- Community contributions for additional languages

**Challenges**:
- Interactive prompts in multiple languages
- Right-to-left language support in CLI
- Encoding issues in error messages

**Timeline**: Consider for v1.5 after establishing user base

### Additional Future Enhancements

1. **Cloud secret detection**: Patterns for Azure, GCP, additional providers
2. **CI/CD integrations**: GitHub Actions, GitLab CI, CircleCI plugins
3. **IDE extensions**: VS Code, JetBrains integration
4. **Team features**: Shared allowlists, policy enforcement
5. **Audit logging**: Detailed logs of who protected/restored what
6. **Secret rotation helpers**: Generate new secrets and update files
7. **Compliance reporting**: SOC 2, HIPAA-friendly audit trails

## Key Technical Decisions

**Language**: Python 3.9+
- Excellent cryptography libraries
- Rich CLI ecosystem
- Strong file I/O and text processing
- Cross-platform support

**Dependencies**:

Core:
- `cryptography` - AES-256-GCM encryption, PBKDF2
- `click` - CLI framework with rich features
- `pyyaml` - YAML parsing and manipulation
- `python-dotenv` - .env file parsing
- `keyring` - System keyring integration
- `pathspec` - .gitignore-style pattern matching

File safety:
- `filelock` - Cross-platform file locking
- `chardet` - Character encoding detection

Interactive:
- `questionary` - Beautiful interactive prompts
- `rich` - Terminal formatting and progress bars

Testing:
- `pytest` - Test framework
- `hypothesis` - Property-based testing
- `pytest-timeout` - Timeout for hanging tests
- `pytest-xdist` - Parallel test execution

Security:
- `safety` - Dependency vulnerability scanning
- `bandit` - Python security linter

**Security Principles**:

1. **Defense in Depth**:
   - Multiple key storage backends
   - Transaction logs for crash recovery
   - Emergency key backups
   - File locking prevents races

2. **Fail Secure**:
   - Default to interactive mode on ambiguous detections
   - Require explicit confirmation for destructive operations
   - Crash recovery defaults to safe state (restore original)

3. **Minimal Trust**:
   - Verify file integrity before/after operations
   - Validate session metadata on load
   - Check encryption roundtrips

4. **Auditability**:
   - Transaction logs record all operations
   - Session metadata tracks what was protected when
   - Clear error messages for troubleshooting

5. **Key Security**:
   - Keys never stored in plaintext
   - Keys never logged
   - Memory cleared after use
   - Secure file permissions (0600)

**Architecture Patterns**:

- **Command Pattern**: Each CLI command is a separate module
- **Strategy Pattern**: Multiple key storage backends
- **Template Method**: Parser base class with format-specific implementations
- **Transaction Pattern**: Write-ahead logging for crash recovery
- **Builder Pattern**: Configuration building and validation

This audited implementation plan provides a production-ready foundation for secret-guard with comprehensive safety, security, and usability features. The phased approach prioritizes reliability and core functionality before advanced features, ensuring a solid foundation for long-term success.
