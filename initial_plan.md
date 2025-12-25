# Secret-Guard: Comprehensive Implementation Plan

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
2. **Protect**: Temporarily encrypt secrets in-place, replacing them with contextual placeholders
3. **Work**: Use AI tools, share files, or collaborate safely with sanitized versions
4. **Restore**: Seamlessly return secrets to their original state

Unlike secret vaults that require workflow changes or git-based tools that operate only on committed files, Secret-Guard works on your active working directory—protecting secrets exactly when and where you need them.

### Key Features

#### Intelligent Detection
- **Built-in patterns** for common secrets (AWS keys, GitHub tokens, JWTs, database URLs, private keys)
- **Entropy analysis** to catch high-randomness strings that pattern matching might miss
- **Format-aware parsing** that understands .env, YAML, JSON, and configuration file structures
- **Context preservation** that maintains variable names and structure while encrypting values

#### Safe Transformation
- **In-place protection** that modifies files directly or creates sanitized copies
- **Session-based operations** that track state and enable reliable restoration
- **Automatic backups** before any modification
- **Atomic operations** that ensure files are never left in a corrupted state

#### Developer-Friendly
- **Zero-config start** with sensible defaults and automatic detection
- **Flexible workflows** supporting one-off sanitization or persistent protection sessions
- **Integration hooks** for git, CI/CD, and AI coding tools
- **Rich reporting** with text, JSON, and HTML output formats

#### Production-Ready Security
- **AES-256-GCM encryption** with industry-standard key derivation
- **Secure key management** using system keyrings
- **Encrypted session storage** ensuring mapping data is never exposed
- **Memory safety** with automatic cleanup of sensitive data

## Use Cases

### AI-Assisted Development
```bash
# Protect secrets before letting AI refactor your auth code
secret-guard protect . && claude-code "refactor authentication module" && secret-guard restore
```

### Safe Code Sharing
```bash
# Create a sanitized version for Stack Overflow or code review
secret-guard sanitize src/ --output=./share/
```

### Onboarding & Documentation
```bash
# Generate example configuration files without exposing real credentials
secret-guard sanitize .env.production --output=.env.example
```

### Security Audits
```bash
# Scan your entire project for accidentally committed secrets
secret-guard scan . --report=html --output=audit-report.html
```

### Contractor Collaboration
```bash
# Protect production secrets while sharing staging/development environment
secret-guard protect . --include="*.production.*"
```

### Design Philosophy

Secret-Guard is built on several core principles:

**Principle of Least Surprise**: The tool should behave intuitively, with sensible defaults that work for 90% of use cases while remaining configurable for edge cases.

**Reversibility**: Every protection operation is fully reversible. Sessions maintain perfect state tracking to ensure secrets can always be restored.

**Context Awareness**: Unlike simple find-and-replace tools, Secret-Guard understands file formats and preserves semantic meaning. When it replaces `DATABASE_URL=postgres://...`, you still see `DATABASE_URL=SECRET_GUARD_abc123_DATABASE`.

**Defense in Depth**: The tool assumes multiple failure modes—crashed processes, interrupted sessions, accidental file deletion—and includes safeguards at every level.

**Composability**: Secret-Guard is designed to integrate with existing tools rather than replace them. It plays nicely with git, CI/CD pipelines, and AI coding assistants.

### What Secret-Guard Is Not

To set appropriate expectations:

- **Not a secret vault**: Use HashiCorp Vault, AWS Secrets Manager, or 1Password for centralized secret storage
- **Not a git history scanner**: Use tools like gitleaks or truffleHog to scan commit history for leaked secrets
- **Not a production secrets manager**: This tool is for development and collaboration workflows, not runtime secret injection
- **Not a security panacea**: It protects against accidental exposure but requires responsible use and doesn't replace other security practices

### Project Status

Secret-Guard is designed as a standalone tool with clear roadmap:

- **Phase 1**: Core detection and protection (standalone CLI)
- **Phase 2**: Session management and restoration
- **Phase 3**: Integration adapters for popular AI coding tools
- **Phase 4**: Enterprise features (team configurations, audit logging, policy enforcement)

### Contributing & Philosophy

Secret-Guard embraces the Unix philosophy of "do one thing well." It aims to be the definitive solution for temporary secret protection in development workflows—not by doing everything, but by doing this one thing exceptionally well.

The tool is designed to be:
- **Auditable**: Clear, readable code with comprehensive tests
- **Extensible**: Plugin architecture for custom patterns and integrations
- **Maintainable**: Minimal dependencies, clear separation of concerns
- **Documented**: Both for users and contributors

---

**In short**: Secret-Guard is the safety guard for your secrets in the age of AI-assisted development—protecting credentials when you need it, restoring them when you don't, and staying out of your way the rest of the time.

## Usage Documentation

```bash
# Installation
pip install secret-guard
# or
npm install -g secret-guard

# Initialize in a project (creates .secret-guard.yml config)
secret-guard init

# Scan for secrets without making changes
secret-guard scan [path]
secret-guard scan .                    # Current directory
secret-guard scan src/ --report=json   # Specific directory with JSON output

# Start a protection session (encrypt secrets in-place)
secret-guard protect [path]
secret-guard protect .                 # Protect current directory
secret-guard protect .env config/     # Protect specific files/directories
secret-guard protect --exclude="*.test.js"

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

# Configuration
secret-guard config set encryption.algorithm aes-256-gcm
secret-guard config set patterns.custom "MY_API_.*"
secret-guard config show

# Hooks for integration with other tools
secret-guard hook install git          # Install git pre-commit hook
secret-guard hook install pre-command  # Wrapper for CLI tools

# Examples
secret-guard protect . && npm test && secret-guard restore
secret-guard protect . && claude-code "refactor auth" && secret-guard restore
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

  # Medium-confidence patterns (require entropy check)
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

# Encryption settings
encryption:
  algorithm: "aes-256-gcm"
  key_derivation: "pbkdf2"
  iterations: 100000

# Placeholder format for encrypted values
placeholder:
  format: "SECRET_GUARD_{id}_{hint}"  # e.g., SECRET_GUARD_abc123_AWS
  preserve_context: true  # Keep key names visible

# Session settings
session:
  storage: ".secret-guard/"  # Local storage directory
  auto_cleanup_days: 7
  backup: true  # Create backups before protecting

# Output settings
output:
  verbosity: "normal"  # quiet, normal, verbose
  color: true
  report_format: "text"  # text, json, html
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
│   │   └── config.py               # Configuration handling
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
│   │   └── keyring.py              # Encryption key management
│   │
│   ├── commands/                   # CLI commands
│   │   ├── init.py
│   │   ├── scan.py
│   │   ├── protect.py
│   │   ├── restore.py
│   │   ├── sanitize.py
│   │   ├── sessions.py
│   │   ├── config.py
│   │   └── hook.py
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
│   ├── utils/
│   │   ├── crypto.py               # Cryptographic utilities
│   │   ├── file_utils.py           # File operations
│   │   ├── logger.py               # Logging
│   │   └── exceptions.py           # Custom exceptions
│   │
│   ├── cli.py                      # Main CLI entry point
│   └── __init__.py
│
├── tests/
│   ├── unit/
│   │   ├── test_detector.py
│   │   ├── test_encryptor.py
│   │   ├── test_parsers.py
│   │   └── test_session.py
│   ├── integration/
│   │   ├── test_protect_restore.py
│   │   └── test_sanitize.py
│   └── fixtures/
│       ├── sample.env
│       ├── sample.yml
│       └── sample_with_secrets.json
│
├── docs/
│   ├── README.md
│   ├── ARCHITECTURE.md
│   ├── PATTERNS.md                 # Secret pattern documentation
│   └── INTEGRATION.md              # Integration guide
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
        """Yield files matching include/exclude patterns"""
        pass

    def should_scan(self, filepath: str) -> bool:
        """Check if file should be scanned"""
        pass
```

### 2. `detector.py` - Secret Detector

```python
class SecretDetector:
    """
    Detects secrets in file content using patterns and entropy analysis.
    """

    def __init__(self, pattern_registry: PatternRegistry):
        pass

    def detect(self, content: str, parser: Parser) -> List[Detection]:
        """
        Returns list of Detection objects with:
        - line_number
        - column_start, column_end
        - matched_text
        - pattern_name
        - confidence (high/medium/low)
        - context (surrounding key name if applicable)
        """
        pass

    def calculate_entropy(self, text: str) -> float:
        """Shannon entropy calculation"""
        pass
```

### 3. `encryptor.py` - Encryption Handler

```python
class Encryptor:
    """
    Handles encryption/decryption with key management.
    """

    def __init__(self, config: Config):
        pass

    def protect(self, detections: List[Detection], content: str) -> Tuple[str, Mapping]:
        """
        Replace secrets with placeholders.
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
```

### 4. `session.py` - Session Manager

```python
class SessionManager:
    """
    Manages protection sessions with state tracking.
    """

    def __init__(self, storage_path: str):
        pass

    def create_session(self) -> Session:
        """Create new session with unique ID"""
        pass

    def save_mapping(self, session_id: str, filepath: str, mapping: Mapping):
        """Save file mapping to session"""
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
```

### 5. Parser Interface

```python
class Parser(ABC):
    """
    Base interface for format-specific parsers.
    Parsers understand file structure to preserve context.
    """

    @abstractmethod
    def parse(self, content: str) -> ParsedContent:
        """Parse file into structured format"""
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
```

## Implementation Phases

### Phase 1: Core Detection (Week 1-2)
- File scanner with glob pattern matching
- Pattern registry with built-in patterns
- Entropy-based detection
- Basic parsers (env, yaml, json)
- Text reporter

### Phase 2: Protection & Restoration (Week 2-3)
- Encryption/decryption with AES-256-GCM
- Session management
- File backup system
- Protect/restore commands
- Context-preserving placeholders

### Phase 3: CLI & UX (Week 3-4)
- Complete CLI with all commands
- Configuration management
- JSON/HTML reporters
- Error handling and validation
- Progress indicators

### Phase 4: Integration & Polish (Week 4+)
- Git hooks
- CLI wrapper functionality
- Sanitize command
- Comprehensive testing
- Documentation

## Key Technical Decisions

**Language**: Python (excellent crypto libraries, CLI tools, file handling)

**Dependencies**:
- `cryptography` - Encryption
- `click` - CLI framework
- `pyyaml` - YAML parsing
- `python-dotenv` - .env parsing
- `keyring` - Secure key storage
- `pathspec` - .gitignore-style pattern matching

**Security Principles**:
1. Keys never stored in plaintext
2. Session data encrypted at rest
3. Secure file permissions on .secret-guard/
4. Memory cleared after sensitive operations
5. Backup files encrypted

This scaffold provides a production-ready foundation for building secret-guard with clear separation of concerns and extensibility for future enhancements.
