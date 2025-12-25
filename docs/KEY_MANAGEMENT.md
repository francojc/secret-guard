# Key Management System

## Overview

Secret-Guard uses a flexible, secure key management system to protect your encryption keys. The system provides multiple storage backends, emergency recovery capabilities, and key rotation support to ensure your keys are both secure and accessible when needed.

### Key Features

- **Multiple Storage Backends**: Choose between system keyring, encrypted file, or environment variables
- **Emergency Recovery**: Create encrypted emergency backups with separate passwords
- **Key Rotation**: Rotate encryption keys while preserving old keys for decryption
- **Strong Encryption**: AES-256-GCM with PBKDF2 key derivation (100,000 iterations)
- **Cross-Platform**: Works on macOS, Linux, and Windows

## Architecture

### Components

```
┌─────────────────────────────────────────────┐
│         Key Management System               │
├─────────────────────────────────────────────┤
│  ┌───────────┐  ┌───────────┐  ┌─────────┐ │
│  │  Keyring  │  │   File    │  │   Env   │ │
│  │  Backend  │  │  Backend  │  │ Backend │ │
│  └───────────┘  └───────────┘  └─────────┘ │
│                                             │
│  ┌─────────────────────────────────────┐   │
│  │    Emergency Recovery Manager       │   │
│  └─────────────────────────────────────┘   │
│                                             │
│  ┌─────────────────────────────────────┐   │
│  │      Key Rotation Function          │   │
│  └─────────────────────────────────────┘   │
└─────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────┐
│       Cryptographic Utilities               │
├─────────────────────────────────────────────┤
│  - AES-256-GCM Encryption                   │
│  - PBKDF2 Key Derivation                    │
│  - Key Generation                           │
│  - Entropy Analysis                         │
└─────────────────────────────────────────────┘
```

### Storage Backends

Secret-Guard supports three storage backends, each with different trade-offs:

| Backend | Security | Convenience | Use Case |
|---------|----------|-------------|----------|
| Keyring | High | High | Primary (recommended) |
| File | High | Medium | Keyring unavailable |
| Environment | Medium | Low | CI/CD only |

## Storage Backends

### Keyring Backend (Recommended)

Uses your operating system's secure credential storage.

**Platforms**:

- macOS: Keychain
- Linux: Secret Service (GNOME Keyring, KWallet)
- Windows: Credential Manager

**Advantages**:

- No password required (uses OS authentication)
- Encrypted by OS
- Integrated with system security
- Most convenient for daily use

**Disadvantages**:

- Not available in headless/CI environments
- Platform-dependent behavior
- Cannot be version controlled

**Usage**:

```python
from secret_guard.storage.keyring import KeyringBackend
from secret_guard.utils.crypto import generate_encryption_key

# Initialize
manager = KeyringBackend()

# Save key
key = generate_encryption_key()
manager.save_key(key, "current")

# Load key
loaded_key = manager.load_key("current")

# List keys
keys = manager.list_keys()
for key_info in keys:
    print(f"{key_info.key_id}: {key_info.created}")
```

### File Backend

Stores keys in an encrypted file protected by a master password.

**File Format**:

```json
{
  "version": 1,
  "salt": "base64-encoded-salt",
  "iterations": 100000,
  "keys": {
    "current": {
      "encrypted": "base64-encoded-encrypted-key",
      "created": "2024-01-01T00:00:00",
      "backend": "file"
    }
  }
}
```

**Advantages**:

- Works everywhere (no system dependencies)
- Portable across machines
- Can be version controlled (encrypted)
- Backup-friendly

**Disadvantages**:

- Requires password entry
- Password must be remembered
- Less convenient than keyring

**Security**:

- Password never stored (only salt)
- PBKDF2 with 100,000 iterations
- AES-256-GCM authenticated encryption
- File permissions: 0600 (owner read/write only)

**Usage**:

```python
from secret_guard.storage.file_backend import FileBackend
from secret_guard.utils.crypto import generate_encryption_key

# Initialize with password
manager = FileBackend(".secret-guard", "strong-master-password")

# Save key
key = generate_encryption_key()
manager.save_key(key, "current")

# Load key
loaded_key = manager.load_key("current")

# Change password
manager.change_password("new-stronger-password")

# Verify password
if manager.verify_password():
    print("Password is correct")
```

### Environment Backend (CI/CD Only)

Reads keys from environment variables. **Read-only** - keys must be set externally.

**Variable Format**: `SECRET_GUARD_KEY_<KEY_ID>`

Example: `SECRET_GUARD_KEY_CURRENT` contains the current encryption key

**Advantages**:

- Works in any environment
- Simple CI/CD integration
- No dependencies

**Disadvantages**:

- Less secure (visible in process listings)
- Read-only (cannot create new keys)
- Keys visible in environment

**Security Warning**: Environment variables are less secure than keyring or file storage. Only use in automated environments where alternatives aren't available. Never use for long-lived keys or production secrets.

**Usage**:

```bash
# Set environment variable (in CI/CD system)
export SECRET_GUARD_KEY_CURRENT="base64-encoded-key"
```

```python
from secret_guard.storage.keyring import EnvBackend

# Initialize
manager = EnvBackend()

# Load key (set externally)
key = manager.load_key("current")

# List available keys
keys = manager.list_keys()
```

## Backend Selection

Secret-Guard automatically selects the best available backend with fallback support.

**Selection Priority**:

1. Configured primary backend
2. Fallback backend (if specified and primary fails)
3. Error if no backend available

**Configuration** (`config.yaml`):

```yaml
key_management:
  backend: keyring    # Primary: keyring, file, or env
  fallback: file      # Fallback if primary unavailable
```

**Programmatic Selection**:

```python
from secret_guard.storage.keyring import get_key_manager
from secret_guard.core.config import Config

# Load config
config = Config()

# Get manager (auto-selects backend)
manager = get_key_manager(config)

# Or specify password for file backend
manager = get_key_manager(config, password="master-password")
```

## Emergency Recovery

The Emergency Recovery system creates encrypted backups of your encryption keys with a **separate password** from your main storage. This enables recovery when primary key storage is lost or corrupted.

### Use Cases

- Lost keyring access (OS reinstall, keyring corruption)
- Forgotten file backend password
- Key storage migration
- Disaster recovery

### Creating Emergency Backup

```python
from secret_guard.storage.recovery import KeyRecoveryManager
from secret_guard.storage.file_backend import FileBackend

# Get your current encryption key
manager = FileBackend(".secret-guard", "main-password")
key = manager.load_key("current")

# Create emergency backup
recovery = KeyRecoveryManager(".secret-guard/recovery.enc")
backup_info = recovery.create_emergency_backup(
    key,
    "different-emergency-password-123",  # DIFFERENT from main password
    "current"
)

print(f"Backup created: {backup_info.path}")
print(f"Created: {backup_info.created}")
```

**Important**: Use a DIFFERENT password than your main key storage. Store the emergency password in a password manager or write it down securely.

### Verifying Backup

Always verify your emergency backup immediately after creation:

```python
# Verify backup works
if recovery.verify_backup("emergency-password"):
    print("✓ Backup verified successfully")
else:
    print("✗ Backup verification failed - create new backup!")
```

### Recovering from Backup

```python
from secret_guard.storage.recovery import KeyRecoveryManager

# Initialize recovery manager
recovery = KeyRecoveryManager(".secret-guard/recovery.enc")

# Recover key
result = recovery.recover_key("emergency-password")

if result.success:
    print(f"✓ Recovered key: {result.key_id}")

    # Restore to new file backend
    from secret_guard.storage.file_backend import FileBackend
    new_manager = FileBackend(".secret-guard", "new-password")
    new_manager.save_key(result.recovered_key, "current")

    print("✓ Key restored to new storage")
else:
    print(f"✗ Recovery failed: {result.message}")
```

### Updating Emergency Backup

Update your emergency backup after key rotation:

```python
# After rotating key
new_key = manager.load_key("current")

# Update emergency backup
recovery.update_backup(
    "old-emergency-password",
    new_key,
    new_password="new-emergency-password",  # Optional
    new_key_id="current"  # Optional
)
```

## Key Rotation

Rotate encryption keys periodically (recommended: every 90 days) to maintain security.

**Process**:

1. Generate new key
2. Save new key with timestamp ID
3. Update "current" pointer to new key
4. Archive old key for decrypting existing data
5. Return new key ID

**Note**: Re-encryption of session data happens in Phase 3 when SessionManager is implemented. This function only handles key rotation itself.

### Basic Rotation

```python
from secret_guard.storage.keyring import rotate_encryption_key
from secret_guard.storage.file_backend import FileBackend

# Initialize backend
manager = FileBackend(".secret-guard", "password")

# Create initial key
from secret_guard.utils.crypto import generate_encryption_key
key = generate_encryption_key()
manager.save_key(key, "current")

# Rotate key
new_key_id = rotate_encryption_key(manager)

print(f"New key ID: {new_key_id}")
print(f"Old key archived for decryption")

# Current key is now the new key
current_key = manager.load_key("current")

# Old key is still available (archived)
keys = manager.list_keys()
archived_keys = [k for k in keys if k.key_id.startswith("old_")]
print(f"Archived keys: {len(archived_keys)}")
```

### Rotation with Emergency Backup Update

```python
# Rotate key
new_key_id = rotate_encryption_key(manager)

# Update emergency backup
new_key = manager.load_key("current")
recovery.update_backup("emergency-password", new_key)

print("✓ Key rotated and emergency backup updated")
```

### Key Retention

Old keys are archived with timestamps for decrypting data encrypted with previous keys. Clean up old keys after a grace period (default: 7 days).

```python
# List all keys
keys = manager.list_keys()

# Find old keys
import datetime
for key_info in keys:
    if key_info.key_id.startswith("old_"):
        age_days = (datetime.datetime.utcnow() - key_info.created).days
        if age_days > 7:
            print(f"Old key {key_info.key_id} is {age_days} days old")
            # Optionally delete if no longer needed
            # manager.delete_key(key_info.key_id)
```

## Security Best Practices

### Key Management

1. **Use Keyring Backend**: When available, use the keyring backend for best security and convenience
2. **Strong Passwords**: For file backend, use strong passwords (min 16 chars, mixed case, numbers, symbols)
3. **Emergency Backups**: Always create emergency backups with DIFFERENT passwords
4. **Verify Backups**: Test emergency backups immediately after creation
5. **Offline Storage**: Consider storing emergency backup file offline (USB drive, paper backup)

### Key Rotation

1. **Regular Rotation**: Rotate keys every 90 days
2. **Update Backups**: Always update emergency backups after rotation
3. **Grace Period**: Keep old keys for 7-14 days to allow decryption of existing data
4. **Document Rotation**: Log key rotation dates and new key IDs

### Password Management

1. **Different Passwords**: Use different passwords for main storage and emergency backups
2. **Password Manager**: Store emergency passwords in a password manager
3. **No Reuse**: Never reuse passwords across systems
4. **Secure Storage**: For emergency passwords, consider offline storage (encrypted USB, paper in safe)

### Never Do This

- ❌ Log encryption keys (only log key IDs/hashes)
- ❌ Store keys in version control unencrypted
- ❌ Use same password for main and emergency backup
- ❌ Share keys across environments without proper security
- ❌ Use environment backend for long-lived production keys
- ❌ Forget to create emergency backups
- ❌ Skip backup verification

## Troubleshooting

### Keyring Not Available

**Error**: `KeyringNotAvailableError: No keyring backend available`

**Solutions**:

1. Configure file backend as primary:
   ```yaml
   key_management:
     backend: file
   ```

2. Or configure fallback:
   ```yaml
   key_management:
     backend: keyring
     fallback: file
   ```

3. Install keyring support:
   - macOS: Built-in (Keychain)
   - Linux: `apt-get install gnome-keyring` or `apt-get install kwalletmanager`
   - Windows: Built-in (Credential Manager)

### Wrong Password

**Error**: `KeyStorageError: Failed to load key (wrong password or corrupted data?)`

**Solutions**:

1. Verify password is correct
2. Check for typos (passwords are case-sensitive)
3. Try emergency backup if available:
   ```python
   result = recovery.recover_key("emergency-password")
   ```

### Corrupted Keyfile

**Error**: `KeyStorageError: Failed to parse keyfile`

**Solutions**:

1. Restore from emergency backup:
   ```python
   result = recovery.recover_key("emergency-password")
   manager.save_key(result.recovered_key, "current")
   ```

2. Check file permissions:
   ```bash
   ls -la .secret-guard/keyfile.enc
   # Should be: -rw------- (0600)
   ```

3. Restore from version control (if encrypted file is tracked)

### Key Not Found

**Error**: `KeyNotFoundError: Key not found: current`

**Solutions**:

1. List available keys:
   ```python
   keys = manager.list_keys()
   for key in keys:
       print(key.key_id)
   ```

2. Create new key if none exist:
   ```python
   key = generate_encryption_key()
   manager.save_key(key, "current")
   ```

3. Restore from emergency backup

### Environment Variable Not Set

**Error**: `KeyNotFoundError: Environment variable not set: SECRET_GUARD_KEY_CURRENT`

**Solutions**:

1. Set the environment variable:
   ```bash
   export SECRET_GUARD_KEY_CURRENT="base64-encoded-key"
   ```

2. Check variable name (must be uppercase with underscores)

3. Verify in CI/CD system configuration

## Complete Examples

### Initial Setup Workflow

```python
from secret_guard.storage.file_backend import FileBackend
from secret_guard.storage.recovery import KeyRecoveryManager
from secret_guard.utils.crypto import generate_encryption_key

# Step 1: Create file backend
manager = FileBackend(".secret-guard", "secure-main-password")

# Step 2: Generate encryption key
key = generate_encryption_key()
manager.save_key(key, "current")

# Step 3: Create emergency backup
recovery = KeyRecoveryManager(".secret-guard/emergency.enc")
backup_info = recovery.create_emergency_backup(
    key,
    "different-emergency-password",
    "current"
)

# Step 4: Verify backup
if recovery.verify_backup("different-emergency-password"):
    print("✓ Setup complete and verified")
else:
    print("✗ Backup verification failed!")
```

### Disaster Recovery Workflow

```python
from secret_guard.storage.recovery import KeyRecoveryManager
from secret_guard.storage.file_backend import FileBackend

# Step 1: Recover from emergency backup
recovery = KeyRecoveryManager(".secret-guard/emergency.enc")
result = recovery.recover_key("emergency-password")

if not result.success:
    print(f"Recovery failed: {result.message}")
    exit(1)

print(f"✓ Recovered key: {result.key_id}")

# Step 2: Create new storage with new password
new_manager = FileBackend(".secret-guard", "new-secure-password")
new_manager.save_key(result.recovered_key, "current")

# Step 3: Create new emergency backup
new_recovery = KeyRecoveryManager(".secret-guard/emergency-new.enc")
new_recovery.create_emergency_backup(
    result.recovered_key,
    "new-emergency-password",
    "current"
)

# Step 4: Verify
if new_recovery.verify_backup("new-emergency-password"):
    print("✓ Recovery complete and verified")
```

### Key Rotation Workflow

```python
from secret_guard.storage.keyring import rotate_encryption_key
from secret_guard.storage.file_backend import FileBackend
from secret_guard.storage.recovery import KeyRecoveryManager

# Initialize
manager = FileBackend(".secret-guard", "password")
recovery = KeyRecoveryManager(".secret-guard/emergency.enc")

# Rotate key
print("Rotating encryption key...")
new_key_id = rotate_encryption_key(manager)
print(f"✓ New key ID: {new_key_id}")

# Update emergency backup
new_key = manager.load_key("current")
recovery.update_backup("emergency-password", new_key)
print("✓ Emergency backup updated")

# Verify
if recovery.verify_backup("emergency-password"):
    print("✓ Rotation complete and verified")
```

## API Reference

### KeyManager (Abstract Base Class)

```python
class KeyManager(ABC):
    def save_key(self, key: bytes, key_id: str) -> None
    def load_key(self, key_id: str) -> bytes
    def delete_key(self, key_id: str) -> None
    def list_keys(self) -> List[KeyInfo]
    def key_exists(self, key_id: str) -> bool
```

### KeyringBackend

```python
class KeyringBackend(KeyManager):
    SERVICE_NAME = "secret-guard"

    def __init__(self)
    # All KeyManager methods
```

### FileBackend

```python
class FileBackend(KeyManager):
    KEYFILE_NAME = "keyfile.enc"
    ITERATIONS = 100000

    def __init__(self, storage_path: str, password: str)
    def change_password(self, new_password: str) -> None
    def verify_password(self) -> bool
    # All KeyManager methods
```

### EnvBackend

```python
class EnvBackend(KeyManager):
    VAR_PREFIX = "SECRET_GUARD_KEY_"

    def __init__(self)
    # Read-only: save_key and delete_key raise NotImplementedError
```

### KeyRecoveryManager

```python
class KeyRecoveryManager:
    ITERATIONS = 100000

    def __init__(self, backup_path: str)
    def create_emergency_backup(self, key: bytes, password: str,
                                key_id: str = "current") -> BackupInfo
    def recover_key(self, password: str) -> RecoveryResult
    def verify_backup(self, password: str) -> bool
    def update_backup(self, old_password: str, new_key: bytes,
                     new_password: Optional[str] = None,
                     new_key_id: Optional[str] = None) -> BackupInfo
    def backup_exists(self) -> bool
    def get_backup_info(self) -> Optional[dict]
```

### Helper Functions

```python
def get_key_manager(config, password: Optional[str] = None) -> KeyManager
def rotate_encryption_key(key_manager: KeyManager,
                         old_key_id: str = "current",
                         keep_old_days: int = 7) -> str
```

## Next Steps

After setting up key management:

1. **Phase 3**: Implement session management with encrypted mappings
2. **Phase 4**: Create backup system using encryption
3. **Phase 5**: Implement protect/restore commands
4. **Phase 6**: Integrate key rotation with session re-encryption

For more information, see:

- [Conceptual Plan](../conceptual_plan.md)
- [Implementation Plan](../implementation_plan.md)
- [Cryptographic Utilities](../src/secret_guard/utils/crypto.py)
