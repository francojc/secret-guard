"""
Protect command for encrypting secrets in files.

This command:
- Scans files for secrets
- Creates encrypted backups
- Replaces secrets with placeholders
- Saves encrypted mappings to session
"""

import os
import sys
import click
from pathlib import Path
from typing import List, Optional

from secret_guard.core.config import load_config
from secret_guard.core.scanner import FileScanner
from secret_guard.core.detector import SecretDetector
from secret_guard.core.encryptor import Encryptor
from secret_guard.core.session import SessionManager
from secret_guard.core.file_locker import FileLocker
from secret_guard.core.transaction_log import TransactionLog
from secret_guard.storage.backup import BackupManager
from secret_guard.storage.keyring import get_key_manager
from secret_guard.patterns.registry import PatternRegistry
from secret_guard.patterns.builtin import BUILTIN_PATTERNS
from secret_guard.parsers.base import get_parser_for_file
from secret_guard.utils.file_utils import atomic_write


@click.command()
@click.argument('paths', nargs=-1, type=click.Path(exists=True))
@click.option(
    '--exclude',
    multiple=True,
    help='Additional exclude patterns (can be specified multiple times)'
)
@click.option(
    '--session-id',
    help='Use existing session ID (default: create new session)'
)
@click.option(
    '--interactive',
    '-i',
    is_flag=True,
    help='Interactively review each detection before protecting'
)
@click.option(
    '--allowlist-path',
    help='Path to allowlist file (default: ~/.local/state/secret-guard/allowlist.json)'
)
def protect(paths, exclude, session_id, interactive, allowlist_path):
    """
    Protect secrets in files by replacing them with encrypted placeholders.

    This command scans the specified paths for secrets, creates encrypted
    backups, and replaces detected secrets with placeholders. The original
    values are encrypted and stored in a session for later restoration.

    Examples:

        # Protect all files in current directory
        secret-guard protect .

        # Protect specific files
        secret-guard protect .env config.yaml

        # Interactive review (confirm each detection)
        secret-guard protect . --interactive

        # Protect with additional exclusions
        secret-guard protect . --exclude "*.log" --exclude "test/*"

        # Add to existing session
        secret-guard protect new-file.env --session-id abc123

        # Use custom allowlist file
        secret-guard protect . --allowlist-path /path/to/allowlist.json
    """
    # Load configuration
    try:
        config = load_config()
    except Exception as e:
        click.echo(f"Error loading configuration: {e}", err=True)
        sys.exit(1)

    # Add command-line exclusions to config
    if exclude:
        config.exclude.extend(exclude)

    # Default to current directory if no paths provided
    if not paths:
        paths = ['.']

    # Initialize components
    try:
        # Key management
        key_manager = get_key_manager(config)

        # Pattern registry
        pattern_registry = PatternRegistry()
        for pattern in BUILTIN_PATTERNS:
            pattern_registry.register(pattern)

        # Allowlist (if enabled)
        allowlist_manager = None
        if interactive or allowlist_path:
            from secret_guard.core.allowlist import AllowlistManager
            from secret_guard.commands.allowlist import get_default_allowlist_path

            path = allowlist_path or get_default_allowlist_path()
            allowlist_manager = AllowlistManager(path)

        # Core components
        scanner = FileScanner(config)
        detector = SecretDetector(
            pattern_registry,
            entropy_threshold=config.entropy.get('threshold', 4.5),
            min_entropy_length=config.entropy.get('min_length', 16),
            allowlist=allowlist_manager
        )
        encryptor = Encryptor(key_manager)
        session_manager = SessionManager(key_manager=key_manager)
        backup_manager = BackupManager(key_manager=key_manager)
        file_locker = FileLocker()

        # Transaction log for crash safety
        log_path = os.path.join(
            session_manager.storage_path,
            "transaction.log"
        )
        transaction_log = TransactionLog(log_path)

    except Exception as e:
        click.echo(f"Error initializing components: {e}", err=True)
        sys.exit(1)

    # Create or load session
    try:
        if session_id:
            session = session_manager.load_session(session_id)
            click.echo(f"Using existing session: {session_id}")
        else:
            session = session_manager.create_session()
            click.echo(f"Created new session: {session.id}")
    except Exception as e:
        click.echo(f"Error with session: {e}", err=True)
        sys.exit(1)

    # Begin transaction
    txn_id = transaction_log.begin_transaction("PROTECT")

    try:
        # Statistics
        total_files_scanned = 0
        total_files_with_secrets = 0
        total_secrets_found = 0
        files_protected = []

        click.echo("\nScanning for secrets...")

        # Scan all paths
        for path in paths:
            for file_info in scanner.scan_path(path):
                total_files_scanned += 1

                try:
                    # Read file content
                    with open(file_info.path, 'r', encoding=file_info.encoding or 'utf-8') as f:
                        content = f.read()

                    # Get appropriate parser
                    parser = get_parser_for_file(file_info.path)

                    # Detect secrets (with optional interactive review)
                    try:
                        detections = detector.detect(
                            content,
                            parser,
                            filepath=file_info.path,
                            interactive=interactive
                        )
                    except Exception as e:
                        # Handle interactive abort
                        if "abort" in str(e).lower() or "cancel" in str(e).lower():
                            click.echo(f"\n[!] Interactive review cancelled by user")
                            raise click.Abort()
                        raise

                    if not detections:
                        continue  # No secrets found

                    total_files_with_secrets += 1
                    total_secrets_found += len(detections)

                    click.echo(f"\nFound {len(detections)} secret(s) in {file_info.path}")

                    # Create backup
                    backup_path = backup_manager.create_backup(
                        file_info.path,
                        session.id
                    )
                    transaction_log.log_operation(
                        txn_id,
                        "BACKUP",
                        file_info.path,
                        {"backup_file": backup_path}
                    )
                    click.echo(f"  ✓ Created backup")

                    # Protect secrets (encrypt + replace with placeholders)
                    protected_content, mapping = encryptor.protect(detections, content)

                    # Save mapping to session
                    session_manager.save_mapping(
                        session.id,
                        file_info.path,
                        mapping
                    )
                    click.echo(f"  ✓ Encrypted {len(mapping)} secret(s)")

                    # Write protected file (atomic + locked)
                    with file_locker.locked(file_info.path):
                        atomic_write(file_info.path, protected_content)

                    transaction_log.log_operation(
                        txn_id,
                        "PROTECT",
                        file_info.path,
                        {"secrets_count": len(detections)}
                    )
                    click.echo(f"  ✓ Protected file")

                    files_protected.append(file_info.path)

                except FileNotFoundError:
                    click.echo(f"Warning: File not found: {file_info.path}", err=True)
                    continue
                except PermissionError:
                    click.echo(f"Warning: Permission denied: {file_info.path}", err=True)
                    continue
                except Exception as e:
                    click.echo(f"Warning: Error processing {file_info.path}: {e}", err=True)
                    continue

        # Commit transaction
        transaction_log.commit_transaction(txn_id)

        # Display summary
        click.echo("\n" + "=" * 60)
        click.echo("Protection Summary")
        click.echo("=" * 60)
        click.echo(f"Files scanned:        {total_files_scanned}")
        click.echo(f"Files with secrets:   {total_files_with_secrets}")
        click.echo(f"Total secrets found:  {total_secrets_found}")
        click.echo(f"Session ID:           {session.id}")
        click.echo("=" * 60)

        if files_protected:
            click.echo("\n✓ Protection complete!")
            click.echo(f"\nTo restore secrets, run:")
            click.echo(f"  secret-guard restore --session {session.id}")
        else:
            click.echo("\nNo secrets found to protect.")

    except KeyboardInterrupt:
        click.echo("\n\nOperation cancelled by user.", err=True)
        transaction_log.rollback_transaction(txn_id)
        click.echo("Transaction rolled back.")
        sys.exit(1)

    except Exception as e:
        click.echo(f"\nError during protection: {e}", err=True)
        transaction_log.rollback_transaction(txn_id)
        click.echo("Transaction rolled back.")
        sys.exit(1)
