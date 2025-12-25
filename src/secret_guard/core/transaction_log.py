"""Transaction logging for crash-safe operations."""

import json
import os
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Dict, List, Any, Optional

from secret_guard.utils.file_utils import ensure_directory_exists


@dataclass
class RecoveryResult:
    """Result of crash recovery operation."""

    success: bool
    recovered_files: List[str]
    details: str


class TransactionLog:
    """
    Maintains transaction log for crash safety.

    Records all file operations so they can be rolled back or
    completed if the process crashes mid-operation.
    """

    def __init__(self, log_path: str):
        """
        Initialize transaction log.

        Args:
            log_path: Path to transaction log file
        """
        self.log_path = log_path
        self._ensure_log_exists()

    def begin_transaction(self, operation: str) -> str:
        """
        Start a new transaction.

        Args:
            operation: Type of operation (e.g., "PROTECT", "RESTORE")

        Returns:
            Transaction ID (UUID)
        """
        txn_id = str(uuid.uuid4())

        self._append_log({
            "timestamp": datetime.utcnow().isoformat(),
            "txn_id": txn_id,
            "operation": "BEGIN",
            "type": operation,
        })

        return txn_id

    def log_operation(
        self,
        txn_id: str,
        op_type: str,
        filepath: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Log an operation within a transaction.

        Args:
            txn_id: Transaction ID
            op_type: Operation type (e.g., "BACKUP", "PROTECT", "RESTORE")
            filepath: File being operated on
            metadata: Optional metadata about the operation
        """
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "txn_id": txn_id,
            "operation": op_type,
            "file": filepath,
        }

        if metadata:
            entry["metadata"] = metadata

        self._append_log(entry)

    def commit_transaction(self, txn_id: str) -> None:
        """
        Mark transaction as successfully completed.

        Args:
            txn_id: Transaction ID to commit
        """
        self._append_log({
            "timestamp": datetime.utcnow().isoformat(),
            "txn_id": txn_id,
            "operation": "COMMIT",
        })

    def rollback_transaction(self, txn_id: str) -> None:
        """
        Mark transaction as rolled back.

        Args:
            txn_id: Transaction ID to rollback
        """
        self._append_log({
            "timestamp": datetime.utcnow().isoformat(),
            "txn_id": txn_id,
            "operation": "ROLLBACK",
        })

    def get_incomplete_transactions(self) -> List[Dict[str, Any]]:
        """
        Find transactions that were started but not committed or rolled back.

        Returns:
            List of incomplete transaction entries
        """
        if not os.path.exists(self.log_path):
            return []

        # Read all log entries
        entries = self._read_log()

        # Track transaction states
        transactions: Dict[str, Dict[str, Any]] = {}

        for entry in entries:
            txn_id = entry.get("txn_id")
            if not txn_id:
                continue

            operation = entry.get("operation")

            if operation == "BEGIN":
                transactions[txn_id] = entry
            elif operation in ("COMMIT", "ROLLBACK"):
                # Remove completed/rolled-back transactions
                transactions.pop(txn_id, None)

        return list(transactions.values())

    def get_transaction_operations(self, txn_id: str) -> List[Dict[str, Any]]:
        """
        Get all operations for a specific transaction.

        Args:
            txn_id: Transaction ID

        Returns:
            List of operation entries for the transaction
        """
        if not os.path.exists(self.log_path):
            return []

        entries = self._read_log()

        return [
            entry for entry in entries
            if entry.get("txn_id") == txn_id and
            entry.get("operation") not in ("BEGIN", "COMMIT", "ROLLBACK")
        ]

    def recover_from_crash(self) -> RecoveryResult:
        """
        Recover from incomplete transactions after a crash.

        Analyzes incomplete transactions and attempts to restore
        files to a consistent state.

        Returns:
            RecoveryResult with recovery status and details
        """
        incomplete = self.get_incomplete_transactions()

        if not incomplete:
            return RecoveryResult(
                success=True,
                recovered_files=[],
                details="No incomplete transactions found"
            )

        recovered_files = []

        for txn in incomplete:
            txn_id = txn["txn_id"]
            operations = self.get_transaction_operations(txn_id)

            # For now, just log incomplete transactions
            # In Phase 3, we'll implement actual recovery using backups
            for op in operations:
                if "file" in op:
                    recovered_files.append(op["file"])

            # Mark transaction as rolled back
            self.rollback_transaction(txn_id)

        return RecoveryResult(
            success=True,
            recovered_files=recovered_files,
            details=f"Found {len(incomplete)} incomplete transaction(s). "
                   f"Recovery requires backup restoration (Phase 3)."
        )

    def clear_completed_transactions(self, before_timestamp: Optional[str] = None) -> int:
        """
        Remove completed/rolled-back transactions from log.

        Args:
            before_timestamp: Optional ISO timestamp - only clear transactions before this time

        Returns:
            Number of transactions cleared
        """
        if not os.path.exists(self.log_path):
            return 0

        entries = self._read_log()

        # Track which transactions are complete
        complete_txns = set()
        incomplete_txns = set()

        for entry in entries:
            txn_id = entry.get("txn_id")
            if not txn_id:
                continue

            operation = entry.get("operation")

            if operation == "BEGIN":
                incomplete_txns.add(txn_id)
            elif operation in ("COMMIT", "ROLLBACK"):
                if before_timestamp is None or entry.get("timestamp", "") < before_timestamp:
                    complete_txns.add(txn_id)
                    incomplete_txns.discard(txn_id)

        # Filter out entries from completed transactions
        filtered_entries = [
            entry for entry in entries
            if entry.get("txn_id") not in complete_txns
        ]

        # Rewrite log
        with open(self.log_path, 'w') as f:
            for entry in filtered_entries:
                json.dump(entry, f)
                f.write('\n')

        return len(complete_txns)

    def _ensure_log_exists(self) -> None:
        """Ensure transaction log file exists."""
        log_dir = os.path.dirname(self.log_path)
        if log_dir:
            ensure_directory_exists(log_dir)

        if not os.path.exists(self.log_path):
            # Create empty log file
            with open(self.log_path, 'w') as f:
                pass

    def _append_log(self, entry: Dict[str, Any]) -> None:
        """
        Append entry to log file.

        Args:
            entry: Log entry dictionary
        """
        with open(self.log_path, 'a') as f:
            json.dump(entry, f)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())  # Ensure written to disk

    def _read_log(self) -> List[Dict[str, Any]]:
        """
        Read all entries from log file.

        Returns:
            List of log entry dictionaries
        """
        entries = []

        with open(self.log_path, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        # Skip malformed lines
                        continue

        return entries
