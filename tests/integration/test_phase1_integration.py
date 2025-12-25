"""Integration tests for Phase 1 components."""

import tempfile
import os

from secret_guard.core.scanner import FileScanner
from secret_guard.core.detector import SecretDetector
from secret_guard.core.config import Config
from secret_guard.patterns.registry import PatternRegistry
from secret_guard.parsers.env_parser import EnvParser
from secret_guard.utils.file_utils import atomic_write


def test_scan_and_detect_workflow():
    """Test complete workflow: scan files and detect secrets."""

    # Create temporary directory with test files
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create test .env file with secrets
        env_file = os.path.join(tmpdir, "test.env")
        env_content = """
        # Database configuration
        DB_PASSWORD=my_super_secret_password123
        API_KEY=AKIA1234567890ABCDEF

        # App configuration
        DEBUG=true
        """
        atomic_write(env_file, env_content)

        # Initialize components
        config = Config()
        scanner = FileScanner(config)
        pattern_registry = PatternRegistry()
        detector = SecretDetector(pattern_registry)

        # Scan directory
        files_found = list(scanner.scan_path(tmpdir))
        assert len(files_found) == 1
        assert files_found[0].path == env_file

        # Detect secrets in file
        with open(env_file) as f:
            content = f.read()

        parser = EnvParser()
        detections = detector.detect(content, parser)

        # Verify detections
        assert len(detections) > 0

        # Check for AWS key detection
        aws_detections = [d for d in detections if "AWS" in d.pattern_name]
        assert len(aws_detections) > 0

        print("✓ Scan and detect workflow test passed")
        print(f"  - Found {len(files_found)} file(s)")
        print(f"  - Detected {len(detections)} secret(s)")
        for detection in detections:
            print(f"    - {detection.pattern_name} at line {detection.line_number}")


def test_pattern_registry():
    """Test pattern registry has built-in patterns."""
    registry = PatternRegistry()

    patterns = registry.list_patterns()
    assert len(patterns) > 0

    # Check for common patterns
    pattern_names = [p.name for p in patterns]
    assert "AWS Access Key" in pattern_names
    assert "Generic API Key" in pattern_names

    print("✓ Pattern registry test passed")
    print(f"  - Loaded {len(patterns)} built-in pattern(s)")


def test_entropy_detection():
    """Test entropy-based secret detection."""
    from secret_guard.patterns import entropy

    # Test high-entropy string (random-like secret)
    high_entropy_string = "4K7m9Pq2Wx5YzA8bN3vR6tL1jH0gF"
    assert entropy.is_high_entropy(high_entropy_string, threshold=4.5)

    # Test low-entropy string (English text)
    low_entropy_string = "hello world this is a test"
    assert not entropy.is_high_entropy(low_entropy_string, threshold=4.5)

    print("✓ Entropy detection test passed")
    print(f"  - High entropy: {entropy.calculate_entropy(high_entropy_string):.2f}")
    print(f"  - Low entropy: {entropy.calculate_entropy(low_entropy_string):.2f}")


if __name__ == "__main__":
    print("Running Phase 1 integration tests...\n")

    test_pattern_registry()
    test_entropy_detection()
    test_scan_and_detect_workflow()

    print("\n✓ All Phase 1 integration tests passed!")
