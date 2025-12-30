# Contributing to Secret-Guard

Thank you for your interest in contributing to Secret-Guard! This guide will help you get started.

## Quick Start for Developers

### Prerequisites

- Python 3.9 or higher
- [uv](https://github.com/astral-sh/uv) package manager (recommended)
- Git

### Development Setup

1. **Clone the repository:**

```bash
git clone https://github.com/francojc/secret-guard.git
cd secret-guard
```

2. **Install dependencies with uv:**

```bash
# Install all dependencies including dev dependencies
uv sync

# Activate the virtual environment (optional - uv run works without activation)
source .venv/bin/activate  # On macOS/Linux
# or
.venv\Scripts\activate  # On Windows
```

3. **Verify installation:**

```bash
# Run tests
uv run pytest

# Check code quality
uv run ruff check .
uv run black --check .
uv run mypy src/
```

### Alternative: Using pip

<details>
<summary>Click to expand pip-based setup</summary>

```bash
# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On macOS/Linux

# Install dependencies
pip install -e ".[dev]"

# Run tests
pytest
```

</details>

## Development Workflow

### Running Tests

```bash
# Run all tests
uv run pytest

# Run with coverage
uv run pytest --cov=src --cov-report=html

# Run specific test file
uv run pytest tests/unit/test_crypto.py

# Run tests in parallel
uv run pytest -n auto
```

### Code Quality

```bash
# Format code
uv run black src/ tests/

# Lint code
uv run ruff check src/ tests/

# Type checking
uv run mypy src/

# Security scanning
uv run bandit -r src/
uv run safety check
```

### Running the CLI During Development

```bash
# Run CLI from source
uv run secret-guard --help

# Or activate venv and run directly
source .venv/bin/activate
secret-guard protect .
```

## Making Changes

1. Create a feature branch: `git checkout -b feature/your-feature-name`
2. Make your changes
3. Add tests for new functionality
4. Ensure all tests pass: `uv run pytest`
5. Format and lint: `uv run black . && uv run ruff check .`
6. Commit with conventional commits: `git commit -m "feat: add new feature"`
7. Push and create a pull request

## Testing Strategy

- Write unit tests for all new functionality
- Integration tests for end-to-end workflows
- Maintain >90% code coverage
- See DEVELOPMENT.md for detailed testing guidelines

## Code Style

- Follow PEP 8 (enforced by Black and Ruff)
- Use type hints (checked by mypy)
- Write docstrings for all public functions/classes
- Keep functions focused and under 50 lines where possible

## Questions or Issues?

- Open an issue for bugs or feature requests
- Start a discussion for questions
- See DEVELOPMENT.md for comprehensive developer documentation

Thank you for contributing!
