"""Built-in secret detection patterns."""

from dataclasses import dataclass
from typing import List


@dataclass
class Pattern:
    """A secret detection pattern."""

    name: str
    regex: str
    confidence: str  # high, medium, low
    description: str = ""


# Built-in patterns for common secret types
BUILTIN_PATTERNS: List[Pattern] = [
    # AWS
    Pattern(
        name="AWS Access Key",
        regex=r"AKIA[0-9A-Z]{16}",
        confidence="high",
        description="AWS Access Key ID",
    ),
    Pattern(
        name="AWS Secret Key",
        regex=r"aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        confidence="high",
        description="AWS Secret Access Key",
    ),
    # API Keys
    Pattern(
        name="Generic API Key",
        regex=r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]?([a-z0-9]{32,})['\"]?",
        confidence="medium",
        description="Generic API Key",
    ),
    Pattern(
        name="GitHub Token",
        regex=r"gh[pousr]_[A-Za-z0-9]{36,}",
        confidence="high",
        description="GitHub Personal Access Token",
    ),
    # Database URLs
    Pattern(
        name="Database Connection String",
        regex=r"(?i)(postgres|mysql|mongodb)://[^:]+:[^@]+@[^/]+/[^\s]+",
        confidence="high",
        description="Database connection string with credentials",
    ),
    # Private Keys
    Pattern(
        name="RSA Private Key",
        regex=r"-----BEGIN RSA PRIVATE KEY-----",
        confidence="high",
        description="RSA private key header",
    ),
    Pattern(
        name="SSH Private Key",
        regex=r"-----BEGIN OPENSSH PRIVATE KEY-----",
        confidence="high",
        description="OpenSSH private key header",
    ),
    # Tokens
    Pattern(
        name="JWT Token",
        regex=r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        confidence="medium",
        description="JSON Web Token",
    ),
    Pattern(
        name="Slack Token",
        regex=r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}",
        confidence="high",
        description="Slack API Token",
    ),
    # Generic Secrets
    Pattern(
        name="Generic Secret",
        regex=r"(?i)(secret|password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]",
        confidence="medium",
        description="Generic password or secret",
    ),
    Pattern(
        name="Bearer Token",
        regex=r"(?i)bearer\s+[a-z0-9_\-\.]{20,}",
        confidence="medium",
        description="Bearer authentication token",
    ),
    # Cloud Provider Keys
    Pattern(
        name="Google API Key",
        regex=r"AIza[0-9A-Za-z_-]{35}",
        confidence="high",
        description="Google API Key",
    ),
    Pattern(
        name="Azure Connection String",
        regex=r"(?i)DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[^;]+",
        confidence="high",
        description="Azure Storage Connection String",
    ),
    # OAuth & Client Secrets
    Pattern(
        name="OAuth Client Secret",
        regex=r"(?i)(client[_-]?secret|oauth[_-]?secret)\s*[:=]\s*['\"]?([a-z0-9_-]{20,})['\"]?",
        confidence="high",
        description="OAuth Client Secret",
    ),
    # Stripe
    Pattern(
        name="Stripe API Key",
        regex=r"sk_live_[0-9a-zA-Z]{24,}",
        confidence="high",
        description="Stripe Secret Key",
    ),
    # Environment Variables (common patterns)
    Pattern(
        name="Environment Variable Secret",
        regex=r"(?i)export\s+[A-Z_]+=(.*(?:key|secret|password|token).*)",
        confidence="low",
        description="Exported environment variable with secret-like value",
    ),
]


def get_builtin_patterns() -> List[Pattern]:
    """
    Get list of built-in secret detection patterns.

    Returns:
        List of Pattern objects
    """
    return BUILTIN_PATTERNS.copy()
