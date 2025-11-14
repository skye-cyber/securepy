import re
from typing import Dict, Pattern, Final

# Common regex patterns
PATTERNS: Final[Dict[str, Pattern]] = {
    "sql_keywords": re.compile(
        r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|--|;|\*/|\bxp_)\b",
        re.IGNORECASE,
    ),
    "javascript": re.compile(
        r"(?i)(<script|on\w+\s*=|javascript:|expression\(|vbscript:|data:\s*text\/html)",
        re.IGNORECASE,
    ),
    "html_tags": re.compile(r"<[a-z][\s\S]*?>", re.IGNORECASE),
    "url_schemes": re.compile(r"^[a-z]+://", re.IGNORECASE),
    "control_chars": re.compile(r"[\x00-\x1f\x7f-\x9f]"),
    "sql_comments": re.compile(r"(/\*.*?\*/|\--.*?$)", re.DOTALL),
    "command_injection": re.compile(
        r"(?i)(\||\||;|&|`|\\$|>|<|~|!\$|&&|\|\|)", re.IGNORECASE
    ),
}

# Context-specific character sets
SAFE_CHARS: Final[Dict[str, str]] = {
    "html": "<>\"&'",
    "url": " ?#[]@!$&'()*+,;=",
    "sql": ";'\"*",
    "shell": "|;&`$(){}<>~",
    "filename": '/\\:*?"<>|',
}

# Maximum lengths by context
MAX_LENGTHS: Final[Dict[str, int]] = {
    "default": 1024,
    "username": 64,
    "password": 128,
    "email": 254,
    "url": 2048,
    "text": 10000,
}
