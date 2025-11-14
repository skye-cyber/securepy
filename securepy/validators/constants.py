import string
from typing import Final

# Platform-independent constants
SAFE_PATH_CHARS: Final = {
    "posix": set(string.ascii_letters + string.digits + "._-~/"),
    "nt": set(string.ascii_letters + string.digits + "._-~$#{}[]()!"),
    "default": set(string.ascii_letters + string.digits + "._-~"),
}

DANGEROUS_PATH_PATTERNS: Final = [
    "..",  # Parent directory traversal
    "//",  # Duplicate slashes
    "\\",  # Windows path separator in POSIX context
    "/",  # POSIX path separator in Windows context
    "\x00",  # Null byte
]

MAX_PATH_LENGTH: Final = 4096  # Conservative limit
SYMLINK_MAX_DEPTH: Final = 10  # Prevent symlink loops

# Windows-specific
WINDOWS_RESERVED_NAMES: Final = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
}
