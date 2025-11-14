import os
import platform
from .constants import SAFE_PATH_CHARS, WINDOWS_RESERVED_NAMES


def get_platform() -> str:
    """Normalized platform identifier"""
    return "nt" if platform.system() == "Windows" else "posix"


def normalize_path(path: str) -> str:
    """Platform-aware path normalization"""
    normalized = os.path.normpath(path)
    if get_platform() == "nt":
        normalized = normalized.replace("\\", "/")
    return normalized.strip("/")


def is_reserved_name(name: str) -> bool:
    """Check for Windows reserved names"""
    upper_name = name.upper()
    return upper_name in WINDOWS_RESERVED_NAMES or any(
        upper_name.startswith(f"{reserved}.") for reserved in WINDOWS_RESERVED_NAMES
    )


def get_safe_chars() -> set:
    """Platform-specific safe characters"""
    return SAFE_PATH_CHARS.get(get_platform(), SAFE_PATH_CHARS["default"])
