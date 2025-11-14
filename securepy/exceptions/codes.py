from enum import Enum, auto


class ErrorCode(Enum):
    # Path-related errors
    PATH_TRAVERSAL = "PATH_001"
    PATH_INVALID_CHARS = "PATH_002"
    PATH_OUTSIDE_BASE = "PATH_003"
    PATH_SYMLINK_DETECTED = "PATH_004"

    # Input validation
    INPUT_INJECTION = "INPUT_001"
    INPUT_ENCODING = "INPUT_002"
    INPUT_LENGTH = "INPUT_003"

    # Reflection errors
    REFLECTION_DENIED = "REFLECT_001"
    REFLECTION_TYPE_MISMATCH = "REFLECT_002"

    # Configuration
    CONFIG_INVALID = "CONFIG_001"
    CONFIG_MISSING = "CONFIG_002"

    # System errors
    SYSTEM_UNSUPPORTED = "SYS_001"
    SYSTEM_RESOURCE = "SYS_002"


class Severity(Enum):
    LOW = auto()
    MEDIUM = auto()
    HIGH = auto()
    CRITICAL = auto()
