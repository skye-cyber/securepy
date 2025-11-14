from dataclasses import dataclass
from typing import Any, Optional, Dict
from enum import Enum, auto


class ViolationType(Enum):
    PATH_TRAVERSAL = auto()
    INJECTION = auto()
    REFLECTION = auto()
    CONFIG = auto()


@dataclass(frozen=True)
class ValidationResult:
    success: bool
    clean_data: Any = None
    error: Optional["SecurityError"] = None


@dataclass(frozen=True)
class SecurityError:
    type: ViolationType
    message: str
    context: Dict[str, Any]  # Safe metadata (no stack traces)
    original_input: Any
