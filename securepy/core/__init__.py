from .results import ValidationResult, SecurityError, ViolationType
from .base import BaseValidator, CompositeValidator
from .factory import ValidatorFactory

# Default factory instance
default_factory = ValidatorFactory()
validator = ValidatorFactory()

__version__ = "0.1.0"
__all__ = [
    "ValidationResult",
    "SecurityError",
    "ViolationType",
    "BaseValidator",
    "CompositeValidator",
    "ValidatorFactory",
    "default_factory",
    "validator",
]
