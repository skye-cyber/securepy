from typing import Any, Dict, Optional, List
from dataclasses import dataclass
from .codes import ErrorCode, Severity


@dataclass
class SecurityError:
    code: ErrorCode
    message: str
    severity: Severity
    context: Dict[str, Any]
    original_input: Optional[Any] = None

    def to_dict(self) -> Dict:
        """Safe serialization"""
        return {
            "code": self.code.value,
            "message": self.message,
            "severity": self.severity.name,
            "context": self._sanitize_context(self.context),
            "input": str(self.original_input)[:100] if self.original_input else None,
        }

    def _sanitize_context(self, context: Dict) -> Dict:
        """Remove sensitive data from context"""
        safe_context = context.copy()
        for key in ["password", "secret", "token", "key"]:
            if key in safe_context:
                safe_context[key] = "***REDACTED***"
        return safe_context

    def __str__(self) -> str:
        return f"{self.code.value}: {self.message} (Severity: {self.severity.name})"


class SecurityViolation(Exception):
    """Base exception for all security violations"""

    def __init__(self, error: SecurityError):
        self.error = error
        super().__init__(str(error))

    def to_dict(self) -> Dict:
        return self.error.to_dict()


class ValidationError(SecurityViolation):
    """Input validation failures"""

    pass


class PathTraversalError(SecurityViolation):
    """Path manipulation attempts"""

    pass


class InjectionError(SecurityViolation):
    """Code injection attempts"""

    pass


class ReflectionError(SecurityViolation):
    """Unsafe reflection attempts"""

    pass


class CompositeSecurityError(SecurityViolation):
    """Multiple validation errors"""

    def __init__(self, errors: List[SecurityError]):
        self.errors = errors
        super().__init__(errors[0])  # Wrap first error

    def to_dict(self) -> Dict:
        return {"errors": [e.to_dict() for e in self.errors], "count": len(self.errors)}

    def __str__(self) -> str:
        return f"Multiple security violations ({len(self.errors)} errors)"


def create_error(
    code: ErrorCode,
    message: str,
    severity: Severity,
    context: Dict[str, Any],
    original_input: Optional[Any] = None,
) -> SecurityError:
    """Factory function for consistent error creation"""
    return SecurityError(
        code=code,
        message=message,
        severity=severity,
        context=context,
        original_input=original_input,
    )
