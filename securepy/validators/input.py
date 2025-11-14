from typing import Optional, Dict, List, Pattern, Union, Any
from ..core.base import BaseValidator
from ..core.results import ValidationResult
from ..exceptions import (
    create_error,
    ErrorCode,
    Severity,
)
from .patterns import PATTERNS, SAFE_CHARS, MAX_LENGTHS
from .encoders import get_encoder


class InputValidator(BaseValidator):
    def __init__(
        self,
        context: str = "default",
        max_length: Optional[int] = None,
        additional_patterns: Optional[List[Pattern]] = None,
        encode_output: bool = True,
    ):
        self.context = context
        self.max_length = max_length or MAX_LENGTHS.get(context, MAX_LENGTHS["default"])
        self.patterns = additional_patterns or []
        self.patterns.extend(
            [
                PATTERNS["control_chars"],
                PATTERNS.get(f"{context}_specific", PATTERNS["javascript"]),
            ]
        )
        self.encode_output = encode_output
        self.encoder = get_encoder(context)

    def validate(
        self, input_data: str, context: Optional[Dict] = None
    ) -> ValidationResult:
        """Validate and sanitize input based on context"""
        if not isinstance(input_data, str):
            return self._type_error(input_data)

        original_input = input_data
        input_data = input_data.strip()

        # Length validation
        if len(input_data) > self.max_length:
            return self._error(
                ErrorCode.INPUT_LENGTH,
                f"Input exceeds maximum length of {self.max_length}",
                original_input,
                current_length=len(input_data),
            )

        # Pattern matching
        for pattern in self.patterns:
            if match := pattern.search(input_data):
                return self._error(
                    ErrorCode.INPUT_INJECTION,
                    f"Dangerous pattern detected: {pattern.pattern}",
                    original_input,
                    Severity.HIGH,
                    match=match.group(),
                    pattern=pattern.pattern,
                )

        # Character validation
        if unsafe_chars := self._find_unsafe_chars(input_data):
            return self._error(
                ErrorCode.INPUT_ENCODING,
                f"Unsafe characters detected: {unsafe_chars}",
                original_input,
                unsafe_chars=unsafe_chars,
            )

        # Apply encoding if requested
        clean_data = self.encoder(input_data) if self.encode_output else input_data

        return ValidationResult(success=True, clean_data=clean_data)

    async def validate_async(
        self, input_data: str, context: Optional[Dict] = None
    ) -> ValidationResult:
        """Async wrapper for input validation"""
        return self.validate(input_data, context)

    def _find_unsafe_chars(self, input_data: str) -> str:
        """Identify characters unsafe for current context"""
        safe_set = SAFE_CHARS.get(self.context, "")
        return "".join(
            c for c in input_data if c in safe_set and c not in {" ", "\t", "\n", "\r"}
        )

    def _type_error(self, input_data: Any) -> ValidationResult:
        """Handle non-string input"""
        return ValidationResult(
            success=False,
            error=create_error(
                code=ErrorCode.CONFIG_INVALID,
                message=f"Expected string, got {type(input_data).__name__}",
                severity=Severity.MEDIUM,
                context={"input_type": type(input_data).__name__},
                original_input=input_data,
            ),
        )

    def _error(
        self,
        code: ErrorCode,
        message: str,
        original_input: Union[str, Any],
        severity: Severity = Severity.MEDIUM,
        **context_extras,
    ) -> ValidationResult:
        """Create consistent error responses"""
        context = {
            "context": self.context,
            "max_length": self.max_length,
            **context_extras,
        }

        error = create_error(
            code=code,
            message=message,
            severity=severity,
            context=context,
            original_input=original_input,
        )

        return ValidationResult(success=False, error=error)

    @classmethod
    def sanitize_html(cls, input_data: str) -> str:
        """Convenience method for HTML sanitization"""
        validator = cls(context="html")
        result = validator.validate(input_data)
        return result.clean_data if result.success else ""

    @classmethod
    def sanitize_sql(cls, input_data: str) -> str:
        """Convenience method for SQL sanitization"""
        validator = cls(context="sql")
        result = validator.validate(input_data)
        return result.clean_data if result.success else ""
