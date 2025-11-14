import os
from typing import Optional, Dict
from ..core.base import BaseValidator
from ..core.results import ValidationResult
from ..exceptions import (
    create_error,
    ErrorCode,
    Severity,
)
from .constants import DANGEROUS_PATH_PATTERNS, MAX_PATH_LENGTH, SYMLINK_MAX_DEPTH
from .utils import get_platform, normalize_path, is_reserved_name, get_safe_chars


class PathValidator(BaseValidator):
    def __init__(
        self,
        base_dir: Optional[str] = None,
        allow_relative: bool = False,
        allow_symlinks: bool = False,
    ):
        self.base_dir = os.path.abspath(base_dir) if base_dir else None
        self.allow_relative = allow_relative
        self.allow_symlinks = allow_symlinks
        self.platform = get_platform()

    def validate(self, path: str, context: Optional[Dict] = None) -> ValidationResult:
        """Validate a filesystem path with security checks"""
        try:
            # Initial normalization
            original_path = path
            path = self._normalize_and_check(path)

            # Platform-specific checks
            if self.platform == "nt":
                if is_reserved_name(os.path.basename(path)):
                    return self._error(
                        ErrorCode.PATH_INVALID_CHARS,
                        "Path contains reserved Windows name",
                        original_path,
                        severity=Severity.HIGH,
                    )

            # Base directory containment
            if self.base_dir is not None:
                if not self._is_contained(path):
                    return self._error(
                        ErrorCode.PATH_OUTSIDE_BASE,
                        f"Path escapes base directory {self.base_dir}",
                        original_path,
                        severity=Severity.CRITICAL,
                    )

            # Symlink resolution
            if not self.allow_symlinks and self._contains_symlinks(path):
                return self._error(
                    ErrorCode.PATH_SYMLINK_DETECTED,
                    "Path contains symbolic links",
                    original_path,
                    severity=Severity.HIGH,
                )

            return ValidationResult(
                success=True, clean_data=self._resolve_final_path(path)
            )

        except (OSError, ValueError) as e:
            return ValidationResult(
                success=False,
                error=create_error(
                    code=ErrorCode.SYSTEM_RESOURCE,
                    message=f"Path validation error: {str(e)}",
                    severity=Severity.MEDIUM,
                    context={"exception": type(e).__name__},
                    original_input=original_path,
                ),
            )

    async def validate_async(
        self, path: str, context: Optional[Dict] = None
    ) -> ValidationResult:
        """Async wrapper for path validation"""
        # Note: Filesystem operations are sync in Python stdlib
        # This provides consistency with async APIs
        return self.validate(path, context)

    def _normalize_and_check(self, path: str) -> str:
        """Normalize path and perform basic checks"""
        if not path or len(path) > MAX_PATH_LENGTH:
            raise ValueError(f"Path length exceeds {MAX_PATH_LENGTH} characters")

        normalized = normalize_path(path)

        # Check for dangerous patterns
        for pattern in DANGEROUS_PATH_PATTERNS:
            if pattern in normalized:
                raise ValueError(f"Path contains dangerous pattern: {pattern}")

        # Character whitelist validation
        safe_chars = get_safe_chars()
        if not all(c in safe_chars for c in normalized):
            unsafe_chars = set(normalized) - safe_chars
            raise ValueError(f"Path contains unsafe characters: {unsafe_chars}")

        # Absolute/relative path enforcement
        if not self.allow_relative and not os.path.isabs(normalized):
            raise ValueError("Relative paths not allowed")

        return normalized

    def _is_contained(self, path: str) -> bool:
        """Verify path is contained within base directory"""
        if not self.base_dir:
            return True

        # Resolve both paths to absolute, normalized forms
        base = os.path.realpath(self.base_dir)
        target = os.path.realpath(path)

        # Use lexicographical comparison for path containment
        return os.path.commonpath([base, target]) == base

    def _contains_symlinks(self, path: str) -> bool:
        """Check for symbolic links in path"""
        depth = 0
        current = path

        while depth < SYMLINK_MAX_DEPTH:
            if not os.path.islink(current):
                return False

            # Resolve one level of symlink
            try:
                current = os.path.realpath(current)
            except OSError:
                return True  # Assume malicious if we can't resolve

            depth += 1

        return True  # Too many symlinks

    def _resolve_final_path(self, path: str) -> str:
        """Resolve final safe path"""
        final_path = os.path.realpath(path) if self.allow_symlinks else path
        return os.path.normpath(final_path)

    def _error(
        self,
        code: ErrorCode,
        message: str,
        original_input: str,
        severity: Severity = Severity.MEDIUM,
        **context_extras,
    ) -> ValidationResult:
        """Create consistent error responses"""
        context = {
            "base_dir": self.base_dir,
            "platform": self.platform,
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
    def sanitize_filename(cls, filename: str, replace_char: str = "_") -> str:
        """Static method for simple filename sanitization"""
        safe_chars = get_safe_chars()
        safe_name = "".join(c if c in safe_chars else replace_char for c in filename)
        return safe_name.strip(replace_char)
