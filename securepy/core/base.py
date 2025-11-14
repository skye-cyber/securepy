from abc import ABC, abstractmethod
from typing import Any, Optional, Dict, TypeVar, Callable, Type

# from functools import wraps
from .results import ValidationResult, SecurityError, ViolationType
from . import default_factory

T = TypeVar("T")


class BaseValidator(ABC):
    @abstractmethod
    def validate(
        self, input_data: Any, context: Optional[Dict] = None
    ) -> ValidationResult:
        """Synchronous validation"""

    async def validate_async(
        self, input_data: Any, context: Optional[Dict] = None
    ) -> ValidationResult:
        """Default async wrapper"""
        return self.validate(input_data, context)

    @classmethod
    def sanitize(cls, input_data: Any) -> Any:
        instance = cls()
        result = instance.validate(input_data)
        return result.clean_data if result.success else None

    @classmethod
    async def sanitize_async(cls, input_data: Any) -> Any:
        instance = cls()
        result = await instance.validate_async(input_data)
        return result.clean_data if result.success else None


def validator(name: str) -> Callable:
    """Class decorator for automatic factory registration"""

    def decorator(cls: Type[BaseValidator]) -> Type[BaseValidator]:
        default_factory.register(name, cls)
        return cls

    return decorator


class CompositeValidator(BaseValidator):
    def __init__(self, *validators: BaseValidator, fail_fast: bool = True):
        self._validators = validators
        self._fail_fast = fail_fast

    def validate(
        self, input_data: Any, context: Optional[Dict] = None
    ) -> ValidationResult:
        errors = []
        for validator in self._validators:
            result = validator.validate(input_data, context)
            if not result.success:
                errors.append(result.error)
                if self._fail_fast:
                    return result
        return (
            ValidationResult(success=True, clean_data=input_data)
            if not errors
            else ValidationResult(
                success=False,
                error=SecurityError(
                    type=ViolationType.CONFIG,
                    message="Multiple validation errors",
                    context={"errors": errors},
                    original_input=input_data,
                ),
            )
        )

    async def validate_async(
        self, input_data: Any, context: Optional[Dict] = None
    ) -> ValidationResult:
        errors = []
        for validator in self._validators:
            result = await validator.validate_async(input_data, context)
            if not result.success:
                errors.append(result.error)
                if self._fail_fast:
                    return result
        return (
            ValidationResult(success=True, clean_data=input_data)
            if not errors
            else ValidationResult(
                success=False,
                error=SecurityError(
                    type=ViolationType.CONFIG,
                    message="Multiple validation errors",
                    context={"errors": errors},
                    original_input=input_data,
                ),
            )
        )
