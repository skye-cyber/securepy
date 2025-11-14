import inspect
from typing import Any, Dict, List, Optional, Set, Type, Callable
from ..core.base import BaseValidator
from ..core.results import ValidationResult
from ..exceptions import (
    # ReflectionError,
    # ValidationError,
    create_error,
    ErrorCode,
    Severity,
)
from .whitelists import (
    SAFE_BUILTINS,
    SAFE_ATTRIBUTES,
    SAFE_METHOD_PATTERNS,
    SAFE_TYPE_CONVERSIONS,
)
from .inspectors import (
    get_callable_info,
    # get_attribute_chain,
    is_safe_builtin,
    matches_pattern,
)


class ReflectionValidator(BaseValidator):
    def __init__(
        self,
        allowed_builtins: Optional[Set[str]] = None,
        allowed_attributes: Optional[Dict[str, List[str]]] = None,
        allowed_method_patterns: Optional[List[str]] = None,
        allowed_type_conversions: Optional[Dict[Type, Set[Type]]] = None,
        allow_private: bool = False,
    ):
        self.allowed_builtins = allowed_builtins or SAFE_BUILTINS.copy()
        self.allowed_attributes = allowed_attributes or SAFE_ATTRIBUTES.copy()
        self.allowed_method_patterns = (
            allowed_method_patterns or SAFE_METHOD_PATTERNS.copy()
        )
        self.allowed_type_conversions = (
            allowed_type_conversions or SAFE_TYPE_CONVERSIONS.copy()
        )
        self.allow_private = allow_private

    def validate(
        self, operation: Dict[str, Any], context: Optional[Dict] = None
    ) -> ValidationResult:
        """
        Validate a reflection operation.
        Operation dict structure:
        {
            'type': 'attribute'|'method'|'call'|'construct',
            'target': object,
            'name': str,          # attribute/method name
            'args': tuple,        # for method/call
            'kwargs': dict,       # for method/call
            'return_type': type   # expected return type
        }
        """
        try:
            op_type = operation["type"]
            target = operation["target"]
            name = operation.get("name")
            args = operation.get("args", ())
            kwargs = operation.get("kwargs", {})
            return_type = operation.get("return_type")

            # Dispatch to specific validation methods
            if op_type == "attribute":
                return self._validate_attribute(target, name)
            elif op_type == "method":
                return self._validate_method(target, name, args, kwargs, return_type)
            elif op_type == "call":
                return self._validate_call(target, args, kwargs, return_type)
            elif op_type == "construct":
                return self._validate_construction(target, args, kwargs)
            else:
                return self._error(
                    ErrorCode.CONFIG_INVALID,
                    f"Unknown operation type: {op_type}",
                    operation,
                    Severity.HIGH,
                )

        except Exception as e:
            return ValidationResult(
                success=False,
                error=create_error(
                    code=ErrorCode.SYSTEM_RESOURCE,
                    message=f"Reflection validation error: {str(e)}",
                    severity=Severity.MEDIUM,
                    context={"exception": type(e).__name__},
                    original_input=operation,
                ),
            )

    async def validate_async(
        self, operation: Dict[str, Any], context: Optional[Dict] = None
    ) -> ValidationResult:
        """Async wrapper for reflection validation"""
        return self.validate(operation, context)

    def _validate_attribute(self, target: Any, name: str) -> ValidationResult:
        """Validate attribute access"""
        # Check for private attributes
        if not self.allow_private and name.startswith("_"):
            return self._error(
                ErrorCode.REFLECTION_DENIED,
                f"Access to private attribute denied: {name}",
                {"target": target, "name": name},
                Severity.HIGH,
            )

        # Get class name for attribute checking
        class_name = (
            target.__class__.__name__
            if hasattr(target, "__class__")
            else type(target).__name__
        )

        # Check if attribute is allowed for this class
        if class_name in self.allowed_attributes:
            if name not in self.allowed_attributes[class_name]:
                return self._error(
                    ErrorCode.REFLECTION_DENIED,
                    f"Attribute access denied: {class_name}.{name}",
                    {"target": target, "name": name},
                    Severity.HIGH,
                )

        return ValidationResult(
            success=True, clean_data={"target": target, "name": name}
        )

    def _validate_method(
        self,
        target: Any,
        name: str,
        args: tuple,
        kwargs: dict,
        return_type: Optional[type],
    ) -> ValidationResult:
        """Validate method call"""
        # Check for private methods
        if not self.allow_private and name.startswith("_"):
            return self._error(
                ErrorCode.REFLECTION_DENIED,
                f"Call to private method denied: {name}",
                {"target": target, "name": name, "args": args, "kwargs": kwargs},
                Severity.HIGH,
            )

        # Get method info
        try:
            method = getattr(target, name)
            method_info = get_callable_info(method)
        except AttributeError:
            return self._error(
                ErrorCode.REFLECTION_DENIED,
                f"Method not found: {name}",
                {"target": target, "name": name},
                Severity.MEDIUM,
            )

        # Check method name against patterns
        class_name = (
            target.__class__.__name__
            if hasattr(target, "__class__")
            else type(target).__name__
        )

        if not any(
            matches_pattern(name, self.allowed_method_patterns)
            or (
                class_name in self.allowed_attributes
                and name in self.allowed_attributes[class_name]
            )
        ):
            return self._error(
                ErrorCode.REFLECTION_DENIED,
                f"Method call denied: {class_name}.{name}",
                {"target": target, "name": name, "args": args, "kwargs": kwargs},
                Severity.HIGH,
            )

        # Validate arguments if signature is available
        if "signature" in method_info:
            try:
                sig = inspect.signature(method)
                sig.bind(*args, **kwargs)
            except TypeError as e:
                return self._error(
                    ErrorCode.REFLECTION_TYPE_MISMATCH,
                    f"Argument binding error: {str(e)}",
                    {"target": target, "name": name, "args": args, "kwargs": kwargs},
                    Severity.MEDIUM,
                )

        # Validate return type if specified
        if return_type is not None:
            # This would be checked after actual execution in real usage
            # Here we just validate that the return type is allowed
            method_class = (
                getattr(method, "__self__", target).__class__.__name__
                if hasattr(method, "__self__")
                else "function"
            )
            if (
                method_class in self.allowed_type_conversions
                and return_type not in self.allowed_type_conversions[method_class]
            ):
                return self._error(
                    ErrorCode.REFLECTION_TYPE_MISMATCH,
                    f"Return type {return_type.__name__} not allowed for {method_class}.{name}",
                    {"target": target, "name": name, "return_type": return_type},
                    Severity.MEDIUM,
                )

        return ValidationResult(
            success=True,
            clean_data={
                "target": target,
                "name": name,
                "args": args,
                "kwargs": kwargs,
                "return_type": return_type,
            },
        )

    def _validate_call(
        self,
        callable_obj: Callable,
        args: tuple,
        kwargs: dict,
        return_type: Optional[type],
    ) -> ValidationResult:
        """Validate direct callable invocation"""
        # Check if it's a builtin
        if inspect.isbuiltin(callable_obj):
            name = callable_obj.__name__
            if not is_safe_builtin(name) and name not in self.allowed_builtins:
                return self._error(
                    ErrorCode.REFLECTION_DENIED,
                    f"Unsafe builtin call: {name}",
                    {"callable": name, "args": args, "kwargs": kwargs},
                    Severity.CRITICAL,
                )

        # Get callable info
        info = get_callable_info(callable_obj)

        # Validate arguments
        if "signature" in info:
            try:
                sig = inspect.signature(callable_obj)
                sig.bind(*args, **kwargs)
            except TypeError as e:
                return self._error(
                    ErrorCode.REFLECTION_TYPE_MISMATCH,
                    f"Argument binding error: {str(e)}",
                    {"callable": info["name"], "args": args, "kwargs": kwargs},
                    Severity.MEDIUM,
                )

        # Validate return type if specified
        if return_type is not None:
            callable_name = info.get("name", "anonymous")
            callable_type = info.get("type", "callable")

            # Check if return type conversion is allowed
            if callable_type in self.allowed_type_conversions:
                if return_type not in self.allowed_type_conversions[callable_type]:
                    return self._error(
                        ErrorCode.REFLECTION_TYPE_MISMATCH,
                        f"Return type {return_type.__name__} not allowed for {callable_name}",
                        {"callable": callable_name, "return_type": return_type},
                        Severity.MEDIUM,
                    )

        return ValidationResult(
            success=True,
            clean_data={
                "callable": callable_obj,
                "args": args,
                "kwargs": kwargs,
                "return_type": return_type,
            },
        )

    def _validate_construction(
        self, cls: Type, args: tuple, kwargs: dict
    ) -> ValidationResult:
        """Validate object construction"""
        # Get class info
        class_name = cls.__name__

        # Check if constructor is allowed (via __init__ validation)
        try:
            init_method = cls.__init__
            init_info = get_callable_info(init_method)

            # Validate arguments
            sig = inspect.signature(init_method)
            # Note: first parameter is 'self' which we skip in binding
            try:
                sig.bind(None, *args, **kwargs)
            except TypeError as e:
                return self._error(
                    ErrorCode.REFLECTION_TYPE_MISMATCH,
                    f"Constructor argument error: {str(e)}",
                    {"class": class_name, "args": args, "kwargs": kwargs},
                    Severity.MEDIUM,
                )

        except Exception as e:
            return self._error(
                ErrorCode.SYSTEM_RESOURCE,
                f"Constructor validation error: {str(e)}",
                {"class": class_name, "args": args, "kwargs": kwargs},
                Severity.MEDIUM,
            )

        return ValidationResult(
            success=True, clean_data={"class": cls, "args": args, "kwargs": kwargs}
        )

    def _error(
        self,
        code: ErrorCode,
        message: str,
        original_input: Any,
        severity: Severity = Severity.MEDIUM,
        **context_extras,
    ) -> ValidationResult:
        """Create consistent error responses"""
        context = {
            "allowed_builtins": list(self.allowed_builtins),
            "allowed_method_patterns": self.allowed_method_patterns,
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
    def validate_method_call(
        cls, target: Any, method_name: str, *args, **kwargs
    ) -> ValidationResult:
        """Convenience method for method validation"""
        validator = cls()
        return validator.validate(
            {
                "type": "method",
                "target": target,
                "name": method_name,
                "args": args,
                "kwargs": kwargs,
            }
        )

    @classmethod
    def validate_attribute_access(
        cls, target: Any, attribute_name: str
    ) -> ValidationResult:
        """Convenience method for attribute validation"""
        validator = cls()
        return validator.validate(
            {"type": "attribute", "target": target, "name": attribute_name}
        )
