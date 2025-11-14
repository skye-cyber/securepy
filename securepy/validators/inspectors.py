import inspect
from typing import Any, Dict, List


def get_callable_info(obj: Any) -> Dict[str, Any]:
    """Extract metadata about a callable object"""
    if not callable(obj):
        return {"callable": False}

    if inspect.ismethod(obj):
        return {
            "type": "method",
            "name": obj.__name__,
            "class": obj.__self__.__class__.__name__,
            "module": obj.__module__,
            "signature": str(inspect.signature(obj)),
            "callable": True,
        }
    elif inspect.isfunction(obj):
        return {
            "type": "function",
            "name": obj.__name__,
            "module": obj.__module__,
            "signature": str(inspect.signature(obj)),
            "callable": True,
        }
    elif inspect.isbuiltin(obj):
        return {
            "type": "builtin",
            "name": obj.__name__,
            "module": obj.__module__,
            "callable": True,
        }
    else:
        return {
            "type": "callable",
            "name": getattr(obj, "__name__", str(obj)),
            "callable": True,
        }


def get_attribute_chain(obj: Any, attr_path: str) -> List[Any]:
    """Resolve attribute access chain"""
    chain = []
    current = obj

    for part in attr_path.split("."):
        if not hasattr(current, part):
            raise AttributeError(f"No attribute {part} on {type(current).__name__}")
        current = getattr(current, part)
        chain.append(current)

    return chain


def is_safe_builtin(name: str) -> bool:
    """Check if builtin is considered safe"""
    from .whitelists import SAFE_BUILTINS

    return name in SAFE_BUILTINS


def matches_pattern(name: str, patterns: List[str]) -> bool:
    """Check if method name matches any safe pattern"""
    name_parts = name.split("_")
    for pattern in patterns:
        pattern_parts = pattern.split("*")

        if len(pattern_parts) == 1:
            if pattern == name:
                return True
        else:
            if (
                (pattern.startswith("*") and name.endswith(pattern[1:]))
                or (pattern.endswith("*") and name.startswith(pattern[:-1]))
                or (
                    pattern_parts[0]
                    and pattern_parts[-1]
                    and name.startswith(pattern_parts[0])
                    and name.endswith(pattern_parts[-1])
                )
            ):
                return True
    return False
