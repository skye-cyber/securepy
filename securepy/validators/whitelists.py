from typing import Final, Set, Dict, List

# Default safe builtins
SAFE_BUILTINS: Final[Set[str]] = {
    "str",
    "int",
    "float",
    "bool",
    "list",
    "tuple",
    "dict",
    "set",
    "len",
    "min",
    "max",
    "sum",
    "sorted",
    "range",
    "enumerate",
    "zip",
    "filter",
    "map",
    "all",
    "any",
}

# Default safe attributes (class -> [allowed_attributes])
SAFE_ATTRIBUTES: Final[Dict[str, List[str]]] = {
    "str": ["lower", "upper", "strip", "split", "join", "startswith", "endswith"],
    "list": ["append", "extend", "pop", "remove", "index", "count", "sort", "reverse"],
    "dict": ["keys", "values", "items", "get", "pop", "update", "clear"],
}

# Default safe method patterns (prefix/suffix matches)
SAFE_METHOD_PATTERNS: Final[List[str]] = [
    "get_*",  # Common getter methods
    "is_*",  # Boolean check methods
    "has_*",  # Existence check methods
    "to_*",  # Type conversion methods
    "*_count",  # Count-related methods
    "*_length",  # Length-related methods
]

# Type conversion whitelist
SAFE_TYPE_CONVERSIONS: Final[Dict[type, Set[type]]] = {
    str: {int, float, bool},
    int: {str, float, bool},
    float: {str, int},
    bool: {str, int},
    list: {tuple, set},
    tuple: {list, set},
    dict: {list, tuple},
}
