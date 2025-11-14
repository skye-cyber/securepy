from typing import Any, Dict, List, Optional, Union
import re
from ..core.base import BaseValidator
from ..core.results import ValidationResult
from ..exceptions import (
    # InjectionError,
    # ValidationError,
    create_error,
    ErrorCode,
    Severity,
)
from .sql import (
    SqlDialect,
    SQL_KEYWORDS,
    DANGEROUS_PATTERNS,
    SQL_COMMENTS,
    PARAMETER_PLACEHOLDERS,
)
from .orm import (
    OrmOperation,
    is_orm_model,
    # get_orm_methods,
    is_dangerous_orm_method,
    ORM_METHOD_PATTERNS,
    # DANGEROUS_ORM_METHODS,
)


class DatabaseValidator(BaseValidator):
    def __init__(
        self,
        dialect: SqlDialect = SqlDialect.POSTGRESQL,
        allow_raw_sql: bool = False,
        allow_orm_raw: bool = False,
        parameter_style: str = "positional",
        max_parameters: int = 100,
        max_query_length: int = 4096,
    ):
        self.dialect = dialect
        self.allow_raw_sql = allow_raw_sql
        self.allow_orm_raw = allow_orm_raw
        self.parameter_style = parameter_style
        self.max_parameters = max_parameters
        self.max_query_length = max_query_length
        self.keywords = SQL_KEYWORDS.get(dialect, set())
        self.dangerous_patterns = DANGEROUS_PATTERNS.get(dialect, [])
        self.parameter_pattern = PARAMETER_PLACEHOLDERS.get(dialect, re.compile(r"\?"))

    def validate(
        self, operation: Dict[str, Any], context: Optional[Dict] = None
    ) -> ValidationResult:
        """
        Validate database operations.
        Operation dict structure:
        {
            'type': 'sql'|'orm',
            'operation': OrmOperation|str,  # For SQL: 'select'|'insert'|etc.
            'query': str,                    # SQL query or ORM method name
            'parameters': dict|list,         # Query parameters
            'model': Any,                    # ORM model class
            'method': str,                   # ORM method name
            'args': tuple,                   # Method args
            'kwargs': dict                   # Method kwargs
        }
        """
        try:
            op_type = operation["type"]

            if op_type == "sql":
                return self._validate_sql_operation(operation)
            elif op_type == "orm":
                return self._validate_orm_operation(operation)
            else:
                return self._error(
                    ErrorCode.CONFIG_INVALID,
                    f"Unknown database operation type: {op_type}",
                    operation,
                    Severity.HIGH,
                )

        except Exception as e:
            return ValidationResult(
                success=False,
                error=create_error(
                    code=ErrorCode.SYSTEM_RESOURCE,
                    message=f"Database validation error: {str(e)}",
                    severity=Severity.MEDIUM,
                    context={"exception": type(e).__name__},
                    original_input=operation,
                ),
            )

    async def validate_async(
        self, operation: Dict[str, Any], context: Optional[Dict] = None
    ) -> ValidationResult:
        """Async wrapper for database validation"""
        return self.validate(operation, context)

    def _validate_sql_operation(self, operation: Dict[str, Any]) -> ValidationResult:
        """Validate raw SQL operations"""
        query = operation.get("query", "")
        parameters = operation.get("parameters", [])
        op_type = operation.get("operation", "").lower()

        # Check query length
        if len(query) > self.max_query_length:
            return self._error(
                ErrorCode.INPUT_LENGTH,
                f"SQL query exceeds maximum length of {self.max_query_length}",
                operation,
                Severity.MEDIUM,
                current_length=len(query),
            )

        # Check for raw SQL if not allowed
        if not self.allow_raw_sql and op_type == "raw":
            return self._error(
                ErrorCode.INJECTION,
                "Raw SQL execution not allowed",
                operation,
                Severity.CRITICAL,
            )

        # Check for dangerous SQL patterns
        for pattern in self.dangerous_patterns:
            if pattern.search(query):
                return self._error(
                    ErrorCode.INJECTION,
                    f"Dangerous SQL pattern detected: {pattern.pattern}",
                    operation,
                    Severity.CRITICAL,
                    pattern=pattern.pattern,
                )

        # Check for SQL keywords in unexpected places
        if self._has_unexpected_keywords(query):
            return self._error(
                ErrorCode.INJECTION,
                "Unexpected SQL keywords detected",
                operation,
                Severity.HIGH,
            )

        # Validate parameter binding
        param_result = self._validate_parameters(query, parameters)
        if not param_result.success:
            return param_result

        # Check for SQL comments that might hide malicious code
        if self._has_suspicious_comments(query):
            return self._error(
                ErrorCode.INJECTION,
                "Suspicious SQL comments detected",
                operation,
                Severity.HIGH,
            )

        return ValidationResult(
            success=True,
            clean_data={"query": query, "parameters": parameters, "operation": op_type},
        )

    def _validate_orm_operation(self, operation: Dict[str, Any]) -> ValidationResult:
        """Validate ORM operations"""
        model = operation.get("model")
        method = operation.get("method", "")
        args = operation.get("args", ())
        kwargs = operation.get("kwargs", {})
        op_type = operation.get("operation", OrmOperation.QUERY)

        # Verify it's actually an ORM model
        if not is_orm_model(model):
            return self._error(
                ErrorCode.CONFIG_INVALID,
                "Target is not a recognized ORM model",
                operation,
                Severity.MEDIUM,
            )

        # Check for dangerous ORM methods
        if is_dangerous_orm_method(method):
            if not self.allow_orm_raw:
                return self._error(
                    ErrorCode.INJECTION,
                    f"Dangerous ORM method denied: {method}",
                    operation,
                    Severity.CRITICAL,
                )
            else:
                # If raw is allowed, at least log it
                print(f"WARNING: Raw ORM method {method} being executed")

        # Validate method arguments based on operation type
        if op_type == OrmOperation.RAW:
            if not self.allow_orm_raw:
                return self._error(
                    ErrorCode.INJECTION,
                    "Raw ORM operations not allowed",
                    operation,
                    Severity.CRITICAL,
                )

            # For raw operations, validate the SQL
            sql_operation = {
                "type": "sql",
                "operation": "raw",
                "query": args[0] if args else "",
                "parameters": kwargs.get("params", []),
            }
            return self._validate_sql_operation(sql_operation)

        # Check for suspicious method patterns
        if not any(
            pattern.replace("*", "") in method for pattern in ORM_METHOD_PATTERNS
        ):
            return self._error(
                ErrorCode.REFLECTION_DENIED,
                f"Unrecognized ORM method: {method}",
                operation,
                Severity.MEDIUM,
            )

        # Validate arguments for specific operation types
        if op_type == OrmOperation.QUERY:
            return self._validate_orm_query(operation)
        elif op_type in (OrmOperation.INSERT, OrmOperation.UPDATE, OrmOperation.DELETE):
            return self._validate_orm_modification(operation)

        return ValidationResult(success=True, clean_data=operation)

    def _validate_orm_query(self, operation: Dict[str, Any]) -> ValidationResult:
        """Validate ORM query operations"""
        method = operation.get("method", "")
        kwargs = operation.get("kwargs", {})

        # Check for dangerous filter patterns
        if method.startswith("filter") or method.startswith("exclude"):
            for key, value in kwargs.items():
                if "__" in key:  # Field lookups in Django/SQLAlchemy
                    if "raw" in key.lower() or "sql" in key.lower():
                        return self._error(
                            ErrorCode.INJECTION,
                            f"Dangerous field lookup detected: {key}",
                            operation,
                            Severity.HIGH,
                        )

                # Check for suspicious values
                if isinstance(value, str) and self._contains_sql(value):
                    return self._error(
                        ErrorCode.INJECTION,
                        f"Suspicious value in query: {value}",
                        operation,
                        Severity.HIGH,
                    )

        return ValidationResult(success=True, clean_data=operation)

    def _validate_orm_modification(self, operation: Dict[str, Any]) -> ValidationResult:
        """Validate ORM modification operations"""
        method = operation.get("method", "")
        args = operation.get("args", ())
        kwargs = operation.get("kwargs", {})

        # Check for bulk operations
        if method in ("bulk_create", "update") and len(args) > 1000:
            return self._error(
                ErrorCode.INPUT_LENGTH,
                "Bulk operation exceeds reasonable limit",
                operation,
                Severity.MEDIUM,
                item_count=len(args),
            )

        # Check for raw SQL in values
        if method == "update":
            for value in kwargs.values():
                if isinstance(value, str) and self._contains_sql(value):
                    return self._error(
                        ErrorCode.INJECTION,
                        "Suspicious value in update operation",
                        operation,
                        Severity.HIGH,
                    )

        return ValidationResult(success=True, clean_data=operation)

    def _has_unexpected_keywords(self, query: str) -> bool:
        """Check for SQL keywords in unexpected locations"""
        # Remove string literals and comments first
        cleaned = self._remove_string_literals(query)
        cleaned = self._remove_comments(cleaned)

        # Tokenize the query
        tokens = re.split(r"([\s,;()=<>!+\-*/])", cleaned)
        tokens = [t.upper() for t in tokens if t.strip()]

        # Check for keywords that shouldn't appear in certain positions
        dangerous_positions = {
            "WHERE": False,
            "SET": False,
            "VALUES": False,
            "FROM": False,
        }

        in_clause = False
        for i, token in enumerate(tokens):
            if token in dangerous_positions:
                dangerous_positions[token] = True
            elif token in self.keywords:
                # Check if this keyword appears after certain clauses
                if any(dangerous_positions.values()):
                    # Check if it's part of a legitimate construct
                    if not self._is_legitimate_keyword_usage(tokens, i, token):
                        return True

        return False

    def _is_legitimate_keyword_usage(
        self, tokens: List[str], index: int, keyword: str
    ) -> bool:
        """Check if keyword appears in legitimate context"""
        # Simple checks for common legitimate patterns
        if index == 0:  # Keyword at start is usually legitimate
            return True

        prev_token = tokens[index - 1].upper() if index > 0 else ""

        # Common legitimate patterns
        legitimate_patterns = {
            "SELECT": ["FROM", "WHERE", "GROUP", "ORDER", "LIMIT"],
            "INSERT": ["INTO", "VALUES"],
            "UPDATE": ["SET", "WHERE"],
            "DELETE": ["FROM", "WHERE"],
            "WHERE": ["AND", "OR", "NOT", ""],
            "GROUP": ["BY"],
            "ORDER": ["BY"],
            "JOIN": ["ON", "USING"],
        }

        # Check if previous token makes this keyword legitimate
        for kw, valid_prev in legitimate_patterns.items():
            if keyword == kw and prev_token in valid_prev:
                return True

        return False

    def _remove_string_literals(self, query: str) -> str:
        """Remove string literals from SQL for analysis"""
        # This is a simplified approach - real implementation would need
        # proper SQL parsing to handle escaped quotes
        in_single_quote = False
        in_double_quote = False
        result = []

        for char in query:
            if char == "'" and not in_double_quote:
                in_single_quote = not in_single_quote
                result.append(char)
            elif char == '"' and not in_single_quote:
                in_double_quote = not in_double_quote
                result.append(char)
            elif not in_single_quote and not in_double_quote:
                result.append(char)
            else:
                result.append(" ")  # Replace string content with space

        return "".join(result)

    def _remove_comments(self, query: str) -> str:
        """Remove SQL comments from query"""
        # Remove /* */ comments
        query = re.sub(r"/\*.*?\*/", " ", query, flags=re.DOTALL)
        # Remove -- comments
        query = re.sub(r"--.*?$", " ", query, flags=re.MULTILINE)
        # Remove # comments
        query = re.sub(r"#.*?$", " ", query, flags=re.MULTILINE)
        return query

    def _contains_sql(self, value: str) -> bool:
        """Check if string contains SQL-like patterns"""
        # Check for SQL keywords
        upper_value = value.upper()
        if any(keyword in upper_value for keyword in self.keywords):
            return True

        # Check for SQL comment patterns
        if any(pattern.search(value) for pattern in SQL_COMMENTS):
            return True

        # Check for SQL operators
        sql_operators = {"=", "!=", "<>", "<", ">", "<=", ">=", "LIKE", "IN", "BETWEEN"}
        if any(op in upper_value for op in sql_operators):
            return True

        return False

    def _validate_parameters(
        self, query: str, parameters: Union[List, Dict]
    ) -> ValidationResult:
        """Validate parameter binding"""
        # Count placeholders in query
        if isinstance(parameters, dict):
            param_count = len(parameters)
            # For named parameters, check they match placeholders
            if self.parameter_style == "named":
                named_params = set(re.findall(r":(\w+)", query))
                if not named_params.issubset(parameters.keys()):
                    missing = named_params - parameters.keys()
                    return self._error(
                        ErrorCode.CONFIG_INVALID,
                        f"Missing parameters for named placeholders: {missing}",
                        {"query": query, "parameters": parameters},
                        Severity.MEDIUM,
                    )
        else:
            param_count = len(parameters)
            # Count expected placeholders
            expected_count = len(self.parameter_pattern.findall(query))

            if param_count != expected_count:
                return self._error(
                    ErrorCode.CONFIG_INVALID,
                    f"Parameter count mismatch. Expected {expected_count}, got {param_count}",
                    {"query": query, "parameters": parameters},
                    Severity.HIGH,
                )

        # Check parameter count limit
        if param_count > self.max_parameters:
            return self._error(
                ErrorCode.INPUT_LENGTH,
                f"Exceeds maximum parameter count of {self.max_parameters}",
                {"query": query, "parameters": parameters},
                Severity.MEDIUM,
                param_count=param_count,
            )

        # Validate parameter values
        for param in (
            parameters.values() if isinstance(parameters, dict) else parameters
        ):
            if isinstance(param, str) and self._contains_sql(param):
                return self._error(
                    ErrorCode.INJECTION,
                    "SQL detected in parameter value",
                    {"query": query, "parameters": parameters},
                    Severity.CRITICAL,
                )

        return ValidationResult(
            success=True, clean_data={"query": query, "parameters": parameters}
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
            "dialect": self.dialect.value,
            "allow_raw_sql": self.allow_raw_sql,
            "max_parameters": self.max_parameters,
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
    def validate_sql_query(
        cls,
        query: str,
        parameters: Union[List, Dict],
        dialect: SqlDialect = SqlDialect.POSTGRESQL,
    ) -> ValidationResult:
        """Convenience method for SQL query validation"""
        validator = cls(dialect=dialect)
        return validator.validate(
            {
                "type": "sql",
                "operation": "query",
                "query": query,
                "parameters": parameters,
            }
        )

    @classmethod
    def validate_orm_operation(
        cls, model: Any, method: str, *args, **kwargs
    ) -> ValidationResult:
        """Convenience method for ORM operation validation"""
        validator = cls()
        operation_type = OrmOperation.QUERY

        if method.startswith("create") or method == "save":
            operation_type = OrmOperation.INSERT
        elif method.startswith("update"):
            operation_type = OrmOperation.UPDATE
        elif method.startswith("delete"):
            operation_type = OrmOperation.DELETE
        elif method == "raw":
            operation_type = OrmOperation.RAW

        return validator.validate(
            {
                "type": "orm",
                "operation": operation_type,
                "model": model,
                "method": method,
                "args": args,
                "kwargs": kwargs,
            }
        )
