import re
from typing import Final, Dict, List, Pattern, Set
from enum import Enum


class SqlDialect(Enum):
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    SQLITE = "sqlite"
    MSSQL = "mssql"
    ORACLE = "oracle"


# SQL keyword patterns by dialect
SQL_KEYWORDS: Final[Dict[SqlDialect, Set[str]]] = {
    SqlDialect.MYSQL: {
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "UNION",
        "JOIN",
        "WHERE",
        "GROUP BY",
        "ORDER BY",
        "HAVING",
        "LIMIT",
        "OFFSET",
        "INTO",
        "VALUES",
        "SET",
        "FROM",
        "AS",
        "ON",
        "USING",
        "LOAD_FILE",
        "OUTFILE",
        "EXECUTE",
        "DECLARE",
        "PREPARE",
        "CALL",
    },
    SqlDialect.POSTGRESQL: {
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "UNION",
        "JOIN",
        "WHERE",
        "GROUP BY",
        "ORDER BY",
        "HAVING",
        "LIMIT",
        "OFFSET",
        "INTO",
        "VALUES",
        "SET",
        "FROM",
        "AS",
        "ON",
        "USING",
        "EXECUTE",
        "PREPARE",
        "DEALLOCATE",
        "COPY",
        "CREATE",
        "ALTER",
        "TRUNCATE",
    },
    # Additional dialects...
}

# Dangerous SQL patterns
DANGEROUS_PATTERNS: Final[Dict[SqlDialect, List[Pattern]]] = {
    SqlDialect.MYSQL: [
        re.compile(r"\bLOAD_FILE\b", re.IGNORECASE),
        re.compile(r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b", re.IGNORECASE),
        re.compile(r"\bEXECUTE\b", re.IGNORECASE),
        re.compile(r"\bPREPARE\b", re.IGNORECASE),
        re.compile(r"--\s", re.MULTILINE),
        re.compile(r"/\*.*?\*/", re.DOTALL),
        re.compile(r";\s*[^\s]", re.DOTALL),
        re.compile(r"\bWAITFOR\b", re.IGNORECASE),
        re.compile(r"\bSHUTDOWN\b", re.IGNORECASE),
        re.compile(r"\bXP_", re.IGNORECASE),
    ],
    SqlDialect.POSTGRESQL: [
        re.compile(r"\bCOPY\b.*\bFROM\b", re.IGNORECASE),
        re.compile(r"\bEXECUTE\b", re.IGNORECASE),
        re.compile(r"\bPREPARE\b", re.IGNORECASE),
        re.compile(r"--\s", re.MULTILINE),
        re.compile(r"/\*.*?\*/", re.DOTALL),
        re.compile(r";\s*[^\s]", re.DOTALL),
        re.compile(r"\bPG_SLEEP\b", re.IGNORECASE),
        re.compile(r"\bLO_CREATE\b", re.IGNORECASE),
    ],
}

# SQL comment patterns
SQL_COMMENTS: Final[List[Pattern]] = [
    re.compile(r"--.*?$", re.MULTILINE),
    re.compile(r"/\*.*?\*/", re.DOTALL),
    re.compile(r"#.*?$", re.MULTILINE),
]

# Parameter placeholder patterns by dialect
PARAMETER_PLACEHOLDERS: Final[Dict[SqlDialect, Pattern]] = {
    SqlDialect.MYSQL: re.compile(r"\?"),
    SqlDialect.POSTGRESQL: re.compile(r"\$(\d+)"),
    SqlDialect.SQLITE: re.compile(r"\?|\:(\w+)"),
    SqlDialect.MSSQL: re.compile(r"\@(\w+)"),
    SqlDialect.ORACLE: re.compile(r"\:(\w+)"),
}
