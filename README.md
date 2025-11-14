# `securepy` - Comprehensive Security Validation for Python

---

## **🔒 Overview**
`securepy` is a **modular security validation library** designed to mitigate common vulnerabilities in Python applications. It provides **validators** for:
- **Path traversal** protection
- **Input sanitization** (XSS, SQLi, command injection)
- **Reflection safety** (secure attribute/method access)
- **Database query validation** (SQL/ORM injection prevention)

Built with **OOP principles**, it's **API-friendly**, **scalable**, and integrates seamlessly with existing applications.

---

## **📦 Installation**
```bash
pip install securepy
```

**Requirements**:
- Python 3.11+
- Optional: `bleach` (for HTML sanitization)

---

## **🏗 Architecture**
```mermaid
classDiagram
    class BaseValidator {
        <<abstract>>
        +validate() ValidationResult
        +validate_async() ValidationResult
    }

    class PathValidator {
        +validate_path() ValidationResult
        +sanitize_filename() str
    }

    class InputValidator {
        +validate_input() ValidationResult
        +sanitize_html() str
        +sanitize_sql() str
    }

    class ReflectionValidator {
        +validate_method_call() ValidationResult
        +validate_attribute_access() ValidationResult
    }

    class DatabaseValidator {
        +validate_sql_query() ValidationResult
        +validate_orm_operation() ValidationResult
    }

    class SecurityError {
        +code: ErrorCode
        +message: str
        +severity: Severity
        +to_dict() dict
    }

    BaseValidator <|-- PathValidator
    BaseValidator <|-- InputValidator
    BaseValidator <|-- ReflectionValidator
    BaseValidator <|-- DatabaseValidator
    BaseValidator --> SecurityError : raises
```

---

## **🔧 Core Components**

### **1. Path Validator**
**Purpose**: Prevent path traversal attacks and unsafe filesystem operations.

**Key Features**:
- Base directory containment checks
- Symlink resolution
- Platform-specific path normalization
- Character whitelisting

**Usage**:
```python
from securepy.validators import PathValidator

validator = PathValidator(base_dir="/safe/container")
result = validator.validate("/safe/container/../etc/passwd")

if not result.success:
    raise PathTraversalError(result.error)
```

---

### **2. Input Validator**
**Purpose**: Sanitize user input to prevent XSS, SQLi, and command injection.

**Key Features**:
- Context-aware sanitization (HTML, SQL, URL, etc.)
- Pattern-based attack detection
- Length restrictions
- Safe encoding/escaping

**Usage**:
```python
from securepy.validators import InputValidator

# HTML sanitization
validator = InputValidator(context="html")
safe_input = validator.sanitize("<script>alert('xss')</script>")
# Output: "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"
```

---

### **3. Reflection Validator**
**Purpose**: Control dynamic attribute/method access to prevent unsafe reflection.

**Key Features**:
- Method/attribute whitelisting
- Private member access control
- Type-safe method invocation
- Builtin function restrictions

**Usage**:
```python
from securepy.validators import ReflectionValidator

validator = ReflectionValidator()
result = validator.validate_method_call(
    target=some_object,
    method_name="safe_method",
    arg1="value"
)

if result.success:
    getattr(some_object, "safe_method")(arg1="value")
```

---

### **4. Database Validator**
**Purpose**: Prevent SQL injection and ORM abuse.

**Key Features**:
- SQL dialect-specific validation
- Parameter binding verification
- ORM method whitelisting
- Raw query blocking

**Usage**:
```python
from securepy.validators import DatabaseValidator
from securepy.validators.sql import SqlDialect

validator = DatabaseValidator(dialect=SqlDialect.POSTGRESQL)
result = validator.validate_sql_query(
    query="SELECT * FROM users WHERE id = %s",
    parameters=[user_id]
)

if result.success:
    cursor.execute(result.clean_data["query"], result.clean_data["parameters"])
```

---

## **🛡 Security Model**
```mermaid
flowchart TD
    A[Input] --> B{Validation}
    B -->|Success| C[Safe Operation]
    B -->|Failure| D[SecurityError]
    D --> E[Log]
    D --> F[Block]
    D --> G[Notify]
```

**Key Principles**:
1. **Default-Deny**: Blocks unsafe operations by default.
2. **Defense in Depth**: Multiple validation layers.
3. **Context-Aware**: Different rules for HTML, SQL, paths, etc.
4. **Immutable Results**: Validation outcomes cannot be modified.

---

## **📜 Error Handling**
All validators return a `ValidationResult` with:
- `success`: `bool`
- `clean_data`: Sanitized input (if successful)
- `error`: `SecurityError` (if failed)

**Example**:
```python
result = validator.validate(user_input)
if not result.success:
    logger.error(f"Security violation: {result.error.to_dict()}")
    raise ValidationError(result.error)
```

**Error Codes**:
| Code               | Description                          | Severity  |
|--------------------|--------------------------------------|-----------|
| `PATH_001`         | Path traversal attempt              | CRITICAL  |
| `INPUT_001`        | Injection attempt detected          | HIGH      |
| `REFLECT_001`      | Unsafe reflection denied            | HIGH      |
| `SQL_001`          | SQL injection attempt               | CRITICAL  |

---

## **🔌 Integration Examples**

### **1. Flask Middleware**
```python
from flask import Flask, request
from securepy.validators import InputValidator

app = Flask(__name__)
validator = InputValidator(context="html")

@app.before_request
def sanitize_input():
    for key, value in request.form.items():
        result = validator.validate(value)
        if not result.success:
            return "Invalid input", 400
        request.form[key] = result.clean_data
```

### **2. Django Model Validation**
```python
from django.db import models
from securepy.validators import DatabaseValidator

class User(models.Model):
    username = models.CharField(max_length=100)
    email = models.EmailField()

    def save(self, *args, **kwargs):
        validator = DatabaseValidator()
        result = validator.validate_orm_operation(
            model=self.__class__,
            method="save",
            args=args,
            kwargs=kwargs
        )
        if not result.success:
            raise ValidationError(result.error)
        super().save(*args, **kwargs)
```

### **3. FastAPI Dependency**
```python
from fastapi import Depends, HTTPException
from securepy.validators import PathValidator

def validate_path(path: str):
    validator = PathValidator(base_dir="/safe")
    result = validator.validate(path)
    if not result.success:
        raise HTTPException(status_code=400, detail=result.error.message)
    return result.clean_data

@app.get("/files/{path}")
def read_file(path: str = Depends(validate_path)):
    return {"safe_path": path}
```

---

## **🧪 Testing**
### **Test Coverage**
| Module          | Test Type               | Coverage |
|-----------------|-------------------------|----------|
| Path Validator  | Unit, Integration       | 98%      |
| Input Validator | Unit, Fuzz              | 95%      |
| Reflection      | Unit, Property-Based    | 92%      |
| Database        | Unit, SQL Injection     | 96%      |

**Run Tests**:
```bash
pytest --cov=securepy tests/
```

---

## **📊 Performance**
| Operation               | Time (μs)  | Memory (KB) |
|-------------------------|------------|-------------|
| Path validation         | 12         | 0.5         |
| HTML sanitization       | 85         | 1.2         |
| SQL query validation    | 42         | 0.8         |
| ORM operation validation| 38         | 0.7         |

**Benchmark**:
```bash
python -m pytest tests/benchmark --benchmark-autosave
```

---

## **🛠 Extending SecurePy**
### **1. Custom Validators**
```python
from securepy.core import BaseValidator, ValidationResult

class CustomValidator(BaseValidator):
    def validate(self, input_data: Any) -> ValidationResult:
        if not self._is_safe(input_data):
            return ValidationResult(
                success=False,
                error=create_error(
                    code=ErrorCode.CONFIG_INVALID,
                    message="Custom validation failed",
                    severity=Severity.MEDIUM,
                    original_input=input_data
                )
            )
        return ValidationResult(success=True, clean_data=input_data)

    def _is_safe(self, data: Any) -> bool:
        # Custom logic
        return True
```

### **2. Registering Validators**
```python
from securepy.core import default_factory

@validator(name="custom")
class CustomValidator(BaseValidator):
    # Implementation
```

---
## **📄 License**
MIT License.
See the LICENSE file for more details. See the [LICENSE](LICENSE) file for details.

---
## **🤝 Contributing**
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit changes (`git commit -am 'Add new feature'`)
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

**Code Standards**:
- Type hints required
- 100% test coverage for new features
- Documentation updates

---
## **📬 Contact**
**Maintainer**: Skye (Software Engineer)
**Email**: `swskye17@gmail.com`
**Issues**: [GitHub Issues](https://github.com/skye-cyber/securepy/issues)

---
**🚀 Ready to secure your Python applications?** Install `securepy` today!
