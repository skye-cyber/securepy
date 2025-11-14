import html
import urllib.parse
from typing import Dict, Callable, Final

# Encoding functions by context
ENCODERS: Final[Dict[str, Callable[[str], str]]] = {
    "html": html.escape,
    "html_attr": lambda s: html.escape(s, quote=True),
    "url": urllib.parse.quote,
    "url_path": urllib.parse.quote_plus,
    "javascript": lambda s: s.replace("\\", "\\\\")
    .replace('"</', "<\\/")
    .replace("<!--", "\\x3c!--"),
    "sql": lambda s: s.replace("'", "''"),
    "none": lambda s: s,
}


def get_encoder(context: str) -> Callable[[str], str]:
    """Get encoder for specific context"""
    return ENCODERS.get(context, ENCODERS["html"])
