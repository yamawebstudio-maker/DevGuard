"""DevGuard: lightweight static checks for Python projects."""
__version__ = "1.0.0"

from .scanner import scan_project

__all__ = ["__version__", "scan_project"]
