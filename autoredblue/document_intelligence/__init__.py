"""Local document intelligence with isolated storage, scoped access and source-aware retrieval."""

from .manager import DocumentManager
from .security import DocumentAccessDenied, DocumentScope, DocumentSecurityPolicy, scan_for_instructions

__all__ = ["DocumentManager", "DocumentScope", "DocumentSecurityPolicy", "DocumentAccessDenied", "scan_for_instructions"]
