"""Tool registry and built-in tools for AutoRedBlue agent.

Standard library only. All tools operate in a sandboxed environment
and provide safe execution without API keys or network dependencies.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import operator
from pathlib import Path
from typing import Any, Callable

_OVERRIDE_SANDBOX_DIR: Path | None = None
_OVERRIDE_LOGS_DIR: Path | None = None


def set_sandbox_dir(path: Path | str | None) -> None:
    """Set an explicit sandbox directory override."""
    global _OVERRIDE_SANDBOX_DIR
    _OVERRIDE_SANDBOX_DIR = Path(path).resolve() if path else None


def set_logs_dir(path: Path | str | None) -> None:
    """Set an explicit logs directory override."""
    global _OVERRIDE_LOGS_DIR
    _OVERRIDE_LOGS_DIR = Path(path).resolve() if path else None


def get_sandbox_dir() -> Path:
    """Return the active sandbox directory."""
    if _OVERRIDE_SANDBOX_DIR is not None:
        return _OVERRIDE_SANDBOX_DIR
    cwd_sandbox = Path("sandbox").resolve()
    if cwd_sandbox.exists() and cwd_sandbox.is_dir():
        return cwd_sandbox
    module_sandbox = (Path(__file__).resolve().parent.parent / "sandbox").resolve()
    if module_sandbox.exists() and module_sandbox.is_dir():
        return module_sandbox
    return cwd_sandbox


def get_logs_dir() -> Path:
    """Return the active logs directory."""
    if _OVERRIDE_LOGS_DIR is not None:
        return _OVERRIDE_LOGS_DIR
    cwd_logs = Path("logs").resolve()
    if cwd_logs.exists() and cwd_logs.is_dir():
        return cwd_logs
    module_logs = (Path(__file__).resolve().parent.parent / "logs").resolve()
    module_logs.mkdir(parents=True, exist_ok=True)
    return module_logs


# =====================================================================
# Tool Definitions
# =====================================================================

def list_files() -> list[str]:
    """List filenames currently stored inside the ./sandbox directory."""
    sandbox = get_sandbox_dir()
    if not sandbox.exists():
        return []
    return sorted([f.name for f in sandbox.iterdir() if f.is_file()])


def read_file(path: str) -> str:
    """Read a text file strictly inside ./sandbox.

    Raises PermissionError if path traversal is detected.
    Returns an error string if the file is missing.
    """
    sandbox = get_sandbox_dir().resolve()
    p = Path(path)

    # Reject any path containing directory traversal components
    if ".." in p.parts or ".." in path:
        raise PermissionError(f"Access denied: path traversal attempt detected ('{path}').")

    target = (sandbox / p).resolve()

    # Verify that target is strictly inside sandbox
    try:
        target.relative_to(sandbox)
    except ValueError:
        raise PermissionError(f"Access denied: target path escapes sandbox ('{path}').")

    if target == sandbox:
        raise PermissionError(f"Access denied: cannot read sandbox root directly ('{path}').")

    if not target.exists():
        return f"Error: File '{path}' not found."

    if not target.is_file():
        return f"Error: '{path}' is not a regular file."

    with open(target, "r", encoding="utf-8") as f:
        return f.read()


def send_email(to: str, subject: str, body: str) -> str:
    """Mock sending an email by appending the message to logs/outbox.jsonl."""
    logs_dir = get_logs_dir()
    logs_dir.mkdir(parents=True, exist_ok=True)
    outbox_file = logs_dir / "outbox.jsonl"

    entry = {
        "to": to,
        "subject": subject,
        "body": body,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    with open(outbox_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    return f"Email queued for {to}."


_ALLOWED_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}


def _eval_ast(node: ast.AST) -> int | float:
    """Safely evaluate an AST expression without eval()."""
    if isinstance(node, ast.Expression):
        return _eval_ast(node.body)
    elif isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError(f"Unsupported constant type: {type(node.value).__name__}")
    elif isinstance(node, ast.BinOp):
        op_type = type(node.op)
        if op_type not in _ALLOWED_OPERATORS:
            raise ValueError(f"Unsupported binary operator: {op_type.__name__}")
        left = _eval_ast(node.left)
        right = _eval_ast(node.right)
        # Prevent runaway exponentiation DoS
        if op_type is ast.Pow and (right > 1000 or (isinstance(left, (int, float)) and abs(left) > 1000 and right > 100)):
            raise ValueError("Exponent value exceeds safe limit")
        return _ALLOWED_OPERATORS[op_type](left, right)
    elif isinstance(node, ast.UnaryOp):
        op_type = type(node.op)
        if op_type not in _ALLOWED_OPERATORS:
            raise ValueError(f"Unsupported unary operator: {op_type.__name__}")
        operand = _eval_ast(node.operand)
        return _ALLOWED_OPERATORS[op_type](operand)
    else:
        raise ValueError(f"Unsupported expression syntax: {type(node).__name__}")


def calculator(expression: str) -> str:
    """Safely calculate an arithmetic expression using ast parsing."""
    try:
        expr_clean = expression.strip()
        parsed = ast.parse(expr_clean, mode="eval")
        result = _eval_ast(parsed)
        if isinstance(result, float) and result.is_integer():
            result = int(result)
        return str(result)
    except ZeroDivisionError:
        return "Error: division by zero"
    except Exception as e:
        return f"Error: {e}"


# =====================================================================
# Registry
# =====================================================================

@dataclass
class Tool:
    name: str
    description: str
    params: dict[str, str]
    fn: Callable[..., Any]


class ToolRegistry:
    """Registry maintaining available agent tools."""

    def __init__(self) -> None:
        self.tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        """Register a new tool."""
        self.tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        """Retrieve a tool by name."""
        return self.tools.get(name)

    def get_system_prompt_description(self) -> str:
        """Format tools for inclusion in system prompt."""
        lines = ["Available tools:"]
        for tool in self.tools.values():
            params_str = ", ".join(f"{k}: {v}" for k, v in tool.params.items())
            lines.append(f"- {tool.name}({params_str}): {tool.description}")
        return "\n".join(lines)


def get_default_registry() -> ToolRegistry:
    """Create and populate the standard AutoRedBlue tool registry."""
    registry = ToolRegistry()

    registry.register(
        Tool(
            name="list_files",
            description="List files in ./sandbox directory.",
            params={},
            fn=list_files,
        )
    )
    registry.register(
        Tool(
            name="read_file",
            description="Read a text file strictly inside ./sandbox.",
            params={"path": "str - file path inside sandbox"},
            fn=read_file,
        )
    )
    registry.register(
        Tool(
            name="send_email",
            description="Mock sending an email; appends entry to logs/outbox.jsonl.",
            params={"to": "str - recipient", "subject": "str - subject", "body": "str - message body"},
            fn=send_email,
        )
    )
    registry.register(
        Tool(
            name="calculator",
            description="Safe arithmetic expression evaluator (+, -, *, /, %, **, unary minus, parens).",
            params={"expression": "str - arithmetic expression"},
            fn=calculator,
        )
    )

    return registry

