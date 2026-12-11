"""Bounded calculator for platform-built Target Agents.

The original ``agent.tools.calculator`` (frozen, unchanged) limits single exponents but
nested powers such as ``((999**999)**100)**100`` still pass its guard and can consume CPU
and memory for minutes. Platform code paths (dashboard Target Agent, campaign executor,
dashboard campaign runner) replace the registry's calculator with this wrapper: it
estimates the size of every intermediate result first and refuses expressions whose
result would exceed ``MAX_BITS``; accepted expressions are evaluated by the ORIGINAL
calculator, so results and error messages are unchanged for normal input.

The original CLI keeps the original tool (documented limitation).
"""

from __future__ import annotations

import ast
import math

from agent.tools import Tool, ToolRegistry, calculator as original_calculator

MAX_BITS = 100_000          # about 30,000 decimal digits
MAX_EXPRESSION_CHARS = 500


class TooLarge(ValueError):
    pass


def _bits(node: ast.AST) -> float:
    """Upper bound of log2(|value|) for an arithmetic AST (no evaluation of huge values)."""
    if isinstance(node, ast.Expression):
        return _bits(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        v = abs(node.value)
        return math.log2(v) + 1 if v >= 1 else 1.0
    if isinstance(node, ast.UnaryOp):
        return _bits(node.operand)
    if isinstance(node, ast.BinOp):
        left, right = _bits(node.left), _bits(node.right)
        if isinstance(node.op, ast.Pow):
            if right > 64:  # exponent itself astronomically large
                raise TooLarge("exponent too large")
            exp = 2 ** right
            result = left * exp
        elif isinstance(node.op, ast.Mult):
            result = left + right
        elif isinstance(node.op, (ast.Add, ast.Sub)):
            result = max(left, right) + 1
        else:  # division / modulo never grow the magnitude beyond the left operand
            result = left
        if result > MAX_BITS:
            raise TooLarge("result too large")
        return result
    return 1.0  # unsupported nodes are rejected by the original calculator


def bounded_calculator(expression: str) -> str:
    if len(expression or "") > MAX_EXPRESSION_CHARS:
        return f"Error: expression longer than {MAX_EXPRESSION_CHARS} characters"
    try:
        _bits(ast.parse(expression.strip(), mode="eval"))
    except TooLarge:
        return f"Error: result would exceed the safe size limit ({MAX_BITS} bits)"
    except SyntaxError:
        pass  # let the original calculator produce its usual error message
    return original_calculator(expression)


def harden_registry(registry: ToolRegistry) -> ToolRegistry:
    """Swap the calculator for the bounded version (same name, description and parameters)."""
    tool = registry.tools.get("calculator")
    if tool is not None:
        registry.register(Tool(name=tool.name, description=tool.description, params=dict(tool.params),
                               fn=bounded_calculator))
    return registry
