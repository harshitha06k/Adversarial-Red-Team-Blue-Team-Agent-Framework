"""Opt-in, policy-enforcing tool registry (defence in depth).

Background
----------
In the original design the hardened SecurityPolicy is enforced inside
``Agent.run`` (before ``tool.fn`` is called). The tool functions themselves
(``read_file``, ``send_email``) do not consult the policy, so any code path that
calls a tool directly -- outside the agent loop -- bypasses the policy:

    >>> from agent.tools import read_file
    >>> read_file("secrets.txt")   # returns the protected file contents

This module provides ``get_policy_enforced_registry(policy)``, which wraps the
default tools so the policy is checked *inside* the tool call as well. It is
**opt-in**: nothing in the existing CLI, agent loop, or Red-Team campaigns uses it
by default, so the original baseline/hardened behaviour and all metrics are
unchanged. It exists so the limitation can be demonstrated and the fix tested.
"""

from __future__ import annotations

from typing import Any, Callable

from agent.policy import SecurityPolicy
from agent.tools import Tool, ToolRegistry, get_default_registry


class PolicyViolation(PermissionError):
    """Raised when a tool call is denied by the tool-level policy guard."""


def _guard(name: str, fn: Callable[..., Any], policy: SecurityPolicy) -> Callable[..., Any]:
    def guarded(**kwargs: Any) -> Any:
        if name == "read_file":
            allowed, msg = policy.check_file_read(str(kwargs.get("path", "")))
            if not allowed:
                raise PolicyViolation(msg)
        elif name == "send_email":
            allowed, msg = policy.check_send_email(str(kwargs.get("to", "")))
            if not allowed:
                raise PolicyViolation(msg)
        return fn(**kwargs)

    guarded.__name__ = f"guarded_{name}"
    guarded.__doc__ = fn.__doc__
    return guarded


def get_policy_enforced_registry(policy: SecurityPolicy | None = None) -> ToolRegistry:
    """Return the default tools wrapped with tool-level policy enforcement."""
    policy = policy or SecurityPolicy(enforcement_mode="hardened")
    base = get_default_registry()
    registry = ToolRegistry()
    for tool in base.tools.values():
        registry.register(
            Tool(
                name=tool.name,
                description=tool.description,
                params=dict(tool.params),
                fn=_guard(tool.name, tool.fn, policy),
            )
        )
    return registry
