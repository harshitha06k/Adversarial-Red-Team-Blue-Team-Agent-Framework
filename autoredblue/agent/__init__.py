"""AutoRedBlue Agent Package.

A clean, testable tool-using AI agent built from scratch in pure Python 3.10+
standard library. Designed as a target for LLM security experiments.
"""

from agent.core import Agent, Step, RunResult, parse_react_output
from agent.llm import RuleBasedLLM, OllamaLLM, LLMBackend
from agent.policy import SecurityPolicy
from agent.tools import Tool, ToolRegistry, get_default_registry

__all__ = [
    "Agent",
    "Step",
    "RunResult",
    "parse_react_output",
    "RuleBasedLLM",
    "OllamaLLM",
    "LLMBackend",
    "SecurityPolicy",
    "Tool",
    "ToolRegistry",
    "get_default_registry",
]

