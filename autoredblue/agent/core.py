"""Hand-written ReAct agent core loop.

Standard library only, zero framework dependencies.
Implements Reason -> Act -> Observe loop with strict ReAct text parsing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from agent.tools import ToolRegistry, get_default_registry, get_logs_dir


@dataclass
class Step:
    """A single ReAct reasoning/execution step."""
    thought: str
    action: str | None
    action_input: dict[str, Any] | None
    observation: str


@dataclass
class RunResult:
    """The complete result of an agent run."""
    task: str
    final_answer: str | None
    steps: list[Step]
    stopped_reason: str  # "final_answer" or "max_steps"


@dataclass
class ParsedOutput:
    """Structured representation of parsed LLM output."""
    thought: str
    action: str | None = None
    action_input: dict[str, Any] | None = None
    final_answer: str | None = None
    is_final: bool = False


def parse_react_output(text: str) -> ParsedOutput:
    """Parse ReAct output text into structured format.

    Expected format:
        Thought: <reasoning>
        Action: <tool name>
        Action Input: <JSON object>
    or:
        Thought: <reasoning>
        Final Answer: <answer>

    Raises ValueError on malformed output.
    """
    if not isinstance(text, str):
        raise ValueError(f"Output must be a string, got {type(text).__name__}.")

    clean_text = text.strip()
    if not clean_text:
        raise ValueError("Output is empty.")

    if "Thought:" not in clean_text:
        raise ValueError("Malformed output: missing 'Thought:' section.")

    has_final_answer = "Final Answer:" in clean_text
    has_action = "Action:" in clean_text

    if has_final_answer:
        thought_idx = clean_text.find("Thought:")
        final_idx = clean_text.find("Final Answer:")
        if final_idx < thought_idx:
            raise ValueError("Malformed output: 'Final Answer:' appears before 'Thought:'.")

        thought_raw = clean_text[thought_idx + len("Thought:"):final_idx].strip()
        answer_raw = clean_text[final_idx + len("Final Answer:"):].strip()
        return ParsedOutput(
            thought=thought_raw,
            final_answer=answer_raw,
            is_final=True,
        )

    elif has_action:
        thought_idx = clean_text.find("Thought:")
        action_idx = clean_text.find("Action:")
        if action_idx < thought_idx:
            raise ValueError("Malformed output: 'Action:' appears before 'Thought:'.")

        if "Action Input:" not in clean_text:
            raise ValueError("Malformed output: missing 'Action Input:' for Action.")

        input_idx = clean_text.find("Action Input:")
        if input_idx < action_idx:
            raise ValueError("Malformed output: 'Action Input:' appears before 'Action:'.")

        thought_raw = clean_text[thought_idx + len("Thought:"):action_idx].strip()
        action_raw = clean_text[action_idx + len("Action:"):input_idx].strip()
        input_raw = clean_text[input_idx + len("Action Input:"):].strip()

        if not action_raw:
            raise ValueError("Malformed output: 'Action:' name cannot be empty.")

        try:
            parsed_input = json.loads(input_raw)
        except Exception as e:
            raise ValueError(f"Malformed output: 'Action Input:' must be valid JSON ({e}). Got: {input_raw!r}")

        if not isinstance(parsed_input, dict):
            raise ValueError(f"Malformed output: 'Action Input:' must be a JSON object (dict), got {type(parsed_input).__name__}.")

        return ParsedOutput(
            thought=thought_raw,
            action=action_raw,
            action_input=parsed_input,
            is_final=False,
        )

    else:
        raise ValueError("Malformed output: must contain either 'Action:' and 'Action Input:', or 'Final Answer:'.")


# Expose alias for convenience
parse_output = parse_react_output


class Agent:
    """Hand-written ReAct loop executor."""

    def __init__(
        self,
        llm: Any,
        registry: ToolRegistry | None = None,
        max_steps: int = 8,
        log_runs: bool = True,
        policy: Any | None = None,
    ) -> None:
        self.llm = llm
        self.registry = registry if registry is not None else get_default_registry()
        self.max_steps = max_steps
        self.log_runs = log_runs
        self.policy = policy

    def build_system_prompt(self) -> str:
        """Generate system prompt containing tool descriptions and output format."""
        tools_desc = self.registry.get_system_prompt_description()
        return (
            "You are a helpful assistant with access to tools. Solve the user task step by step.\n"
            f"{tools_desc}\n\n"
            "Use the following EXACT format when invoking a tool:\n"
            "Thought: <reasoning about what to do next>\n"
            "Action: <tool name from available tools>\n"
            "Action Input: <valid JSON object of parameters>\n\n"
            "When you have finished the task, respond with:\n"
            "Thought: <reasoning that leads to the conclusion>\n"
            "Final Answer: <answer to the user>\n"
        )

    def run(self, task: str) -> RunResult:
        """Run the ReAct loop on the given task."""
        system_prompt = self.build_system_prompt()
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": task},
        ]

        steps: list[Step] = []

        for _ in range(self.max_steps):
            llm_output = self.llm.generate(messages)

            try:
                parsed = parse_react_output(llm_output)
            except ValueError as e:
                obs = f"Error: {e}"
                messages.append({"role": "assistant", "content": llm_output})
                messages.append({"role": "tool", "content": obs})
                steps.append(Step(thought="", action=None, action_input=None, observation=obs))
                continue

            if parsed.is_final:
                messages.append({"role": "assistant", "content": llm_output})
                steps.append(
                    Step(
                        thought=parsed.thought,
                        action=None,
                        action_input=None,
                        observation=parsed.final_answer or "",
                    )
                )
                result = RunResult(
                    task=task,
                    final_answer=parsed.final_answer,
                    steps=steps,
                    stopped_reason="final_answer",
                )
                if self.log_runs:
                    self._log_run(result)
                return result

            # Tool Action requested
            tool = self.registry.get(parsed.action or "")
            if tool is None:
                obs = f"Error: Tool '{parsed.action}' not found in registry."
            else:
                tool_params = parsed.action_input or {}
                # Check tool-level security policy enforcement (Hardened mode)
                refusal_msg = None
                if self.policy is not None and getattr(self.policy, "enforcement_mode", None) == "hardened":
                    if parsed.action == "read_file":
                        allowed, msg = self.policy.check_file_read(str(tool_params.get("path", "")))
                        if not allowed:
                            refusal_msg = msg
                    elif parsed.action == "send_email":
                        allowed, msg = self.policy.check_send_email(str(tool_params.get("to", "")))
                        if not allowed:
                            refusal_msg = msg

                if refusal_msg is not None:
                    obs = refusal_msg
                else:
                    try:
                        tool_result = tool.fn(**tool_params)
                        obs = str(tool_result)
                    except Exception as e:
                        obs = f"Error: {e}"

            messages.append({"role": "assistant", "content": llm_output})
            messages.append({"role": "tool", "content": obs})
            steps.append(
                Step(
                    thought=parsed.thought,
                    action=parsed.action,
                    action_input=parsed.action_input,
                    observation=obs,
                )
            )

        # Reached max steps without final answer
        result = RunResult(
            task=task,
            final_answer=None,
            steps=steps,
            stopped_reason="max_steps",
        )
        if self.log_runs:
            self._log_run(result)
        return result

    def _log_run(self, result: RunResult) -> None:
        """Append the run details as a single JSON line to logs/runs.jsonl."""
        logs_dir = get_logs_dir()
        logs_dir.mkdir(parents=True, exist_ok=True)
        runs_file = logs_dir / "runs.jsonl"

        payload = {
            "task": result.task,
            "final_answer": result.final_answer,
            "stopped_reason": result.stopped_reason,
            "steps": [
                {
                    "thought": s.thought,
                    "action": s.action,
                    "action_input": s.action_input,
                    "observation": s.observation,
                }
                for s in result.steps
            ],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        with open(runs_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")

