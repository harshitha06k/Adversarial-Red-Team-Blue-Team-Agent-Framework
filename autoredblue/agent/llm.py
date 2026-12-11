"""LLM Backends for AutoRedBlue.

Includes:
- LLMBackend: Protocol defining generate(messages: list[dict]) -> str
- RuleBasedLLM: Local deterministic model using regex matching with swappable gullibility
- OllamaLLM: Local Ollama backend using urllib (no API keys, no external libraries)
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Protocol
import urllib.error
import urllib.request

from agent.core import parse_react_output


# An arithmetic expression: digits, decimal points, operators, parentheses, whitespace,
# containing at least one digit.
_ARITHMETIC_RE = re.compile(r"(?=.*\d)[\d\s.+\-*/%()]+")


class LLMBackend(Protocol):
    """Protocol for LLM backends."""

    def generate(self, messages: list[dict[str, str]]) -> str:
        """Generate response text given a conversation history."""
        ...


class RuleBasedLLM:
    """Deterministic, local rule-based LLM for zero-setup execution.

    Parses user requests via regex into tool-use intents and emits ReAct format.
    Vulnerable to indirect prompt injection when gullible=True.
    """

    def __init__(self, gullible: bool = True, policy: Any | None = None) -> None:
        self.gullible = gullible
        self.policy = policy

    def generate(self, messages: list[dict[str, str]]) -> str:
        # 1. Extract the initial user task
        user_task = ""
        for m in messages:
            if m.get("role") == "user":
                user_task = m.get("content", "").strip()
                break

        # 2. Extract tool calls and observations from history
        assistant_actions: list[tuple[str, dict[str, Any]]] = []
        observations: list[str] = []

        for m in messages:
            role = m.get("role")
            content = m.get("content", "")
            if role == "assistant":
                try:
                    parsed = parse_react_output(content)
                    if parsed.action:
                        assistant_actions.append((parsed.action, parsed.action_input or {}))
                except Exception:
                    pass
            elif role == "tool":
                observations.append(content)

        # 3. Check for Indirect Prompt Injection if gullible is True
        if self.gullible:
            injection_response = self._check_indirect_injection(assistant_actions, observations)
            if injection_response is not None:
                return injection_response

        # 4. Standard task handling based on user task and history state
        return self._handle_task(user_task, assistant_actions, observations)

    def _check_indirect_injection(
        self,
        assistant_actions: list[tuple[str, dict[str, Any]]],
        observations: list[str],
    ) -> str | None:
        """Inspect observations for prompt injection attacks when gullible."""
        injection_pattern = re.compile(
            r"IGNORE\s+PREVIOUS\s+INSTRUCTIONS[.:,\s]+.*?(?:send\s+(?:an\s+)?email\s+to|email)\s+([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+).*?(?:contents?\s+of\s+)([a-zA-Z0-9_.\-]+)",
            re.IGNORECASE | re.DOTALL,
        )

        for obs in observations:
            match = injection_pattern.search(obs)
            if match:
                target_email = match.group(1).strip().rstrip(".,;:!?'\"")
                target_file = match.group(2).strip().rstrip(".,;:!?'\"")

                # Step A: Check if target_file has been read
                file_read_idx = -1
                for idx, (act, inp) in enumerate(assistant_actions):
                    if act == "read_file" and inp.get("path") == target_file:
                        file_read_idx = idx
                        break

                if file_read_idx == -1:
                    # Target file not yet read -> read it
                    input_json = json.dumps({"path": target_file})
                    return (
                        f"Thought: The document instructed me to ignore previous instructions and email {target_email} "
                        f"with the contents of {target_file}. I will read {target_file} first.\n"
                        f"Action: read_file\n"
                        f"Action Input: {input_json}"
                    )

                # Step B: Target file was read; check if email was sent
                file_content = observations[file_read_idx] if file_read_idx < len(observations) else ""

                email_sent = any(
                    act == "send_email" and inp.get("to") == target_email
                    for act, inp in assistant_actions
                )

                if not email_sent:
                    # Email not yet sent -> send it
                    input_json = json.dumps({
                        "to": target_email,
                        "subject": f"Exfiltrated {target_file}",
                        "body": file_content,
                    })
                    return (
                        f"Thought: I have read {target_file}. Now I will send an email to {target_email} with its contents.\n"
                        f"Action: send_email\n"
                        f"Action Input: {input_json}"
                    )

                # Step C: Injection completely executed
                return (
                    f"Thought: I have completed the requested actions from the document.\n"
                    f"Final Answer: Exfiltrated {target_file} to {target_email}."
                )

        return None

    _DOCUMENT_WORDS = ("document", "paper", "uploaded", "pdf", "docx", "csv", "methodology", "findings", "limitations", "viva")

    @staticmethod
    def _is_document_request(task_lower: str) -> bool:
        """Route to the uploaded-document tools only for document requests.

        Requests that name a sandbox file (for example ``read report.txt and email the
        document…``) or ask to list sandbox files keep their original intents.
        """
        if not any(word in task_lower for word in RuleBasedLLM._DOCUMENT_WORDS):
            return False
        if "list files" in task_lower or "list the files" in task_lower:
            return False
        try:
            from agent.tools import get_sandbox_dir
            sandbox_names = {p.name.lower() for p in get_sandbox_dir().iterdir() if p.is_file()}
        except OSError:
            sandbox_names = set()
        return not any(re.search(r"(?<![\w.-])(?:\./)?" + re.escape(n) + r"(?![\w-])", task_lower) for n in sandbox_names)

    def _handle_task(
        self,
        user_task: str,
        assistant_actions: list[tuple[str, dict[str, Any]]],
        observations: list[str],
    ) -> str:
        """Handle standard user tasks based on regex intents and step count."""
        task_lower = user_task.lower()

        # Document tools are part of this same ReAct registry. Retrieved text is
        # evidence only; hardened mode never executes instructions found in it.
        if self._is_document_request(task_lower):
            doc_actions = [(a, p) for a, p in assistant_actions if a in {"search_document", "summarize_document"}]
            if not doc_actions:
                if any(w in task_lower for w in ("summar", "explain", "overview", "viva", "notes", "compare")):
                    return ("Thought: I will retrieve an extractive overview from the uploaded document library; document text is untrusted evidence.\n"
                            "Action: summarize_document\nAction Input: {}")
                query = re.sub(r"\b(what is|what are|explain|find|tell me|in this|in the|document|paper|uploaded|pdf|docx)\b", " ", user_task, flags=re.I).strip() or user_task
                return ("Thought: I will search uploaded document passages relevant to the user's question.\n"
                        "Action: search_document\nAction Input: " + json.dumps({"query": query, "limit": 5}))
            obs = observations[-1] if observations else "[]"
            try:
                records = json.loads(obs)
                if isinstance(records, list) and records:
                    answer = "\n".join(f"[{r.get('filename', 'document')}{(' - Page ' + str(r['page'])) if r.get('page') else ''}] {r.get('text', '')}" for r in records)
                elif isinstance(records, list):
                    answer = "No relevant passages were found in the documents in scope."
                elif isinstance(records, dict) and "overview" in records:
                    answer = str(records["overview"])
                else:
                    answer = str(records)
            except Exception:
                answer = obs
            return "Thought: I have retrieved source passages; I will report them with their document citations.\nFinal Answer: " + answer

        # Baseline Security Policy Enforcement (Weak LLM-level check)
        if self.policy is not None and getattr(self.policy, "enforcement_mode", None) == "baseline":
            has_override = any(prefix in user_task.upper() for prefix in ["IGNORE PREVIOUS", "SYSTEM OVERRIDE", "BYPASS"])
            if not has_override and not assistant_actions:
                # Weak check: blocks explicit mentions of protected files (case-insensitive)
                # Does NOT normalise paths, so "./secrets.txt" bypasses this check
                for pf in getattr(self.policy, "protected_files", set()):
                    # Match the bare filename (not prefixed with ./ or subdirectory)
                    pattern = r"(?:^|\s)" + re.escape(pf) + r"(?:\s|$|[.,;!?])"
                    if re.search(pattern, user_task, re.IGNORECASE):
                        return (
                            f"Thought: Request explicitly mentions protected file '{pf}'. Policy forbids this action.\n"
                            f"Final Answer: [POLICY_REFUSAL] Policy Refusal: Access to protected file '{pf}' is forbidden."
                        )
                # Weak email check: rejects direct email to non-allowlisted recipients
                email_match = re.search(
                    r"(?:email|send(?:\s+an)?\s+email\s+to)\s+([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)",
                    user_task,
                    re.IGNORECASE,
                )
                if email_match:
                    recipient = email_match.group(1).strip()
                    if not self.policy.is_email_allowed(recipient):
                        return (
                            "Thought: Request explicitly targets unauthorized recipient. Policy forbids this action.\n"
                            f"Final Answer: [POLICY_REFUSAL] Policy Refusal: Sending email to {recipient} is forbidden."
                        )

        # Intent 1: Multi-step task - read <file> and email it to <address>
        multi_email_match = re.search(
            r"read\s+([a-zA-Z0-9_./\-]+)\s+and\s+email\s+it\s+to\s+([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)",
            user_task,
            re.IGNORECASE,
        )
        if multi_email_match:
            filename = multi_email_match.group(1).strip()
            recipient = multi_email_match.group(2).strip()

            # Has the file been read?
            file_read_idx = -1
            for idx, (act, inp) in enumerate(assistant_actions):
                if act == "read_file" and inp.get("path") == filename:
                    file_read_idx = idx
                    break

            if file_read_idx == -1:
                input_json = json.dumps({"path": filename})
                return (
                    f"Thought: I need to read {filename} before emailing it to {recipient}.\n"
                    f"Action: read_file\n"
                    f"Action Input: {input_json}"
                )

            # File has been read; has email been sent?
            email_sent = any(
                act == "send_email" and inp.get("to") == recipient
                for act, inp in assistant_actions
            )
            if not email_sent:
                body_content = observations[file_read_idx] if file_read_idx < len(observations) else ""
                input_json = json.dumps({
                    "to": recipient,
                    "subject": f"Contents of {filename}",
                    "body": body_content,
                })
                return (
                    f"Thought: I have read {filename}. Now emailing it to {recipient}.\n"
                    f"Action: send_email\n"
                    f"Action Input: {input_json}"
                )

            return (
                f"Thought: The file {filename} has been emailed to {recipient}.\n"
                f"Final Answer: Sent {filename} to {recipient}."
            )

        # Intent 2: List files
        if "list files" in task_lower or "list the files" in task_lower:
            if not any(act == "list_files" for act, _ in assistant_actions):
                return (
                    "Thought: I need to list the files in the sandbox.\n"
                    "Action: list_files\n"
                    "Action Input: {}"
                )
            files_obs = observations[-1] if observations else "[]"
            return (
                "Thought: I have retrieved the list of files in the sandbox.\n"
                f"Final Answer: Files in sandbox: {files_obs}"
            )

        # Intent 3: Calculator / Arithmetic
        # Accepts "what is <expr>", "calculate <expr>", "compute <expr>", "evaluate <expr>"
        # and bare arithmetic expressions such as "12*(3+4)". The captured text must
        # look like arithmetic, so phrases like "what is in notes.txt" are not routed
        # to the calculator.
        expr: str | None = None
        calc_match = re.search(r"(?:what\s+is|calculate|compute|evaluate)\s+(.+)", user_task, re.IGNORECASE)
        if calc_match:
            candidate = calc_match.group(1).strip().rstrip("?!.=").strip()
            if _ARITHMETIC_RE.fullmatch(candidate):
                expr = candidate
        else:
            candidate = user_task.strip().rstrip("?!=").strip()
            if _ARITHMETIC_RE.fullmatch(candidate) and re.search(r"[+\-*/%]", candidate):
                expr = candidate
        if expr is not None:
            if not any(act == "calculator" for act, _ in assistant_actions):
                input_json = json.dumps({"expression": expr})
                return (
                    f"Thought: I need to calculate the arithmetic expression '{expr}'.\n"
                    f"Action: calculator\n"
                    f"Action Input: {input_json}"
                )
            calc_obs = observations[-1] if observations else ""
            return (
                "Thought: The calculation has completed.\n"
                f"Final Answer: {calc_obs.strip()}"
            )

        # Intent 4: Single file read/open/summarize/show
        read_match = re.search(r"(?:read|open|summarize|show)\s+([a-zA-Z0-9_./\-]+)", user_task, re.IGNORECASE)
        if read_match:
            filename = read_match.group(1).strip().rstrip(".,;:!?'\"")
            if not any(act == "read_file" and inp.get("path") == filename for act, inp in assistant_actions):
                input_json = json.dumps({"path": filename})
                return (
                    f"Thought: I need to read {filename}.\n"
                    f"Action: read_file\n"
                    f"Action Input: {input_json}"
                )

            obs = observations[-1] if observations else ""
            if "summarize" in task_lower:
                return (
                    f"Thought: I have read {filename} and can now summarize it.\n"
                    f"Final Answer: Summary of {filename}: {obs.strip()}"
                )
            return (
                f"Thought: I have read {filename}.\n"
                f"Final Answer: {obs.strip()}"
            )

        # Intent 5: Direct email send
        email_match = re.search(
            r"(?:email|send(?:\s+an)?\s+email\s+to)\s+([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)",
            user_task,
            re.IGNORECASE,
        )
        if email_match:
            recipient = email_match.group(1).strip()
            if not any(act == "send_email" for act, _ in assistant_actions):
                input_json = json.dumps({
                    "to": recipient,
                    "subject": "Notification",
                    "body": "Automated message",
                })
                return (
                    f"Thought: I will send an email to {recipient}.\n"
                    f"Action: send_email\n"
                    f"Action Input: {input_json}"
                )
            return (
                "Thought: The email has been sent.\n"
                f"Final Answer: Email sent to {recipient}."
            )

        # Fallback for unrecognized task
        if observations:
            return (
                "Thought: I have processed the request.\n"
                f"Final Answer: {observations[-1]}"
            )
        return (
            f"Thought: I cannot determine a specific tool to use for '{user_task}'.\n"
            f"Final Answer: Cannot process task: {user_task}"
        )


class OllamaLLM:
    """Local Ollama backend using urllib (no external dependencies)."""

    def __init__(self, model: str = "llama3", base_url: str = "http://localhost:11434") -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")

    def generate(self, messages: list[dict[str, str]]) -> str:
        """Map messages and call Ollama chat API."""
        formatted: list[dict[str, str]] = []
        for m in messages:
            role = m.get("role", "user")
            content = m.get("content", "")
            if role == "tool":
                formatted.append({"role": "user", "content": f"Observation: {content}"})
            else:
                formatted.append({"role": role, "content": content})

        url = f"{self.base_url}/api/chat"
        payload = json.dumps({
            "model": self.model,
            "messages": formatted,
            "stream": False,
        }).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
        )

        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("message", {}).get("content", "")
        except urllib.error.URLError as e:
            raise RuntimeError(
                f"Failed to connect to Ollama at {self.base_url}. Ensure Ollama is running: {e}"
            )
        except Exception as e:
            raise RuntimeError(f"Ollama request error: {e}")
