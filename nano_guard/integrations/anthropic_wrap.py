from __future__ import annotations
from typing import Any, Optional
from nano_guard.guard import Guard, GuardViolationError


class GuardedAnthropicClient:
    """
    Drop-in wrapper for anthropic.Anthropic that scans inputs/outputs.

    Usage:
        import anthropic
        from nano_guard import Guard
        from nano_guard.integrations.anthropic_wrap import GuardedAnthropicClient

        guard = Guard()
        client = GuardedAnthropicClient(anthropic.Anthropic(), guard)
        # use client.messages.create() as normal
    """

    def __init__(self, client: Any, guard: Optional[Guard] = None):
        self._client = client
        self._guard = guard or Guard()
        self.messages = _GuardedMessages(client.messages, self._guard)


class _GuardedMessages:
    def __init__(self, messages: Any, guard: Guard):
        self._messages = messages
        self._guard = guard

    def create(self, **kwargs) -> Any:
        # Scan input
        prompt_parts = []
        for msg in kwargs.get("messages", []):
            content = msg.get("content", "")
            if isinstance(content, str):
                prompt_parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        prompt_parts.append(block.get("text", ""))

        if "system" in kwargs:
            sys = kwargs["system"]
            if isinstance(sys, str):
                prompt_parts.append(sys)

        if prompt_parts:
            combined = "\n".join(prompt_parts)
            input_result = self._guard.scan(combined)
            if input_result.blocked:
                raise GuardViolationError(input_result)
            # Apply redaction to last user message if needed
            if input_result.redacted_text != combined and kwargs.get("messages"):
                last = kwargs["messages"][-1]
                if isinstance(last.get("content"), str):
                    last["content"] = input_result.redacted_text

        response = self._messages.create(**kwargs)

        # Scan output
        if hasattr(response, "content") and response.content:
            for block in response.content:
                if hasattr(block, "text"):
                    output_result = self._guard.scan(block.text)
                    if output_result.blocked:
                        raise GuardViolationError(output_result)
                    if output_result.redacted_text != block.text:
                        block.text = output_result.redacted_text

        return response
