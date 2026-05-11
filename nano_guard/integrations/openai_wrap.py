from __future__ import annotations
from typing import Any, Optional
from nano_guard.guard import Guard, GuardViolationError


class GuardedOpenAIClient:
    """
    Drop-in wrapper for openai.OpenAI (and compatible clients: Groq, Mistral, Ollama).

    Usage:
        import openai
        from nano_guard import Guard
        from nano_guard.integrations.openai_wrap import GuardedOpenAIClient

        guard = Guard()
        client = GuardedOpenAIClient(openai.OpenAI(), guard)
        response = client.chat.completions.create(...)
    """

    def __init__(self, client: Any, guard: Optional[Guard] = None):
        self._client = client
        self._guard = guard or Guard()
        self.chat = _GuardedChat(client.chat, self._guard)


class _GuardedChat:
    def __init__(self, chat: Any, guard: Guard):
        self._chat = chat
        self._guard = guard
        self.completions = _GuardedCompletions(chat.completions, self._guard)


class _GuardedCompletions:
    def __init__(self, completions: Any, guard: Guard):
        self._completions = completions
        self._guard = guard

    def create(self, **kwargs) -> Any:
        # Scan input messages
        prompt_parts = []
        for msg in kwargs.get("messages", []):
            content = msg.get("content", "")
            if isinstance(content, str):
                prompt_parts.append(content)

        if prompt_parts:
            combined = "\n".join(prompt_parts)
            result = self._guard.scan(combined)
            if result.blocked:
                raise GuardViolationError(result)
            if result.redacted_text != combined and kwargs.get("messages"):
                last = kwargs["messages"][-1]
                if isinstance(last.get("content"), str):
                    last["content"] = result.redacted_text

        response = self._completions.create(**kwargs)

        # Scan output
        choices = getattr(response, "choices", [])
        for choice in choices:
            msg = getattr(choice, "message", None)
            if msg and hasattr(msg, "content") and msg.content:
                out_result = self._guard.scan(msg.content)
                if out_result.blocked:
                    raise GuardViolationError(out_result)
                if out_result.redacted_text != msg.content:
                    msg.content = out_result.redacted_text

        return response
