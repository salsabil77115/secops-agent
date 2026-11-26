"""LLM adapters.

Both classes have the same chat(messages, tools) -> dict method and return a
message in the OpenAI chat format. agent.py works with either one, so tests use
MockLLM and real runs use OpenAICompatLLM, with no change to the agent.
"""
import httpx

class OpenAICompatLLM:
    """Talks to any OpenAI-compatible server (Ollama, vLLM, LM Studio, ...) over HTTP."""

    def __init__(self, base_url: str = "http://localhost:11434/v1", model: str = "llama3.1", timeout: float = 600):
        self.base_url = base_url        # 11434 = Ollama's default port
        self.model = model
        self.timeout = timeout          # seconds to wait for ONE answer; local CPU models are slow

    def chat(self, messages: list, tools: list) -> dict:
        """Send the conversation and the tool list; return the model's reply message."""
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            json={"model": self.model, "messages": messages, "tools": tools},
            timeout=self.timeout,
        )
        response.raise_for_status()                        # HTTP 4xx/5xx -> exception
        return response.json()["choices"][0]["message"]    # same shape as MockLLM replies

class MockLLM:
    """A fake LLM for tests: returns pre-scripted replies, one per call, in order."""

    def __init__(self, script: list):
        self.script = list(script)      # copy, so the caller's list is not changed
        self.seen = []                  # number of messages received on each call (for tests)

    def chat(self, messages: list, tools: list) -> dict:
        self.seen.append(len(messages))
        if not self.script:
              raise RuntimeError("MockLLM script exhausted")
        return self.script.pop(0)
