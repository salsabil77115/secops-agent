import httpx

class OpenAICompatLLM:
    def __init__(self, base_url: str = "http://localhost:11434/v1", model: str = "llama3.1", timeout: float = 300):
        self.base_url = base_url        # 11434 = Ollama's default port
        self.model = model
        self.timeout = timeout

    def chat(self, messages: list, tools: list) -> dict:
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            json={"model": self.model, "messages": messages, "tools": tools},
            timeout=self.timeout,
        )
        response.raise_for_status()                        
        return response.json()["choices"][0]["message"]    
    
class MockLLM:
    def __init__(self, script: list):
        self.script = list(script)    
        self.seen = []               

    def chat(self, messages: list, tools: list) -> dict:
        self.seen.append(len(messages))
        if not self.script:                           
              raise RuntimeError("MockLLM script exhausted")
        return self.script.pop(0)                

        