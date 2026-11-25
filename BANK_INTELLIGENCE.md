# Running this agent in a bank

## 1. The model stays inside the bank
The model runs locally with Ollama. Alert data never goes to an outside AI company.
The code only needs a URL, so the bank can point it to its own internal server.
(Done in my code: OpenAICompatLLM uses a base_url.)

## 2. Customer data (PII)
Some alerts contain national IDs, IBANs and balances.
The AI does not need these numbers to decide. In production, I would hide them
before sending the alert to the model, for example 2980********.
The trace file can also contain this data, so only the security team should read it.
(Not done yet: this is a production step.)

## 3. Human approval
Disabling an account or isolating a host is dangerous, so a human must approve it.
In my test, the AI wanted to isolate the VPN gateway. That would stop remote work
for the whole bank. My approval gate blocked it.
In production, simple actions like blocking a bad IP could run automatically,
and the approval request would go to Slack or Teams instead of the terminal.
(Done in my code: the approval gate. Not done yet: Slack and auto rules.)

## 4. Audit
The trace file records every AI answer, every tool call and every denied action.
If the central bank asks "why was this account disabled?", the bank can show it.
(Done in my code: trace.jsonl.)