"""Agentum SDK-Lite + OpenAI — 10-line governed agent."""

import agentum_sdk

# Initialize governance — all outbound HTTP calls are now proxied through Agentum.
agentum_sdk.init(
    gateway="http://localhost:7071",
    api_key="your-operator-key",
    name="openai-research-bot",
    purpose="Literature review assistant",
)

# OpenAI calls are automatically governed via HTTPS_PROXY env var.
from openai import OpenAI

client = OpenAI()  # Respects HTTPS_PROXY set by agentum_sdk.init()
response = client.chat.completions.create(
    model="gpt-4",
    messages=[{"role": "user", "content": "Summarize recent advances in AI safety."}],
)
print(response.choices[0].message.content)
