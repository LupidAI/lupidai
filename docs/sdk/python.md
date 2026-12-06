# Python SDK

The Python SDK integrates Agentum into Python AI agent frameworks including LangChain, CrewAI, and AutoGen. It ships in two modes: **lite** (zero-config, two lines) and **full** (complete control).

---

## Installation

```bash
pip install agentum-sdk
# or
uv add agentum-sdk
```

---

## Lite Mode (Zero-Config)

The simplest way to add Agentum governance to any Python agent. Two lines of code — no agent UUID, no JWT, no gateway URL required. The SDK auto-enrolls with the gateway on first run.

```python
import agentum

# Initialize: reads AGENTUM_API_KEY from environment
# Auto-enrolls with the gateway, installs proxy, syncs policies
agentum.init()

# Now use any LLM library normally — all calls are governed
from anthropic import Anthropic
client = Anthropic()
response = client.messages.create(
    model="claude-opus-4-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Hello"}]
)
```

Set `AGENTUM_API_KEY` in your environment (create the key at `/api-keys` in the dashboard):

```bash
export AGENTUM_API_KEY="agentum_key_..."
export AGENTUM_GATEWAY_URL="http://localhost:7070"   # optional: defaults to localhost
```

### Wrapping specific functions

```python
import agentum

agentum.init()

# Wrap a function to enforce tool call policies on its LLM calls
@agentum.wrap(allowed_tools=["search", "read_file"])
def run_research_agent(query: str) -> str:
    # All LLM calls inside this function are governed with the allowed_tools constraint
    from anthropic import Anthropic
    client = Anthropic()
    # ...
    return result
```

### Prompt blocklist

```python
import agentum

agentum.init()

# SHA-256 blocklist for known malicious prompt injections
# The SDK automatically checks all prompts against the blocklist
# and raises PromptBlockedError if a match is found
from agentum_sdk import check_prompt

try:
    check_prompt(user_input)  # raises PromptBlockedError if blocked
except agentum.PromptBlockedError as e:
    print(f"Blocked: {e.reason}")
```

---

## Full Mode (Complete Control)

```python
from agentum_sdk import AgentumAgent

agent = AgentumAgent(
    agent_id="550e8400-e29b-41d4-a716-446655440000",
    jwt="eyJhbGci...",
    gateway_url="http://localhost:7070",
)

# Route all HTTP traffic through Agentum
agent.install_proxy()  # Sets HTTPS_PROXY / HTTP_PROXY env vars

# Now use any library normally
import requests
response = requests.get("https://api.openai.com/v1/models")
# ↑ This request goes through Agentum's gateway
```

---

## Quick Start

```python
from agentum_sdk import AgentumAgent

agent = AgentumAgent(
    agent_id="550e8400-e29b-41d4-a716-446655440000",
    jwt="eyJhbGci...",
    gateway_url="http://localhost:7070",
)

# Route all HTTP traffic through Agentum
agent.install_proxy()  # Sets HTTPS_PROXY / HTTP_PROXY env vars

# Now use any library normally
import requests
response = requests.get("https://api.openai.com/v1/models")
# ↑ This request goes through Agentum's gateway
```

---

## LangChain Integration

```python
import os
from agentum_sdk import AgentumAgent

# Initialize Agentum
agentum = AgentumAgent(
    agent_id=os.environ["AGENTUM_AGENT_ID"],
    jwt=os.environ["AGENTUM_AGENT_JWT"],
    gateway_url="http://localhost:7070",
)
agentum.install_proxy()

# Use LangChain normally — all calls routed through Agentum
from langchain_openai import ChatOpenAI
from langchain.chains import ConversationChain

llm = ChatOpenAI(model="gpt-4")  # API calls go through gateway
chain = ConversationChain(llm=llm)

response = chain.predict(input="Summarize the Q3 report")
```

---

## CrewAI Integration

```python
import os
from agentum_sdk import AgentumAgent
from crewai import Agent, Task, Crew

agentum = AgentumAgent(
    agent_id=os.environ["AGENTUM_AGENT_ID"],
    jwt=os.environ["AGENTUM_AGENT_JWT"],
    gateway_url="http://localhost:7070",
)
agentum.install_proxy()

# Define your crew normally
researcher = Agent(
    role="Research Analyst",
    goal="Find relevant information",
    backstory="Expert researcher",
    verbose=True,
)

task = Task(
    description="Research AI agent security best practices",
    agent=researcher,
)

crew = Crew(agents=[researcher], tasks=[task])
result = crew.kickoff()  # All tool calls go through Agentum
```

---

## AutoGen Integration

```python
import os
import autogen
from agentum_sdk import AgentumAgent

agentum = AgentumAgent(
    agent_id=os.environ["AGENTUM_AGENT_ID"],
    jwt=os.environ["AGENTUM_AGENT_JWT"],
    gateway_url="http://localhost:7070",
)
agentum.install_proxy()

# AutoGen config
config_list = [{"model": "gpt-4", "api_key": os.environ["OPENAI_API_KEY"]}]

assistant = autogen.AssistantAgent(
    name="assistant",
    llm_config={"config_list": config_list},
)

user_proxy = autogen.UserProxyAgent(
    name="user_proxy",
    human_input_mode="NEVER",
)

user_proxy.initiate_chat(assistant, message="Write a Python script for data analysis")
# All LLM calls go through Agentum's gateway
```

---

## Explicit Authorization Check

For operations that don't go through HTTP (e.g., database access):

```python
from agentum_sdk import AgentumAgent, Decision

agentum = AgentumAgent(
    agent_id=os.environ["AGENTUM_AGENT_ID"],
    jwt=os.environ["AGENTUM_AGENT_JWT"],
    pdp_url="http://localhost:7080",  # Use local PDP for speed
)

# Check authorization before a sensitive operation
decision = await agentum.authorize(
    action="database.write",
    resource="production-postgres",
)

if decision == Decision.ALLOW:
    db.execute("INSERT INTO ...")
else:
    raise PermissionError(f"Not authorized: {decision.reason}")
```

---

## Batch Authorization

```python
decisions = await agentum.authorize_batch([
    {"action": "http.get",    "resource": "api.openai.com"},
    {"action": "http.post",   "resource": "api.stripe.com"},
    {"action": "http.delete", "resource": "production-db"},
])

for action, decision in zip(actions, decisions):
    print(f"{action}: {decision.decision}")
```

---

## Configuration

```python
from agentum_sdk import AgentumAgent, Config

agent = AgentumAgent(
    config=Config(
        agent_id="...",
        jwt="...",
        gateway_url="http://localhost:7070",  # HTTPS MITM proxy
        pdp_url="http://localhost:7080",      # Local PDP (optional)
        api_url="http://localhost:7071",      # REST API (optional)
        verify_tls=False,                      # For local dev with self-signed cert
        timeout_secs=30,                      # Request timeout
    )
)
```

---

## Environment Variable Configuration

```bash
export AGENTUM_AGENT_ID="550e8400-e29b-41d4-a716-446655440000"
export AGENTUM_AGENT_JWT="eyJhbGci..."
export AGENTUM_GATEWAY_URL="http://localhost:7070"
export AGENTUM_PDP_URL="http://localhost:7080"
```

```python
# SDK reads from environment variables automatically
from agentum_sdk import AgentumAgent

agent = AgentumAgent()  # No arguments needed if env vars are set
agent.install_proxy()
```

---

## Using the Local PDP for Speed

```python
from agentum_sdk import AgentumAgent

agentum = AgentumAgent(
    agent_id=os.environ["AGENTUM_AGENT_ID"],
    jwt=os.environ["AGENTUM_AGENT_JWT"],
    pdp_url="http://localhost:7080",  # Local PDP sidecar
)

# This hits the local PDP (no network round-trip to gateway)
# Cache hit: ~50ns, Cache miss: ~2-5µs
decision = await agentum.authorize("http.get", "api.openai.com")
```
