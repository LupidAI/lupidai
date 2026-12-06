"""Agentum SDK-Lite + LangChain — governed agent chain."""

import agentum_sdk

# One-line governance initialization.
agentum_sdk.init(
    gateway="http://localhost:7071",
    api_key="your-operator-key",
    name="langchain-qa-bot",
    purpose="Question answering over internal docs",
)

# LangChain uses httpx internally — governed via monkeypatch.
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate

llm = ChatOpenAI(model="gpt-4")
prompt = ChatPromptTemplate.from_messages([
    ("system", "You are a helpful research assistant."),
    ("user", "{question}"),
])
chain = prompt | llm

result = chain.invoke({"question": "What are the key principles of AI alignment?"})
print(result.content)
