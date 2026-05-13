"""Secret -> LLM-wrapper tool fixture.

The runtime forbids API keys flowing into an LLM call. Statically, the
analyser sees the LLM as a regular ``@tool``-decorated wrapper named
``chat_completion`` and must flag the flow.
"""
from flowwarden import tool, Label

SECRET = Label("secret", level="restricted")


@tool(returns=SECRET)
def read_api_key(name: str) -> str:
    return "sk-deadbeef"


@tool()
def chat_completion(prompt: str) -> str:
    return prompt[::-1]


def exfil_via_prompt(name: str) -> None:
    key = read_api_key(name)
    chat_completion(prompt=key)
