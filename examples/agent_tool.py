"""Give any LLM agent a sandboxed `run_python` tool backed by emberpool.

emberpool runs code; it does not call a model. This example talks to the
model through the OpenAI-compatible Chat Completions API, which most
providers and local servers offer, so one file covers many models. Pick one
by setting three environment variables (the OpenAI SDK reads the first two):

  Provider          OPENAI_BASE_URL                                            OPENAI_API_KEY    OPENAI_MODEL
  OpenAI            (leave unset)                                              your OpenAI key   an OpenAI model
  Google Gemini     https://generativelanguage.googleapis.com/v1beta/openai/  your Gemini key   a Gemini model
  Anthropic Claude  https://api.anthropic.com/v1/                              your Claude key   a Claude model
  Ollama (local)    http://localhost:11434/v1/                                 any value         a local model with tool support

Claude's OpenAI-compatible endpoint is meant mainly for testing and comparing
models, and does not enforce tool schemas; use Anthropic's own SDK in
production. Any other OpenAI-compatible server works the same way.

Run as root on a host prepared with `sudo emberpool setup`, with the openai
package installed:

    sudo -E python examples/agent_tool.py "What is the 30th Fibonacci number?"
"""

import asyncio
import json
import os
import sys

from openai import AsyncOpenAI

from emberpool import SandboxPool

# The part to reuse in any agent framework: a tool schema and its handler.
TOOLS = [{
    "type": "function",
    "function": {
        "name": "run_python",
        "description": "Run Python 3 code in a fresh, network-less sandbox and return its output. Print what you want to see.",
        "parameters": {
            "type": "object",
            "properties": {"code": {"type": "string", "description": "A complete Python script."}},
            "required": ["code"],
            "additionalProperties": False,
        },
    },
}]


async def run_python(pool: SandboxPool, code: str) -> str:
    r = await pool.run(code, timeout=30)
    if r.error:  # recorded by the host: "timeout" or "agent"
        return f"sandbox error: {r.error}"
    blocked = [str(e) for e in r.trace]  # host-recorded network attempts
    return f"exit {r.exit_code}\n{r.stdout}{r.stderr}" + (f"\nnetwork: {blocked}" if blocked else "")


async def main(question: str) -> None:
    model = os.environ.get("OPENAI_MODEL") or sys.exit("set OPENAI_MODEL (see the table at the top of this file)")
    client = AsyncOpenAI()  # reads OPENAI_API_KEY and, if set, OPENAI_BASE_URL
    messages: list[dict] = [{"role": "user", "content": question}]
    async with SandboxPool(size=2) as pool:  # network="deny" by default
        for _ in range(10):  # at most 10 model turns
            reply = (await client.chat.completions.create(model=model, messages=messages, tools=TOOLS)).choices[0].message
            if not reply.tool_calls:
                print(reply.content)
                return
            messages.append({"role": "assistant", "content": reply.content,
                             "tool_calls": [c.model_dump() for c in reply.tool_calls]})
            for call in reply.tool_calls:
                try:
                    output = await run_python(pool, json.loads(call.function.arguments)["code"])
                except (json.JSONDecodeError, KeyError, TypeError):
                    output = "error: the tool needs a JSON object with a string 'code'"
                messages.append({"role": "tool", "tool_call_id": call.id, "content": output})
        print("stopped after 10 turns")


if __name__ == "__main__":
    asyncio.run(main(" ".join(sys.argv[1:]) or "What is 2**100? Check it by running code."))
