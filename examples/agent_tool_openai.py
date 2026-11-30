"""The same sandboxed `run_python` tool, driven by any OpenAI-compatible API.

emberpool does not call a model; this shows it with the OpenAI SDK's Chat
Completions tool calling, which OpenAI and most self-hosted servers (Ollama,
vLLM, llama.cpp server and others) accept. Run as root on a host prepared with
`sudo emberpool setup`, with the openai package installed:

    export OPENAI_API_KEY=...            # any value for a local server
    export OPENAI_BASE_URL=...           # optional: a local or other provider endpoint
    export OPENAI_MODEL=...              # the model name that endpoint serves
    sudo -E python examples/agent_tool_openai.py "What is the 30th Fibonacci number?"
"""

import asyncio
import json
import os
import sys

from openai import AsyncOpenAI

from emberpool import SandboxPool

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
    model = os.environ.get("OPENAI_MODEL") or sys.exit("set OPENAI_MODEL to the model your endpoint serves")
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
