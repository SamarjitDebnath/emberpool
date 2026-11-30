"""The same sandboxed `run_python` tool, driven by Google's Gemini API.

emberpool does not call a model; this shows it with the google-genai SDK and
a manual function-calling loop. Run as root on a host prepared with
`sudo emberpool setup`, with the google-genai package installed:

    export GEMINI_API_KEY=...
    export GEMINI_MODEL=...              # a Gemini model that supports function calling
    sudo -E python examples/agent_tool_gemini.py "What is the 30th Fibonacci number?"
"""

import asyncio
import os
import sys

from google import genai
from google.genai import types

from emberpool import SandboxPool

RUN_PYTHON = types.FunctionDeclaration(
    name="run_python",
    description="Run Python 3 code in a fresh, network-less sandbox and return its output. Print what you want to see.",
    parameters_json_schema={
        "type": "object",
        "properties": {"code": {"type": "string", "description": "A complete Python script."}},
        "required": ["code"],
    },
)


async def run_python(pool: SandboxPool, code: str) -> str:
    r = await pool.run(code, timeout=30)
    if r.error:  # recorded by the host: "timeout" or "agent"
        return f"sandbox error: {r.error}"
    blocked = [str(e) for e in r.trace]  # host-recorded network attempts
    return f"exit {r.exit_code}\n{r.stdout}{r.stderr}" + (f"\nnetwork: {blocked}" if blocked else "")


async def main(question: str) -> None:
    model = os.environ.get("GEMINI_MODEL") or sys.exit("set GEMINI_MODEL to a Gemini model with function calling")
    client = genai.Client()  # reads GEMINI_API_KEY
    config = types.GenerateContentConfig(
        tools=[types.Tool(function_declarations=[RUN_PYTHON])],
        automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
    )
    contents: list[types.Content] = [types.Content(role="user", parts=[types.Part(text=question)])]
    async with SandboxPool(size=2) as pool:  # network="deny" by default
        for _ in range(10):  # at most 10 model turns
            resp = await client.aio.models.generate_content(model=model, contents=contents, config=config)
            if not resp.function_calls:
                print(resp.text)
                return
            contents.append(resp.candidates[0].content)  # keep the model's turn as returned
            parts = []
            for call in resp.function_calls:
                code = (call.args or {}).get("code")
                output = await run_python(pool, code) if isinstance(code, str) else "error: 'code' must be a string"
                parts.append(types.Part.from_function_response(name=call.name, response={"output": output}))
            contents.append(types.Content(role="user", parts=parts))
        print("stopped after 10 turns")


if __name__ == "__main__":
    asyncio.run(main(" ".join(sys.argv[1:]) or "What is 2**100? Check it by running code."))
