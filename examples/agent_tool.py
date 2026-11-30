"""A Claude agent that runs its own Python code in emberpool sandboxes.

Each tool call gets a fresh Firecracker microVM with no network, and the
host-recorded trace comes back with the output. Run as root on a host prepared
with `sudo emberpool setup`, with the anthropic package installed and an
ANTHROPIC_API_KEY (or an `ant auth login` profile):

    sudo -E python examples/agent_tool.py "What is the 30th Fibonacci number?"

ANTHROPIC_MODEL picks another Claude model (default claude-opus-5-5).
"""

import asyncio
import os
import sys

from anthropic import AsyncAnthropic, beta_async_tool

from emberpool import SandboxPool

pool: SandboxPool  # set in main(); one warm pool for the whole conversation


@beta_async_tool
async def run_python(code: str) -> str:
    """Run Python 3 code in a fresh, network-less sandbox and return its output.

    Args:
        code: A complete Python script. Print anything you want to see.
    """
    r = await pool.run(code, timeout=30)
    if r.error:  # recorded by the host: "timeout" or "agent"
        return f"sandbox error: {r.error}"
    blocked = [str(e) for e in r.trace]  # host-recorded network attempts
    return f"exit {r.exit_code}\n{r.stdout}{r.stderr}" + (f"\nnetwork: {blocked}" if blocked else "")


async def main(question: str) -> None:
    global pool
    client = AsyncAnthropic()
    async with SandboxPool(size=2) as pool:  # network="deny" by default
        runner = client.beta.messages.tool_runner(
            model=os.environ.get("ANTHROPIC_MODEL", "claude-opus-5-5"),
            max_tokens=16000,
            max_iterations=10,
            # If the model declines, the API retries on a fallback model in the same call.
            # Drop these two lines for a model that does not support server-side fallbacks.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            tools=[run_python],
            messages=[{"role": "user", "content": question}],
        )
        async for message in runner:
            if message.stop_reason == "refusal":
                print("The model declined this request.")
            for block in message.content:
                if block.type == "text":
                    print(block.text)


if __name__ == "__main__":
    asyncio.run(main(" ".join(sys.argv[1:]) or "What is 2**100? Check it by running code."))
