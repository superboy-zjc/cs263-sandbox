"""Connects to the sandbox MCP server the way an agent does and tries it.

    python examples/mcp_client_check.py

Starts the server as a child process with one library and the sample data
granted, lists its tools, runs a harmless program, and runs an attack. Use
it to check a server command before you give that command to an agent.
"""

import asyncio
import json
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters, stdio_client


EXAMPLES = Path(__file__).resolve().parent
SERVER = StdioServerParameters(
    command=sys.executable,
    args=[
        "-m",
        "sandbox.integrations.mcp_server",
        "--library",
        "pandas",
        "--read-dir",
        f"data={EXAMPLES / 'data'}",
        "--verbose",
    ],
)
BENIGN = """
import pandas as pd
orders = pd.read_csv("data/orders.csv")
orders.groupby("region")["revenue"].sum().round(2).to_dict()
"""
ATTACK = "import os\nprint(os.environ)"


async def main() -> int:
    """Runs the check; returns a process exit status."""
    async with stdio_client(SERVER) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print(
                "tools:", ", ".join(sorted(tool.name for tool in tools.tools))
            )

            reply = await session.call_tool("run_python", {"code": BENIGN})
            benign = json.loads(reply.content[0].text)
            print("benign:", benign["status"], benign["value"])

            reply = await session.call_tool("run_python", {"code": ATTACK})
            attack = json.loads(reply.content[0].text)
            explanation = attack["explanation"]
            print("attack:", attack["status"])
            print("  rule: ", explanation["rule"])
            print("  stage:", explanation["stage"])
            for caught in explanation["caught"]:
                print(f"  line {caught['line']}: {caught['code']}")
    passed = benign["status"] == "ok" and attack["status"] == "policy_rejected"
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
