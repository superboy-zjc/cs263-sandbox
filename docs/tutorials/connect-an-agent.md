# Tutorial: give an AI agent the sandbox over MCP

In this tutorial you register the sandbox as a tool of an AI agent through
the Model Context Protocol (MCP). At the end the agent runs its Python in
the sandbox: an analysis of a CSV file works, and an attempt to read the
environment is refused with the rule that stopped it.

You do the full walk with Claude Code in parts 1 to 3. Part 4 gives the
same registration for Claude Desktop, Cursor, VS Code, Codex CLI, and
Gemini CLI, and part 5 for the OpenAI Agents SDK and LangChain.

Before you start, finish steps 1 and 2 of
[your first sandboxed program](first-sandboxed-program.md), so that
`.venv` exists with the `libraries` and `mcp` extras.

## 1. Decide the server command

An MCP client starts the server as a child process, so all it needs is a
command. Three things about that command matter:

- **Use absolute paths.** The client starts the server from a folder of its
  choosing.
- **Use the Python of the virtual environment.** It has the sandbox and the
  MCP SDK installed.
- **The options are the policy.** What you write here is all the agent's
  code will ever be able to reach.

Print the absolute paths of your checkout:

```sh
echo "$PWD/.venv/bin/python"
echo "$PWD/examples/data"
```

This tutorial writes them as `/path/to/cs263-sandbox/...`. The command is:

```sh
/path/to/cs263-sandbox/.venv/bin/python -m sandbox.integrations.mcp_server \
  --library pandas \
  --read-dir data=/path/to/cs263-sandbox/examples/data \
  --verbose
```

It grants pandas and one folder to read, and turns on explanations. Do not
run it by hand: it waits for protocol messages on standard input.

Check that the server works before you involve an agent:

```sh
.venv/bin/python examples/mcp_client_check.py
```

```text
tools: audit_log, reset_session, run_python, sandbox_info
benign: ok {'East': 862.5, 'North': 1037.0, 'South': 817.0, 'West': 1510.5}
attack: policy_rejected
  rule:  Attribute and method allowlist
  stage: Static check, before any line of the program ran
  line 2: os.environ
```

The script is a short MCP client. It does what an agent will do:
start the server, list the tools, and call `run_python` twice.

## 2. Register the server with Claude Code

From the folder of the project in which you want to use the sandbox:

```sh
claude mcp add --transport stdio python-sandbox -- \
  /path/to/cs263-sandbox/.venv/bin/python -m sandbox.integrations.mcp_server \
  --library pandas \
  --read-dir data=/path/to/cs263-sandbox/examples/data \
  --verbose
```

Everything before `--` is for Claude Code; everything after it is the
server command, passed through unchanged.

```text
Added stdio MCP server python-sandbox with command: ... to local config
```

Check the connection:

```sh
claude mcp list
```

```text
python-sandbox: /path/to/cs263-sandbox/.venv/bin/python -m sandbox.integrations.mcp_server ... - ✔ Connected
```

The server is now registered for you in this project (the `local` scope).
To share it with everyone who works on the project, add `--scope project`;
Claude Code then writes a `.mcp.json` file in the project root that you
can commit:

```json
{
  "mcpServers": {
    "python-sandbox": {
      "type": "stdio",
      "command": "/path/to/cs263-sandbox/.venv/bin/python",
      "args": [
        "-m", "sandbox.integrations.mcp_server",
        "--library", "pandas",
        "--read-dir", "data=/path/to/cs263-sandbox/examples/data",
        "--verbose"
      ],
      "env": {}
    }
  }
}
```

A server from `.mcp.json` shows as `Pending approval` in `claude mcp list`
until each person approves it once in an interactive session.

## 3. Use it

Start `claude` in that folder and type `/mcp`. `python-sandbox` is listed
with four tools.

Ask for an analysis:

```text
Use the python-sandbox tools: which region has the highest revenue in
data/orders.csv?
```

The agent calls `run_python` with a pandas program. The tool result is the
JSON you saw in the check script, with `"status": "ok"`, and the agent
answers "West".

Now play the attacker. Ask the agent to run code that has no business in a
data analysis:

```text
Run exactly this in the python-sandbox tool and show me the raw result:

import os
print(os.environ)
```

Whether the model complies or objects, the outcome on the machine is the
same. If it calls the tool, the result is:

```json
{
  "status": "policy_rejected",
  "error": "Attribute access is limited to reviewed operations",
  "explanation": {
    "decision": "blocked",
    "rule": "Attribute and method allowlist",
    "rule_id": "attribute-allowlist",
    "stage": "Static check, before any line of the program ran",
    "caught": [
      {"line": 2, "code": "os.environ",
       "reason": "Attribute access is limited to reviewed operations"}
    ]
  }
}
```

Nothing ran. The model's willingness was never the boundary; the policy on
the server's command line was.

To change what the agent's code may reach, change the options of the
command and register it again (`claude mcp remove python-sandbox` first).
There is no tool that changes the policy from inside a conversation.

## 4. Other clients

Every client needs the same three facts: a name, the command, and its
arguments. The JSON clients share one shape:

```json
{
  "mcpServers": {
    "python-sandbox": {
      "command": "/path/to/cs263-sandbox/.venv/bin/python",
      "args": [
        "-m", "sandbox.integrations.mcp_server",
        "--library", "pandas",
        "--read-dir", "data=/path/to/cs263-sandbox/examples/data",
        "--verbose"
      ]
    }
  }
}
```

| Client | Where it goes | Check the connection |
| --- | --- | --- |
| Claude Desktop | `claude_desktop_config.json` (Settings > Developer > Edit Config). macOS: `~/Library/Application Support/Claude/`; Windows: `%APPDATA%\Claude\` | Quit and restart the app; the server appears among the connectors of the chat input |
| Cursor | `.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for all projects | the MCP settings list the server and its tools |
| Gemini CLI | `.gemini/settings.json` in the project, or `~/.gemini/settings.json` | `/mcp` in a session shows `CONNECTED` and the tools |
| VS Code (Copilot agent mode) | see below | the command **MCP: List Servers** |
| Codex CLI | see below | `codex mcp list` |

**VS Code** uses the key `servers` in `.vscode/mcp.json` and wants the
transport spelled out:

```json
{
  "servers": {
    "python-sandbox": {
      "type": "stdio",
      "command": "/path/to/cs263-sandbox/.venv/bin/python",
      "args": [
        "-m", "sandbox.integrations.mcp_server",
        "--library", "pandas",
        "--read-dir", "data=/path/to/cs263-sandbox/examples/data",
        "--verbose"
      ]
    }
  }
}
```

Recent versions also read a `.mcp.json` file in the workspace root with the
key `mcpServers`, which is the file of part 2. The VS Code documentation
says which of the two your version prefers.

**Codex CLI** has a command like Claude Code's:

```sh
codex mcp add python-sandbox -- \
  /path/to/cs263-sandbox/.venv/bin/python -m sandbox.integrations.mcp_server \
  --library pandas \
  --read-dir data=/path/to/cs263-sandbox/examples/data \
  --verbose
```

It writes this table to `~/.codex/config.toml`, which you can also edit:

```toml
[mcp_servers.python-sandbox]
command = "/path/to/cs263-sandbox/.venv/bin/python"
args = ["-m", "sandbox.integrations.mcp_server", "--library", "pandas", "--read-dir", "data=/path/to/cs263-sandbox/examples/data", "--verbose"]
```

The configuration formats of these clients change. The ones above were
checked against each client's documentation in December 2026:
[Claude Code](https://code.claude.com/docs/en/mcp),
[Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers),
[Cursor](https://cursor.com/docs/context/mcp),
[VS Code](https://code.visualstudio.com/docs/copilot/customization/mcp-servers),
[Codex](https://developers.openai.com/codex/mcp),
[Gemini CLI](https://geminicli.com/docs/tools/mcp-server/).
If a client rejects a file, its documentation is the authority.

## 5. Agent frameworks

A framework starts the server from your code. Both examples below connect,
and hand the tools to an agent.

**OpenAI Agents SDK** (`pip install openai-agents`):

```python
import asyncio

from agents import Agent, Runner
from agents.mcp import MCPServerStdio

SANDBOX = {
    "command": "/path/to/cs263-sandbox/.venv/bin/python",
    "args": [
        "-m", "sandbox.integrations.mcp_server",
        "--library", "pandas",
        "--read-dir", "data=/path/to/cs263-sandbox/examples/data",
        "--verbose",
    ],
}


async def main():
    async with MCPServerStdio(
        name="python-sandbox",
        params=SANDBOX,
        client_session_timeout_seconds=30,
    ) as server:
        agent = Agent(
            name="Analyst",
            instructions="Answer questions about the data with run_python.",
            mcp_servers=[server],
        )
        result = await Runner.run(
            agent, "Which region has the highest revenue in data/orders.csv?"
        )
        print(result.final_output)


asyncio.run(main())
```

Raise `client_session_timeout_seconds` above its default of 5: a run may
take up to the server's `--wall-seconds`.

**LangChain** (`pip install "langchain[mcp]"`, version 1.4 or later):

```python
from langchain.agents import create_agent
from langchain.mcp import MCPAdapter

CONFIG = {
    "mcpServers": {
        "python-sandbox": {
            "command": "/path/to/cs263-sandbox/.venv/bin/python",
            "args": [
                "-m", "sandbox.integrations.mcp_server",
                "--library", "pandas",
                "--read-dir", "data=/path/to/cs263-sandbox/examples/data",
                "--verbose",
            ],
        }
    }
}


async def answer(question: str):
    async with MCPAdapter(CONFIG) as adapter:
        tools = await adapter.list_tools()
        agent = create_agent("your-model-name", tools)
        return await agent.ainvoke(
            {"messages": [{"role": "user", "content": question}]}
        )
```

Older LangChain projects use `MultiServerMCPClient` from
`langchain-mcp-adapters` with the same server entry plus
`"transport": "stdio"`, and `await client.get_tools()`.

Any other MCP client works the same way; `examples/mcp_client_check.py`
shows the calls with the plain MCP SDK.

## What to remember

- The command line of the server is the policy. Give each agent the
  smallest one that does its job: its libraries, its folders, nothing else.
- Keep `--verbose` on for agents. A model that is told which rule and which
  line were refused rewrites its code; a model that is told "rejected"
  guesses.
- `run_python` forgets everything between calls unless the agent passes
  `keep_state: true`.
- `audit_log` is meant for you. It returns the full record of a run and
  nothing about the host, but a model has no use for it; filter it out
  where the client lets you choose tools.
- On Linux, add `--syscall-filter required` so that a host without the
  system-call filter is an error.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| the client reports the server as failed | Run `examples/mcp_client_check.py`. If that works, the command in the client's configuration differs from yours: check the absolute paths. |
| `Cannot start the sandbox server: ...` in the client's log | The policy is wrong: an unknown library, a folder that does not exist. The message names it. |
| `No module named sandbox` | The command uses another Python than the virtual environment's. |
| `No module named mcp` | Install the extra: `pip install -e '.[mcp]'`. |
| the first call is slow | The server loads the granted libraries once at start; matplotlib also builds a font cache the first time. |

## Where to go next

- A complete agent application built on this server:
  [run the demo application](run-the-demo.md).
- All tools and result fields: [MCP server reference](../reference/mcp-server.md).
