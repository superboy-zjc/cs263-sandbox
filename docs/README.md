# Documentation

The documentation follows the [Diátaxis](https://diataxis.fr/) framework.
Pick the kind of page by what you need right now.

| You want to | Read | Kind |
| --- | --- | --- |
| learn the sandbox by using it | Tutorials | lessons, done step by step |
| get one task done | How-to guides | recipes for someone who knows the basics |
| look up an option, a field, or a rule | Reference | facts, kept complete and dry |
| understand why it works this way | Explanation | background and design |

## Tutorials

Each tutorial starts from a fresh checkout and ends with something that
works. Do them in this order the first time.

1. [Your first sandboxed program](tutorials/first-sandboxed-program.md):
   build the sandbox, run harmless programs, grant a library and a folder,
   and watch attacks being refused.
2. [Give an AI agent the sandbox over MCP](tutorials/connect-an-agent.md):
   register the MCP server with Claude Code, Claude Desktop, Cursor, VS Code,
   Codex CLI, Gemini CLI, the OpenAI Agents SDK, and LangChain.
3. [Run the demo application](tutorials/run-the-demo.md): a data-analysis
   chatbot driven by a real model, whose code runs in the sandbox. A
   malicious user's prompt injection gets the model to run hostile code, and
   the sandbox stops it.
4. [Run the benchmarks](tutorials/run-the-benchmarks.md): reproduce the
   security results on your machine, then the usability and performance
   results.

## How-to guides

- [Build and install the sandbox](how-to/build-the-sandbox.md)
- [Configure a policy](how-to/configure-a-policy.md)
- [Run programs in the sandbox](how-to/run-programs.md)
- [Reproduce every number of the evaluation](evaluation.md)

## Reference

- [Command line and policy options](reference/command-line.md)
- [MCP server: tools, results, and audit record](reference/mcp-server.md)
- [Results, statuses, and rules](reference/results-and-rules.md)
- [Example programs, benign and adversarial](../examples/README.md)
- [Execution policy](policy.md): the supported language, the reviewed
  builtins and modules, grants, library profiles, and limits, in detail.
- [Evidence files](../evidence/README.md)

## Explanation

- [How the sandbox decides](explanation/how-the-sandbox-decides.md): the
  layers a program passes through and what each one is for.
- [Threat model](threat-model.md): attacker capabilities, security
  objectives, trust boundaries, assumptions, and limitations.
- [Project storyline](storyline.md): the motivation, the findings, and the
  open challenges.
- [Executing generated Python for questions about financial
  reports](financial-report-qa.md): what the usability replay showed.
