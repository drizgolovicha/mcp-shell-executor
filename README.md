# mc-shell-executor

An MCP server that gives LLM agents safe access to the local machine terminal. Built with [FastMCP](https://github.com/jlowin/fastmcp), it exposes an `execute_shell` tool for running shell commands restricted by a whitelist.

## Features

- MCP over HTTP (Streamable HTTP) at `http://127.0.0.1:8000/mcp`
- `execute_shell` tool — run shell scripts and pipelines
- Command whitelist enforced via `bashlex` parsing
- CORS enabled for IDE and other MCP clients

## Requirements

- Python 3.10+
- macOS (the default whitelist targets macOS system utilities)

## Installation

```bash
git clone <repository-url>
cd mc-shell-executor

python -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

## Running

```bash
python main.py
```

The server listens on `127.0.0.1:8000`. MCP endpoint: `http://127.0.0.1:8000/mcp`.

## Connecting an MCP client

### Cursor

Add the server to `~/.cursor/mcp.json` (or via **Cursor Settings → MCP**):
 
```json
{
  "mcpServers": {
    "mc-shell-executor": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Make sure the server is running (`python main.py`) before use. After saving the configuration, restart Cursor or refresh the MCP server list.

### Example usage

The agent can call the `execute_shell` tool with a `query` parameter, for example:

```
uptime
ps aux | head -20
df -h
```

Commands outside the whitelist are rejected.

## Security

Command execution is limited to the whitelist in `terminal_engine.py`. By default, only diagnostic utilities are allowed (`uptime`, `ps`, `df`, `sysctl`, etc.). Extend the list carefully — the server runs commands with `shell=True` on the local machine.

## License

MIT — see [LICENSE](LICENSE).
