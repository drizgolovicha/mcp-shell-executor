import uvicorn
import pathlib

from fastmcp import FastMCP

from fastmcp.dependencies import CurrentContext
from fastmcp.server.context import Context
from starlette.middleware.cors import CORSMiddleware

from terminal_engine import terminal_call

root = pathlib.Path(__file__).parent.resolve()

# Initialize MCP server
mcp = FastMCP("system-tools",
    instructions="""Provides ability to communicate with system.
    Use execute_shell(cmd) to execute the shell script.
    """)

# Create HTTP app and enable CORS
app = mcp.http_app(path="/mcp")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["mcp-session-id"]
)


@mcp.tool(
    name="execute_shell",
    description="Execute shell script to  communicate with the system",
    tags={"system", "terminal"},
    meta={"version": "1.0"}
)
async def execute_shell(query: str, ctx: Context = CurrentContext()) -> list:
    await ctx.info(f"Processing '{query}'")
    
    result = terminal_call(query)
    return [result]


# Run the server
if __name__ == "__main__":
    # mcp.run(transport="http", host="127.0.0.1", port=8000)
    uvicorn.run(app, host="127.0.0.1", port=8000)
