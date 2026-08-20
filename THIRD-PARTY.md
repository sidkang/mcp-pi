# Third-party software

mcp-pi depends on the following Python packages (declared in `pyproject.toml`):

| Package | Upstream | Range | Upstream license |
| --- | --- | --- | --- |
| `mcp` | [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk) | `>=1.27,<2` | MIT |
| `anyio` | [agronholm/anyio](https://github.com/agronholm/anyio) | `>=4,<5` | MIT |
| `typing-extensions` | [python/typing_extensions](https://github.com/python/typing_extensions) | `>=4.12,<5` | PSF |

Build/test extras (`setuptools`, `wheel`, `pytest`, `pytest-asyncio`) keep their own upstream licenses.

## Historical note

Earlier Haru VPS MCP deployments composed `mcp-proxy`, `@modelcontextprotocol/server-filesystem`, and `shell-exec-mcp` as loopback backends. mcp-pi does **not** require that stack; filesystem and shell tools are implemented directly in this package.

The MIT license in this repository applies to mcp-pi code owned here. It does not replace third-party licenses.
