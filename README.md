# Ghidra MCP Server

A [Ghidra](https://ghidra-sre.org/) headless server exposed via the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/), designed for binary analysis and malware reverse engineering with AI assistants. Runs locally or in Docker.

## Features

- **32 MCP tools** for binary analysis: decompilation, function listing, string search, cross-references, byte pattern search, malware-focused analysis, advanced RE tools (CFG, call graphs, instruction search), and emulation
- **3 emulation tools** — emulate functions with automatic calling convention handling, single-step through code, read registers and memory
- **5 MCP resources** for browsing binary metadata, functions, strings, and imports (one static list plus four `{name}`-templated)
- **3 MCP prompts** — ready-made triage, function-explanation, and network-IOC workflows
- **Multi-binary support** — analyze multiple binaries simultaneously in a single Ghidra project
- **Malware analysis tools** — entropy analysis (packing detection), suspicious API categorization, section anomaly detection
- **Code Mode** — token-saving operating mode that exposes only 2 tools (`search` + `execute`) instead of all 32, for LLM-efficient usage
- **Ghidra Server** — connect to a shared Ghidra server for collaborative reverse engineering with checkout/checkin workflow
- **Streamable HTTP transport** — run as an HTTP server with `--transport streamable-http` for network-accessible deployments (SSE remains available but is deprecated by the MCP specification)
- **Docker or local** — runs in an isolated container or directly on your machine via stdio transport
- **PyGhidra 3.0** — direct Ghidra Java API access via in-process JVM (no Ghidra scripts needed)

## Quick Start

### Docker (recommended)

```bash
# Build the image
docker compose build

# Run in full mode (all 32 tools)
docker compose run --rm -i ghidra-mcp

# Run in code mode (2 tools: search + execute, saves tokens)
docker compose run --rm -i ghidra-mcp --mode code
```

See [Client Configuration](#client-configuration) for setup with Claude Desktop, Claude Code, OpenCode, and Continue.dev.

#### HTTP transport (opt-in)

The default service speaks stdio. To serve Streamable HTTP instead, use the `http` compose profile:

```bash
# Start the HTTP server (published on 127.0.0.1:8080 of the host)
docker compose --profile http up ghidra-mcp-http

# Stop it
docker compose --profile http down
```

The MCP endpoint is then `http://127.0.0.1:8080/mcp`.

Without `--profile http` nothing changes: `docker compose up` and
`docker compose run --rm -i ghidra-mcp` keep using stdio with no published ports.

A few things about this setup are deliberate:

- **The container binds `0.0.0.0`.** A published port can only reach a process listening on
  the container's external interface, so `ghidra-mcp-http` runs with
  `--host 0.0.0.0 --allow-remote`. That is required for a containerised HTTP server, not a
  misconfiguration — the guard described under [Security](#security) exists to stop
  *accidental* network exposure, and here the exposure is bounded by the port publishing
  instead.
- **The port is published to loopback only.** `127.0.0.1:8080:8080` in `docker-compose.yml`
  means only the Docker host can connect, which is what keeps the container's wildcard bind
  from being world-reachable. If you change it to `8080:8080` or `0.0.0.0:8080:8080`, the
  server (unauthenticated unless you set `GHIDRA_MCP_TOKEN`) becomes reachable by anyone who
  can route to the host — including `import_binary`, which reads any path the container can
  see. Put an authenticating reverse proxy in front before doing that; see
  [Security](#security).
- **Set `GHIDRA_MCP_TOKEN` for this profile.** The `ghidra-mcp-http` service inherits it from
  your shell, so exporting it before `docker compose --profile http up` is enough; clients
  then send `Authorization: Bearer $GHIDRA_MCP_TOKEN`. Without a token, the loopback port
  publishing is the only barrier left.
- **Host/Origin validation is restored explicitly.** Binding `0.0.0.0` would otherwise turn
  off the checks the SDK enables automatically for a loopback bind, so the service passes
  `--allowed-host 127.0.0.1:8080 --allowed-host localhost:8080`. If you reach the container
  under a different name, add a matching entry — an unlisted `Host` gets `421`.
- **The two services keep separate Ghidra projects.** A Ghidra project is single-writer, and
  `docker compose --profile http up` starts the stdio service too, so sharing one project
  would put two JVMs on the same project files and invite lock contention or corruption. The
  HTTP service therefore gets its own `ghidra-projects-http` volume and its own
  `--project-name mcp_project_http`. **Expect this consequence:** a binary imported over HTTP
  does not appear in `list_binaries` on the stdio service, and vice versa — they are two
  independent projects, not two views of one. The default stdio service still uses the
  original `ghidra-projects` volume, so existing analysis state is where it always was.

Mode flags still work; append them to the service command in `docker-compose.yml`, or override
it on the command line. An override replaces the whole command, so repeat the flags you still
want — dropping `--allowed-host` silently turns Host/Origin validation back off:

```bash
docker compose --profile http run --rm --service-ports ghidra-mcp-http \
  --transport streamable-http --host 0.0.0.0 --port 8080 --allow-remote \
  --allowed-host 127.0.0.1:8080 --allowed-host localhost:8080 \
  --project-name mcp_project_http --mode code
```

#### Apple Silicon

The Docker image builds natively on arm64. Since Ghidra releases don't include pre-built `linux_arm_64` decompiler binaries, the Dockerfile automatically builds the decompiler from source during `docker compose build` (adds ~2 min to build time, requires no extra configuration). If you encounter issues, you can force x86_64 emulation by uncommenting `platform: linux/amd64` in `docker-compose.yml` (slower due to Rosetta/QEMU).

### Local (no Docker)

#### Prerequisites

- **Python 3.11+** — [python.org/downloads](https://www.python.org/downloads/). On Windows, check "Add Python to PATH" during installation.
- **Java 21+** (e.g., OpenJDK 21) — `JAVA_HOME` must be set and `java` must be on your PATH.
  - **Linux/macOS:** `export JAVA_HOME=/path/to/jdk-21` (add to `~/.bashrc` or `~/.zshrc`)
  - **Windows:** Set `JAVA_HOME` via System Properties > Environment Variables (e.g., `C:\Program Files\Eclipse Adoptium\jdk-21`)
- **[Ghidra 12.0.4](https://github.com/NationalSecurityAgency/ghidra/releases)** — download and extract (no installer needed).
- **`GHIDRA_INSTALL_DIR`** environment variable pointing to your Ghidra installation.
  - **Linux/macOS:** `export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC` (add to `~/.bashrc` or `~/.zshrc`)
  - **Windows:** Set via System Properties > Environment Variables, or `set GHIDRA_INSTALL_DIR=C:\ghidra\ghidra_12.0.4_PUBLIC` in Command Prompt

#### Installation

**Quick install** (checks prerequisites, creates venv, installs):

```bash
# Linux/macOS
./scripts/install.sh

# Windows (PowerShell)
.\scripts\install.ps1
```

**Manual install:**

```bash
python -m venv venv

# Linux/macOS:
source venv/bin/activate

# Windows (Command Prompt):
venv\Scripts\activate

# Windows (PowerShell):
venv\Scripts\Activate.ps1

pip install -e .
```

#### Usage

```bash
# Activate the virtual environment first (see Installation for Windows commands)
source venv/bin/activate

# Full mode (default) — all 32 tools
ghidra-mcp

# Code mode — 2 meta-tools (search + execute)
ghidra-mcp --mode code

# Custom project directory and name
ghidra-mcp --project-dir ~/my-projects --project-name my_project
# Windows: ghidra-mcp --project-dir C:\Users\you\my-projects --project-name my_project

# Streamable HTTP transport (HTTP server on localhost:8080)
ghidra-mcp --transport streamable-http

# Custom port
ghidra-mcp --transport streamable-http --port 3000

# Binding a non-loopback host requires --allow-remote; see Security below
ghidra-mcp --transport streamable-http --host 0.0.0.0 --port 3000 --allow-remote
```

See [Client Configuration](#client-configuration) for setup with Claude Desktop, Claude Code, OpenCode, and Continue.dev.

## Client Configuration

> All examples show **full mode**. For **code mode**, append `--mode code` (Docker: add `"--mode", "code"` to the args array; Local: add `"--mode", "code"` to args or the command).

### Claude Desktop

Config file: `claude_desktop_config.json`

**Docker:**

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "docker",
      "args": ["compose", "-f", "/path/to/docker-compose.yml", "run", "--rm", "-i", "ghidra-mcp"]
    }
  }
}
```

**Local:**

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "/path/to/venv/bin/ghidra-mcp",
      "env": {
        "GHIDRA_INSTALL_DIR": "/path/to/ghidra_12.0.4_PUBLIC"
      }
    }
  }
}
```

> **Note:** Use the full path to `ghidra-mcp` inside your virtual environment. If `GHIDRA_INSTALL_DIR` is already set in your shell profile, you can omit the `env` block. **Windows:** Use `C:\path\to\venv\Scripts\ghidra-mcp.exe` as the command and Windows-style paths for `GHIDRA_INSTALL_DIR`.

### Claude Code

**Docker — via CLI:**

```bash
claude mcp add ghidra -- docker compose -f /path/to/docker-compose.yml run --rm -i ghidra-mcp
```

**Docker — via project config** (`.mcp.json` in project root):

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "docker",
      "args": ["compose", "-f", "/path/to/docker-compose.yml", "run", "--rm", "-i", "ghidra-mcp"]
    }
  }
}
```

**Local — via CLI:**

```bash
claude mcp add ghidra --env GHIDRA_INSTALL_DIR=/path/to/ghidra_12.0.4_PUBLIC -- /path/to/venv/bin/ghidra-mcp
```

**Local — via project config** (`.mcp.json`):

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "/path/to/venv/bin/ghidra-mcp",
      "env": {
        "GHIDRA_INSTALL_DIR": "/path/to/ghidra_12.0.4_PUBLIC"
      }
    }
  }
}
```

> **Note:** Use the full path to `ghidra-mcp` inside your virtual environment. If `GHIDRA_INSTALL_DIR` is already set in your shell profile, you can omit the `env` block and `--env` flag. **Windows:** Use `C:\path\to\venv\Scripts\ghidra-mcp.exe` as the command and Windows-style paths for `GHIDRA_INSTALL_DIR`.

### OpenCode

Config file: `opencode.json` (project root or `~/.config/opencode/opencode.json`)

**Docker:**

```json
{
  "mcp": {
    "ghidra": {
      "type": "local",
      "command": ["docker", "compose", "-f", "/path/to/docker-compose.yml", "run", "--rm", "-i", "ghidra-mcp"],
      "enabled": true
    }
  }
}
```

**Local:**

```json
{
  "mcp": {
    "ghidra": {
      "type": "local",
      "command": ["/path/to/venv/bin/ghidra-mcp"],
      "environment": {
        "GHIDRA_INSTALL_DIR": "/path/to/ghidra_12.0.4_PUBLIC"
      },
      "enabled": true
    }
  }
}
```

> **Note:** Use the full path to `ghidra-mcp` inside your virtual environment. If `GHIDRA_INSTALL_DIR` is already set in your shell profile, you can omit the `"environment"` block. **Windows:** Use `C:\path\to\venv\Scripts\ghidra-mcp.exe` in the command array and Windows-style paths for `GHIDRA_INSTALL_DIR`.

### Continue.dev

Config file: `.continue/mcpServers/ghidra.json`

> **Note:** MCP tools are only available in Continue's **Agent mode**, not Chat mode.

**Docker:**

```json
{
  "mcpServers": [
    {
      "name": "Ghidra",
      "type": "stdio",
      "command": "docker",
      "args": ["compose", "-f", "/path/to/docker-compose.yml", "run", "--rm", "-i", "ghidra-mcp"]
    }
  ]
}
```

**Local:**

```json
{
  "mcpServers": [
    {
      "name": "Ghidra",
      "type": "stdio",
      "command": "/path/to/venv/bin/ghidra-mcp",
      "env": {
        "GHIDRA_INSTALL_DIR": "/path/to/ghidra_12.0.4_PUBLIC"
      }
    }
  ]
}
```

> **Note:** Use the full path to `ghidra-mcp` inside your virtual environment. If `GHIDRA_INSTALL_DIR` is already set in your shell profile, you can omit the `env` block. **Windows:** Use `C:\path\to\venv\Scripts\ghidra-mcp.exe` as the command and Windows-style paths for `GHIDRA_INSTALL_DIR`.

## Server Modes

The server supports three operating modes, selectable via the `--mode` flag:

| Mode | Flag | Tools Registered | Use Case |
|------|------|-----------------|----------|
| **Full** | `--mode full` (default) | All 32 tools + 5 resources + 3 prompts | Direct tool access, best for exploration and interactive use |
| **Code** | `--mode code` | 2 tools (`search` + `execute`) | Token-efficient, best for automated pipelines and cost-sensitive usage |
| **Script** | `--mode script` | 6 tools (`search_api` + `get_class_info` + `execute_script` + binary management) | Direct Ghidra Java API access via live reflection and Python code execution |

Full and Code modes provide identical analytical capabilities — Code Mode routes calls through a dynamic dispatcher instead of registering each tool individually. Script Mode goes further by exposing the raw Ghidra Java API for custom analysis not covered by the built-in tools.

## MCP Tools (Full Mode)

### Project Management

| Tool | Description |
|------|-------------|
| `import_binary` | Import a binary file for analysis |
| `upload_binary` | Upload a binary via base64-encoded data |
| `list_binaries` | List all imported binaries |
| `delete_binary` | Remove a binary from the project |

### Analysis

| Tool | Description |
|------|-------------|
| `list_functions` | List functions with pagination and name filtering |
| `decompile_function` | Decompile a function to C pseudocode |
| `rename_function` | Rename a function |
| `rename_variable` | Rename a variable (parameter or local) within a function |
| `rename_label` | Rename a symbol/label in the program |
| `list_strings` | List defined strings |
| `search_strings` | Search strings by substring or regex (see [Regex safety](#regex-safety)) |
| `list_imports` | List imported symbols |
| `list_exports` | List exported symbols |
| `get_xrefs` | Get cross-references to/from an address |
| `search_bytes` | Search for hex byte patterns with wildcards |
| `get_memory_bytes` | Read raw bytes from an address |
| `search_instructions` | Regex search over disassembly mnemonics/operands |

### Malware Analysis

| Tool | Description |
|------|-------------|
| `get_entropy` | Per-section Shannon entropy, packing detection |
| `detect_suspicious_apis` | Categorized suspicious imports (injection, persistence, crypto, network, anti-debug) |
| `get_sections` | Sections with permissions, entropy, and anomaly flags (W+X, unusual names) |

### Advanced Analysis

| Tool | Description |
|------|-------------|
| `get_function_summary` | Rich function metadata (params, callees, callers, strings, complexity) without decompilation |
| `get_basic_blocks` | Control-flow graph basic blocks with instructions and edges |
| `get_call_graph` | Function call graph with BFS depth control (callees/callers/both) |

### Emulation

Emulate functions using Ghidra's `EmulatorHelper` API. The emulator automatically handles calling conventions — arguments are placed in the correct registers or stack locations based on the function's parameter metadata, and return values are extracted from the appropriate return register.

| Tool | Description |
|------|-------------|
| `emulate_function` | Emulate a function with optional integer arguments, get return value |
| `emulate_step` | Single-step an existing emulator session, read registers and memory |
| `emulate_session_destroy` | Destroy an emulator session and free its resources |

### Server Connectivity

Connect to a shared Ghidra server for collaborative reverse engineering. Programs opened from the server are available to all analysis tools. Supports checkout/checkin workflow with exclusive locking.

| Tool | Description |
|------|-------------|
| `connect_server` | Connect to a Ghidra server (host, port, username, optional password) |
| `disconnect_server` | Disconnect from server, release checkouts, clean up |
| `list_repositories` | List available repositories on the connected server |
| `list_server_files` | List files and subfolders in a server repository |
| `open_from_server` | Open a program from the server for analysis (with optional checkout) |
| `checkin_file` | Check in changes back to the Ghidra server |

#### Server Workflow

```
# 1. Connect to the Ghidra server
connect_server(host="ghidra.example.com", port=13100, username="analyst")

# 2. Browse available repositories and files
list_repositories()
list_server_files(repository_name="malware-lab")

# 3. Open a program (checkout for editing)
open_from_server(repository_name="malware-lab", file_path="/samples/trojan.exe", checkout=True)

# 4. Analyze with any tool — decompile, rename functions, etc.
decompile_function(binary_name="trojan.exe", name_or_addr="main")
rename_function(binary_name="trojan.exe", old_name="FUN_00401000", new_name="decrypt_payload")

# 5. Save changes back to the server
checkin_file(binary_name="trojan.exe", comment="Identified decryption routine")

# 6. Disconnect when done
disconnect_server()
```

#### Emulation Workflow

The typical emulation workflow is:

1. **Start emulation** with `emulate_function` — sets up the emulator, places arguments, runs until the function returns or the step limit is reached, and returns the result including the return value.

2. **Inspect interactively** (optional) with `emulate_step` — after `emulate_function` creates a session, you can single-step through the remaining execution, reading specific registers and memory regions at each step.

3. **Clean up** with `emulate_session_destroy` — disposes the emulator and frees resources. Sessions are also cleaned up automatically when a binary is deleted or the server shuts down.

#### Emulation Example

```
# Step 1: Emulate a function with arguments
emulate_function(binary_name="malware.exe", name_or_addr="decrypt_string", args=[0x00402000, 16])
# Returns: {
#   "session_key": "malware.exe:decrypt_string",
#   "return_value": 4198400,
#   "steps_executed": 847,
#   "hit_breakpoint": true,
#   ...
# }

# Step 2: Inspect registers and memory after execution
emulate_step(binary_name="malware.exe", name_or_addr="decrypt_string",
             count=0, read_registers=["RAX", "RCX"],
             read_memory=[{"address": "0x00402000", "size": 32}])
# Returns: {
#   "registers": {"RAX": "0x401000", "RCX": "0x0"},
#   "memory": [{"address": "0x00402000", "hex": "48656c6c6f..."}],
#   ...
# }

# Step 3: Clean up
emulate_session_destroy(binary_name="malware.exe", name_or_addr="decrypt_string")
```

#### Emulation Limitations

- **External calls**: If the emulated function calls imported/external functions (e.g., `printf`, `malloc`), emulation will stop or produce undefined behavior. Only self-contained functions emulate correctly without additional stubbing.
- **Architecture support**: x86/x86-64 (push sentinel return address to stack) and ARM/AARCH64 (set LR register) are supported. Other architectures will raise an error.
- **Integer arguments only**: The current implementation handles integer arguments via register/stack writes. Floating-point and struct arguments are not supported.
- **Step limit**: A `max_steps` parameter (default: 10,000) prevents runaway emulation.

## MCP Resources

| URI | Description |
|-----|-------------|
| `ghidra://binaries` | All binaries in the project |
| `ghidra://binary/{name}/info` | Binary metadata (arch, format, hashes, entry point) |
| `ghidra://binary/{name}/functions` | Full function list |
| `ghidra://binary/{name}/strings` | All defined strings |
| `ghidra://binary/{name}/imports` | All imported symbols |

## MCP Prompts (Full Mode)

Reusable analysis workflows. Each encodes a tool ordering that works well in practice —
cheap whole-binary signals first, decompilation last and only where those signals point.

| Prompt | Arguments | Description |
|--------|-----------|-------------|
| `triage_binary` | `binary_name` | Structured first-pass malware triage: metadata → entropy/sections → suspicious APIs → strings → targeted decompilation |
| `explain_function` | `binary_name`, `name_or_addr` | Explain one function with its call context, and suggest better names for compiler-generated symbols |
| `find_network_indicators` | `binary_name` | Hunt C2/network IOCs, including endpoints assembled at runtime rather than stored as plain strings |

In Claude Desktop and Claude Code these appear as slash commands; other clients expose them
via their own prompt picker.

## Code Mode

Code Mode is a token-efficient operating mode that replaces all 32 individual tool registrations with just 2 meta-tools: `search` and `execute`. This dramatically reduces the number of tool schemas sent to the LLM on every request, saving tokens and cost while preserving full analytical capability.

### Activation

```bash
# Docker
docker compose run --rm -i ghidra-mcp --mode code

# Local
ghidra-mcp --mode code
```

### Tools

#### `search(query?)`

Search the tool catalog. Returns tool names, descriptions, and full parameter signatures.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `query` | string | No | Substring to filter tool names and descriptions. Returns all 32 tools if omitted. |

**Example — find emulation tools:**
```
search(query="emulate")
# Returns:
# [
#   {"tool": "emulate_function", "description": "Emulate a function with optional arguments...",
#    "parameters": [{"name": "binary_name", "type": "string", "required": true}, ...]},
#   {"tool": "emulate_step", ...},
#   {"tool": "emulate_session_destroy", ...}
# ]
```

**Example — find tools related to entropy:**
```
search(query="entropy")
# Returns tools whose name or description contains "entropy"
```

#### `execute(method, params?)`

Execute any Ghidra analysis tool by name with the given parameters.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `method` | string | Yes | Tool name from the catalog (use `search` to discover available tools). |
| `params` | object | No | Keyword arguments as a dictionary. Omit for tools with no required params. |

**Example — list functions:**
```
execute(method="list_functions", params={"binary_name": "test.elf", "filter": "main", "limit": 10})
```

**Example — decompile a function:**
```
execute(method="decompile_function", params={"binary_name": "test.elf", "name_or_addr": "main"})
```

**Example — emulate a function:**
```
execute(method="emulate_function", params={"binary_name": "test.elf", "name_or_addr": "decrypt", "args": [1, 2]})
```

**Example — list all binaries (no params needed):**
```
execute(method="list_binaries")
```

### Error Handling

- **Unknown method**: Raises `ValueError` with the list of all available method names. Over
  MCP this arrives as a tool result with `isError: true` carrying that message, not as a
  JSON-RPC protocol error — so don't wait for a transport-level fault.
- **Missing or wrong-typed parameter**: rejected by schema validation at the tool boundary,
  before the underlying method runs — a pydantic `ValidationError`, the same way full mode
  validates.
- **Bridge errors**: `KeyError` (binary not found), `RuntimeError` (decompilation failure), etc. propagate directly with descriptive messages.

### When to Use Code Mode

| Scenario | Recommended Mode |
|----------|-----------------|
| Interactive exploration with Claude Desktop | Full |
| Automated analysis pipelines | Code |
| Cost-sensitive / high-volume usage | Code |
| First time using the server | Full |
| LLM with small context window | Code |
| Custom analysis beyond built-in tools | Script |
| Exploring Ghidra API for scripting | Script |

## Script Mode

Script Mode provides direct access to the Ghidra Java API via live reflection and Python code execution. Instead of using pre-built tools, the LLM can search API classes, inspect method signatures, and execute arbitrary Python code with full Ghidra API access — like a programmable Ghidra scripting environment.

### Activation

```bash
# Docker
docker compose run --rm -i ghidra-mcp --mode script

# Local
ghidra-mcp --mode script
```

### Tools

#### `search_api(query, package?)`

Search Ghidra Java API classes and methods by keyword using live Java reflection.

```
search_api(query="FunctionManager")
# Returns class info with all method signatures

search_api(query="getParameters", package="ghidra.program.model.listing")
# Returns classes in that package with matching methods
```

#### `get_class_info(class_name)`

Get full reflection info for a specific class — methods, parameter types, return types, interfaces.

```
get_class_info(class_name="ghidra.program.model.listing.Function")
# Returns: {"class": "...", "methods": [{"name": "getName", "params": [], "returns": "String"}, ...]}

get_class_info(class_name="Function")  # Short name also works
```

#### `execute_script(code, binary_name?)`

Execute a Python code snippet with full Ghidra Java API access.

```python
execute_script(
    binary_name="malware.exe",
    code="""
fm = program.getFunctionManager()
funcs = list(fm.getFunctions(True))
result = []
for f in funcs[:5]:
    result.append({
        'name': f.getName(),
        'addr': str(f.getEntryPoint()),
        'cc': f.getCallingConventionName(),
    })
return result
"""
)
```

Pre-defined variables in script scope:
- `bridge` — GhidraBridge instance
- `program` / `currentProgram` — Program object (if `binary_name` provided)
- `monitor` — ConsoleTaskMonitor
- All `ghidra.*` packages importable via normal Python imports

## Configuration

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--mode` | `full` | Server mode: `full`, `code`, or `script` |
| `--transport` | `stdio` | Transport protocol: `stdio`, `streamable-http`, or `sse` (deprecated) |
| `--host` | `localhost` | Host to bind for HTTP transports |
| `--port` | `8080` | Port to bind for HTTP transports |
| `--json-response` | *(off)* | Return single JSON responses instead of streaming (`streamable-http` only) |
| `--allow-remote` | *(off)* | Permit binding a non-loopback host — see [Security](#security) |
| `--log-level` | `WARNING` | Logging verbosity, written to stderr — never stdout, which carries the stdio JSON-RPC stream |
| `--allowed-host` | *(none)* | Host header to accept, repeatable. Enables DNS-rebinding protection — see [Security](#security) |
| `--allowed-origin` | *(none)* | Origin header to accept, repeatable. Requires `--allowed-host` |
| `--project-dir` | `./ghidra-projects` | Directory for Ghidra projects |
| `--project-name` | `mcp_project` | Ghidra project name |

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `GHIDRA_INSTALL_DIR` | *(auto-detect)* | Path to Ghidra installation directory (required if PyGhidra auto-detection fails) |
| `GHIDRA_ANALYSIS_TIMEOUT_SECONDS` | `300` | Per-function decompiler timeout. Despite the name it does **not** bound `import_binary`'s auto-analysis, which is untimed |
| `GHIDRA_MAX_HEAP` | `2g` | JVM max heap size |
| `GHIDRA_MCP_TOKEN` | *(unset)* | Bearer token required on every HTTP request. Unset = unauthenticated. Ignored by stdio. See [Security](#security) |

## Docker Volumes

| Path | Volume | Purpose |
|------|--------|---------|
| `/home/ghidra/binaries` | `./binaries` bind mount | Input binaries (mounted read-only) |
| `/home/ghidra/projects` | `ghidra-projects` (stdio service) | Persistent Ghidra project data |
| `/home/ghidra/projects` | `ghidra-projects-http` (HTTP service) | Same path, separate volume — see [HTTP transport](#http-transport-opt-in) for why the two services do not share a project |

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests (uses mocked GhidraBridge, no Ghidra needed)
pytest tests/ -v
```

343 tests covering full mode, emulation, server connectivity, code mode, script mode, CLI,
validation, bridge concurrency, HTTP authentication, and the MCP protocol layer itself.

A note on the async test setup: async tests use **anyio's** pytest plugin
(`pytestmark = pytest.mark.anyio` plus the `anyio_backend` fixture in `tests/conftest.py`),
not `pytest-asyncio`. pytest-asyncio runs async fixture setup and teardown in different
tasks, which breaks the cancel scopes inside the SDK's in-memory `Client` and fails with
`RuntimeError: Attempted to exit cancel scope in a different task`. Don't reintroduce it.

`tests/test_mcp_layer.py` drives a real in-memory MCP client and is the only place tool
schemas, annotations, prompts, and resources are actually exercised — the other modules
bypass MCP and call `MockGhidraBridge` directly, except `tests/test_auth.py`, which serves
streamable-http on a real loopback socket to test the HTTP auth layer end to end.

## Security

This server is **unauthenticated by default**, and always unauthenticated over stdio — a pipe
from the local parent process has no network attacker to authenticate. For the HTTP transports
you can require a bearer token; see [Bearer-token authentication](#bearer-token-authentication)
below. It is designed for local, single-user use.

Two tools make an exposed instance equivalent to remote code execution on the host:

- `execute_script` (script mode) runs arbitrary Python inside the Ghidra JVM process.
- `execute` (code mode) dispatches to any of the 32 catalog tools by name — including
  `import_binary`, which reads any host-readable path. It is gated on the tool catalog, so it
  cannot reach arbitrary bridge methods; that gate is load-bearing, not decorative.

`import_binary` additionally reads any path the server process can access.

Because of this, HTTP transports refuse to bind a non-loopback host unless you pass
`--allow-remote`:

```bash
# Refused
ghidra-mcp --transport streamable-http --host 0.0.0.0
# error: refusing to bind non-loopback host '0.0.0.0' without --allow-remote.

# Permitted, with a warning printed to stderr
ghidra-mcp --transport streamable-http --host 0.0.0.0 --allow-remote
```

Only use `--allow-remote` on a trusted network. Analysing untrusted binaries is safer in the
Docker image, which runs as a non-root `ghidra` user.

### Bearer-token authentication

Set `GHIDRA_MCP_TOKEN` to require a bearer token on every HTTP request:

```bash
export GHIDRA_MCP_TOKEN="$(openssl rand -hex 32)"
ghidra-mcp --transport streamable-http --host 0.0.0.0 --allow-remote
```

Clients then send `Authorization: Bearer <token>`; anything else gets `401`.

- **The token is read from the environment, never a CLI flag** — command-line arguments are
  visible to every user on the host via `ps`.
- **Use an ASCII token.** HTTP header values are not UTF-8, so a non-ASCII token can never be
  delivered: the client's bytes are decoded latin-1 and never match, leaving a server nobody
  can authenticate against. `openssl rand -hex 32` is safe.
- Unset means unauthenticated, exactly as before. Set-but-empty is a configuration error and
  the server refuses to start rather than silently accepting everyone.
- Ignored by stdio, which is a pipe from the local parent process with no network attacker.
- `--allow-remote` is still required for a non-loopback bind. A token makes remote use
  defensible; it does not make the opt-in unnecessary.
### Regex safety

`search_strings(regex=True)` and `search_instructions` take a pattern from the client and run
it against text from a binary the client may also have uploaded, so it controls both sides of
the match. Python's `re` backtracks, and an in-flight match **cannot be interrupted** — a
signal handler is the only thing that stops one, and CPython runs those on the main thread
while tool handlers run on worker threads. So a pathological pattern is refused up front
rather than time-limited:

```
pattern was refused because it contains a quantifier applied to a group that
itself contains an unbounded quantifier: '(\w+)+' becomes '\w+'.
```

Three shapes are rejected, all of which let one quantifier hand characters back to another —
a quantifier over a group that itself repeats, an unbounded quantifier over an alternation,
and two unbounded quantifiers that can match the same character with nothing that must
consume input between them. Everyday patterns are unaffected, including anchored repeats like
`(\w+\\)*\w+\.exe`, where each iteration must consume a separator the inner quantifier cannot
match. Pass `regex=False` for a plain substring search.

Two further limits keep a permitted pattern from being expensive on a pathologically long
string: only the first 8192 characters of any one string are matched, and a scan stops after
10 seconds. Both are logged when they trigger — results are never silently incomplete.

### DNS-rebinding protection

The SDK enables Host and Origin validation automatically, but **only** for the exact hosts
`127.0.0.1`, `localhost` and `::1`. Any other bind — including `0.0.0.0`, and also
`127.0.0.2`, which this server otherwise treats as loopback — silently runs without it.

Pass `--allowed-host` to restore it:

```bash
ghidra-mcp --transport streamable-http --host 0.0.0.0 --allow-remote \
  --allowed-host ghidra.internal:8080
```

A `Host` that isn't listed gets `421`; a cross-origin request gets `403`. Matching is exact
including the port, and a trailing `:*` wildcards the port (`ghidra.internal:*`) — note that
does *not* match a bare `ghidra.internal` with no port, which needs its own entry.
`--allowed-origin` is only needed for browser clients: with `--allowed-host` alone, requests
carrying no `Origin` still pass while every cross-origin one is rejected.

Both flags are opt-in; without them nothing changes, and the server warns on stderr when a
bind has no protection. Losing this is a defence-in-depth regression rather than an open door
— there are no CORS routes, and a cross-origin JSON POST needs a preflight that gets no
response — but it is another reason to set a token when binding beyond loopback.

This is a single pre-shared secret, not OAuth: it authenticates *that* a caller is trusted,
not *who* they are, and there is no revocation short of changing the token and restarting.
For anything beyond a trusted network, still put an authenticating reverse proxy in front.

A container serving HTTP must bind `0.0.0.0` to be reachable through a published port, so it
always passes `--allow-remote`; there the reachability limit comes from publishing the port to
host loopback only. See [HTTP transport (opt-in)](#http-transport-opt-in).

## Architecture

```
MCP Client (Claude Desktop / Claude Code / OpenCode / Continue.dev / ...)
  ↕ stdio or Streamable HTTP
MCPServer (server.py)
  ├── Full Mode: 32 @mcp.tool() + 5 @mcp.resource() + 3 @mcp.prompt()
  ├── Code Mode: search + execute → _dispatch()
  └── Script Mode: search_api + get_class_info + execute_script
                   + import_binary + list_binaries + delete_binary
        ↕
GhidraBridge (ghidra_bridge.py)  — all public methods serialized by a threading.RLock
  ├── Programs cache     (dict[str, Program])
  ├── Decompilers cache  (dict[str, DecompInterface])
  └── Emulators cache    (dict[str, EmulatorHelper])
        ↕
PyGhidra / JPype / JVM
        ↕
Ghidra Java API
```

- **MCPServer** (MCP Python SDK v2) handles MCP protocol revision `2026-07-28` over stdio or Streamable HTTP
- **GhidraBridge** manages the JVM lifecycle, Ghidra project, cached program handles, decompiler instances, and emulator sessions
- **PyGhidra** provides in-process access to Ghidra's Java API via JPype (no separate Ghidra process needed)
- **Code Mode dispatcher** (`_dispatch`) translates `execute(method, params)` calls into the appropriate bridge method invocations, handling parameter renaming and response wrapping

## License

MIT
