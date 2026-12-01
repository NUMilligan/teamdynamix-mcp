# TeamDynamix MCP server (read-only)

Lets Claude Desktop answer questions about TDX tickets: who created, last modified,
or is assigned a ticket; what's gone stale; what a team is holding; keyword search.
It can't create or edit anything: the HTTP client only allows GETs and POSTs to
auth and search endpoints.

## Setup

```
uv venv && uv pip install -r requirements.txt     # or: python -m venv .venv; pip install -r requirements.txt
cp .env.example .env                               # then fill it in
python test_connection.py <your_netid>
```

Add to `claude_desktop_config.json`:

```json
"teamdynamix": {
  "command": "C:\\path\\to\\tdx-mcp\\.venv\\Scripts\\python.exe",
  "args": ["C:\\path\\to\\tdx-mcp\\server.py"]
}
```

## Notes

- Results reflect what the signed-in TDX account can see.
- "Updated by" means *last* modified by: TDX doesn't index every past editor.
- TDX rate-limits the API (roughly 60 calls/minute per endpoint). Team and keyword
  searches make one call per 50 members or per keyword.
- Ticket results include requestor names and descriptions, which go to Claude.
- Do not use this code in production due to exposed credentials in .env
