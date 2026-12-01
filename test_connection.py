"""Quick check that .env is correct: sign in, look up a NetID, run a 1-row search.

Usage: python test_connection.py <netid>
"""

from __future__ import annotations

import sys

import server


def main() -> int:
    netid = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        print(f"Authenticating to {server.TDX_BASE_URL} ({server.TDX_AUTH_MODE} mode) with netid {netid}")
        server._token()
        print(f"Authenticated to {server.TDX_BASE_URL} ({server.TDX_AUTH_MODE} mode)")
        tickets = server._search({}, 1)
        print(f"Ticket search on app {server.TDX_APP_ID} OK ({len(tickets)} row returned)")
        if netid:
            user = server._resolve_user(netid)
            print(f"NetID {netid} -> {user['name']} ({user['uid']})")
    except Exception as exc:
        print(f"FAILED: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
