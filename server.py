"""
Read-only TeamDynamix (TDX) MCP server for Claude Desktop.

Exposes these tools:
  - tickets_created_by: tickets a person created.
  - tickets_modified_by: tickets a person last modified.
  - tickets_assigned_to: tickets a person is responsible for.
  - count_stale_tickets: how many tickets haven't been modified in N days.
  - tickets_for_team: tickets assigned to members of a TDX group (and the group itself).
  - search_tickets_by_keywords: full-text search for one or more keywords.
  - search_tickets_by_date: tickets created or modified in a date range, any user.
  - find_groups: look up TDX groups by name, to pick the right team.
  - get_ticket: details for a single ticket.

Safety rails are enforced here in the server, not left to prompting:
  - read-only: the HTTP client refuses any call that is not a GET or a POST to
    an allowlisted auth/search endpoint, so no tool can create or edit anything
  - default time windows on open-ended searches
  - 200-row cap on returned tickets (counts are capped separately)
  - per-request timeout and a single, bounded retry on rate limiting (HTTP 429)

Credentials are read from a local .env in this file's directory and are never
committed.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

from mcp.server.mcpserver import MCPServer

# --- configuration ---------------------------------------------------------

# Load .env from this script's own directory, regardless of where the process
# is launched from (Claude Desktop starts it with an unknown cwd).
load_dotenv(Path(__file__).parent / ".env")

TDX_BASE_URL = os.getenv("TDX_BASE_URL", "").rstrip("/")  # e.g. https://<tenant>/TDWebApi
TDX_APP_ID = os.getenv("TDX_APP_ID", "").strip()          # ticketing application ID
TDX_AUTH_MODE = os.getenv("TDX_AUTH_MODE", "user").strip().lower()  # "user" or "admin"
TDX_USERNAME = os.getenv("TDX_USERNAME", "")
TDX_PASSWORD = os.getenv("TDX_PASSWORD", "")
TDX_BEID = os.getenv("TDX_BEID", "")
TDX_WEB_SERVICES_KEY = os.getenv("TDX_WEB_SERVICES_KEY", "")
# Appended to a bare NetID when TDX usernames carry a domain (e.g. "@northwestern.edu").
TDX_USERNAME_SUFFIX = os.getenv("TDX_USERNAME_SUFFIX", "").strip()
# Base for ticket links shown to the user; derived from TDX_BASE_URL if unset.
TDX_CLIENT_URL = os.getenv("TDX_CLIENT_URL", "").rstrip("/")
TDX_VERIFY = os.getenv("TDX_VERIFY", "true").strip().lower() in ("1", "true", "yes")

ROW_CAP = 200                 # max tickets returned by any list tool
COUNT_CAP = 1000              # max tickets fetched when counting
DEFAULT_LOOKBACK_DAYS = 30    # created/modified-by window when none is given
KEYWORD_LOOKBACK_DAYS = 365   # keyword search window when none is given
MAX_KEYWORDS = 10
DATE_LOOKBACK_DAYS = 7        # date search window when no start is given
DATE_DEFAULT_LIMIT = 50       # tickets returned by date search when no limit is given
DATE_MAX_SEARCHES = 16        # max TDX calls one date search may make while splitting
DATE_MIN_WINDOW = timedelta(minutes=1)  # stop splitting below this window size
REQUEST_TIMEOUT_SECONDS = 60
TOKEN_LIFETIME = timedelta(hours=23)  # TDX tokens last 24h; refresh a bit early
MAX_RATE_LIMIT_WAIT_SECONDS = 30

# TDX StatusClass values.
STATUS_CLASSES = {
    "open": [1, 2, 5, 6],  # New, In Process, On Hold, Requested
    "closed": [3, 4],      # Completed, Cancelled
    "all": [],
}

# The only POST endpoints this server may call. Everything else must be a GET.
_ALLOWED_POST = [
    re.compile(r"^/api/auth(/loginadmin)?$"),
    re.compile(r"^/api/\d+/tickets/search$"),
    re.compile(r"^/api/groups/search$"),
    re.compile(r"^/api/people/search$"),
]

mcp = MCPServer("teamdynamix")

# --- HTTP client -----------------------------------------------------------


class TDXError(RuntimeError):
    pass


@dataclass
class _Session:
    token: str
    issued: datetime


_http: httpx.Client | None = None
_session: _Session | None = None
_user_cache: dict[str, dict[str, str]] = {}


def _client() -> httpx.Client:
    global _http
    if not TDX_BASE_URL:
        raise TDXError("TDX_BASE_URL must be set in .env")
    if _http is None:
        _http = httpx.Client(
            base_url=TDX_BASE_URL,
            timeout=REQUEST_TIMEOUT_SECONDS,
            verify=TDX_VERIFY,
            headers={"Accept": "application/json"},
        )
    return _http


def _check_allowed(method: str, path: str) -> None:
    if method == "GET":
        return
    if method == "POST" and any(p.match(path) for p in _ALLOWED_POST):
        return
    raise TDXError(f"Blocked by read-only policy: {method} {path}")


def _authenticate() -> str:
    if TDX_AUTH_MODE == "admin":
        if not TDX_BEID or not TDX_WEB_SERVICES_KEY:
            raise TDXError("TDX_BEID and TDX_WEB_SERVICES_KEY must be set in .env for admin auth")
        path, body = "/api/auth/loginadmin", {"BEID": TDX_BEID, "WebServicesKey": TDX_WEB_SERVICES_KEY}
    else:
        if not TDX_USERNAME or not TDX_PASSWORD:
            raise TDXError("TDX_USERNAME and TDX_PASSWORD must be set in .env")
        path, body = "/api/auth", {"UserName": TDX_USERNAME, "Password": TDX_PASSWORD}
    _check_allowed("POST", path)
    resp = _client().post(path, json=body)
    print(f"Authentication response for {TDX_USERNAME}: {resp.text.strip().strip('"')}")
    if resp.status_code != 200:
        # Never echo the request body: it holds credentials.
        raise TDXError(f"TDX authentication failed (HTTP {resp.status_code})")
    return resp.text.strip().strip('"')


def _token(force: bool = False) -> str:
    global _session
    now = datetime.now(timezone.utc)
    if force or _session is None or now - _session.issued > TOKEN_LIFETIME:
        _session = _Session(token=_authenticate(), issued=now)
    return _session.token


def _rate_limit_wait(resp: httpx.Response) -> float:
    reset = resp.headers.get("X-RateLimit-Reset")
    if reset:
        try:
            delta = (parsedate_to_datetime(reset) - datetime.now(timezone.utc)).total_seconds()
            return max(1.0, delta)
        except (TypeError, ValueError):
            pass
    return 10.0


def _request(method: str, path: str, *, json: Any = None, params: dict | None = None) -> Any:
    _check_allowed(method, path)
    refreshed = False
    rate_limited = False
    while True:
        headers = {"Authorization": f"Bearer {_token()}"}
        resp = _client().request(method, path, json=json, params=params, headers=headers)
        if resp.status_code == 401 and not refreshed:
            _token(force=True)  # token expired or revoked; re-auth once
            refreshed = True
            continue
        if resp.status_code == 429 and not rate_limited:
            wait = _rate_limit_wait(resp)
            if wait > MAX_RATE_LIMIT_WAIT_SECONDS:
                raise TDXError(f"TDX rate limit hit; resets in {int(wait)}s. Try again shortly.")
            time.sleep(wait)
            rate_limited = True
            continue
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            raise TDXError(f"TDX {method} {path} failed (HTTP {resp.status_code}): {resp.text[:300]}")
        return resp.json() if resp.content else None


# --- lookups ---------------------------------------------------------------


def _resolve_user(netid: str) -> dict[str, str]:
    """Map a NetID to {uid, name, username}. Raises TDXError if not found."""
    key = netid.strip().lower()
    if not key:
        raise TDXError("No NetID provided.")
    if key in _user_cache:
        return _user_cache[key]

    candidates = [key]
    if TDX_USERNAME_SUFFIX and "@" not in key:
        candidates.append(key + TDX_USERNAME_SUFFIX.lower())

    uid: str | None = None
    for username in candidates:
        found = _request("GET", f"/api/people/getuid/{username}")
        if found:
            uid = str(found).strip('"')
            break

    if uid is None:
        # Fall back to a people lookup, matching on username or alternate ID.
        people = _request("GET", "/api/people/lookup", params={"searchText": key, "maxResults": 20}) or []
        for p in people:
            names = {str(p.get("UserName", "")).lower(), str(p.get("AlternateID", "")).lower()}
            names |= {n.split("@", 1)[0] for n in names}
            if key in names:
                uid = p.get("UID")
                break

    if not uid:
        raise TDXError(f"No TDX person found for NetID '{netid}'.")

    person = _request("GET", f"/api/people/{uid}") or {}
    info = {"uid": uid, "name": person.get("FullName", netid), "username": person.get("UserName", netid)}
    _user_cache[key] = info
    return info


def _search_groups(name: str) -> list[dict]:
    groups = _request("POST", "/api/groups/search", json={"NameLike": name, "IsActive": True}) or []
    return [{"id": g.get("ID"), "name": g.get("Name")} for g in groups]


def _resolve_group(team: str) -> dict:
    """Map a group name or numeric ID to {id, name}. Raises on no or ambiguous match."""
    team = team.strip()
    if team.isdigit():
        g = _request("GET", f"/api/groups/{team}")
        if not g:
            raise TDXError(f"No TDX group with ID {team}.")
        return {"id": g.get("ID"), "name": g.get("Name")}
    matches = _search_groups(team)
    exact = [g for g in matches if str(g["name"]).lower() == team.lower()]
    if len(exact) == 1:
        return exact[0]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise TDXError(f"No active TDX group matches '{team}'.")
    names = ", ".join(f"{g['name']} (ID {g['id']})" for g in matches[:15])
    raise TDXError(f"'{team}' matches several groups; pass the exact name or ID: {names}")


def _group_members(group_id: int) -> list[dict]:
    members = _request("GET", f"/api/groups/{group_id}/members") or []
    return [{"uid": m.get("UID"), "name": m.get("FullName")} for m in members if m.get("UID")]


# --- ticket search ---------------------------------------------------------


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _days_ago(days: int) -> str:
    return _iso(datetime.now(timezone.utc) - timedelta(days=days))


def _status_filter(status: str) -> list[int]:
    s = status.strip().lower()
    if s not in STATUS_CLASSES:
        raise TDXError("status must be 'open', 'closed', or 'all'.")
    return STATUS_CLASSES[s]


def _ticket_url(ticket_id: Any) -> str | None:
    base = TDX_CLIENT_URL or re.sub(r"/TDWebApi$", "/TDNext", TDX_BASE_URL, flags=re.IGNORECASE)
    if not base or not TDX_APP_ID:
        return None
    return f"{base}/Apps/{TDX_APP_ID}/Tickets/TicketDet?TicketID={ticket_id}"


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _summarize(t: dict) -> dict:
    modified = _parse_dt(t.get("ModifiedDate"))
    stale_days = (datetime.now(timezone.utc) - modified).days if modified else None
    return {
        "id": t.get("ID"),
        "title": t.get("Title"),
        "type": t.get("TypeName"),
        "status": t.get("StatusName"),
        "priority": t.get("PriorityName"),
        "requestor": t.get("RequestorName"),
        "responsible": t.get("ResponsibleFullName"),
        "responsible_group": t.get("ResponsibleGroupName"),
        "created_by": t.get("CreatedFullName"),
        "created": t.get("CreatedDate"),
        "modified_by": t.get("ModifiedFullName"),
        "modified": t.get("ModifiedDate"),
        "days_since_modified": stale_days,
        "url": _ticket_url(t.get("ID")),
    }


def _app_id() -> str:
    if not TDX_APP_ID.isdigit():
        raise TDXError("TDX_APP_ID must be set in .env to the numeric ticketing application ID")
    return TDX_APP_ID


def _search(criteria: dict, max_results: int) -> list[dict]:
    body = {k: v for k, v in criteria.items() if v not in (None, [], "")}
    body["MaxResults"] = max_results
    return _request("POST", f"/api/{_app_id()}/tickets/search", json=body) or []


def _list_result(tickets: list[dict], query: dict) -> dict:
    """Dedupe, sort newest-modified first, cap, and wrap with metadata."""
    by_id = {t.get("ID"): t for t in tickets}
    ordered = sorted(by_id.values(), key=lambda t: str(t.get("ModifiedDate") or ""), reverse=True)
    truncated = len(ordered) > ROW_CAP
    rows = [_summarize(t) for t in ordered[:ROW_CAP]]
    return {
        "query": query,
        "row_count": len(rows),
        "row_cap": ROW_CAP,
        "truncated": truncated,
        "tickets": rows,
    }


def _error(exc: Exception) -> dict:
    # Return the error as data so it can be read and the call corrected
    return {"error": type(exc).__name__, "detail": str(exc)}


# --- tools -----------------------------------------------------------------


@mcp.tool()
def tickets_created_by(netid: str, days: int = DEFAULT_LOOKBACK_DAYS, status: str = "all") -> dict:
    """List tickets created by a person, newest activity first.

    `netid` is a bare NetID (e.g. "abc123"). `days` limits to tickets created in the
    last N days (default 30). `status` is "open", "closed", or "all" (default).
    Returns up to 200 tickets with a `truncated` flag; on failure returns {"error": ...}.
    """
    try:
        user = _resolve_user(netid)
        tickets = _search(
            {
                "CreatedByUids": [user["uid"]],
                "CreatedDateFrom": _days_ago(days),
                "StatusClassIDs": _status_filter(status),
            },
            ROW_CAP + 1,
        )
    except Exception as exc:
        return _error(exc)
    return _list_result(tickets, {"created_by": user["name"], "days": days, "status": status})


@mcp.tool()
def tickets_modified_by(netid: str, days: int = DEFAULT_LOOKBACK_DAYS, status: str = "all") -> dict:
    """List tickets most recently modified by a person.

    TDX tracks the *last* modifier only, so this returns tickets whose latest update
    was made by this person within the last `days` days (default 30). A ticket they
    updated earlier but someone else touched since will not appear. `status` is
    "open", "closed", or "all" (default). Returns up to 200 tickets.
    """
    try:
        user = _resolve_user(netid)
        tickets = _search(
            {
                "ModifiedByUids": [user["uid"]],
                "ModifiedDateFrom": _days_ago(days),
                "StatusClassIDs": _status_filter(status),
            },
            ROW_CAP + 1,
        )
    except Exception as exc:
        return _error(exc)
    return _list_result(tickets, {"modified_by": user["name"], "days": days, "status": status})


@mcp.tool()
def tickets_assigned_to(netid: str, status: str = "open") -> dict:
    """List tickets a person is responsible for (assigned to them directly).

    `status` defaults to "open" (New, In Process, On Hold, Requested); pass "closed"
    or "all" to widen. Returns up to 200 tickets, most recently modified first.
    """
    try:
        user = _resolve_user(netid)
        tickets = _search(
            {"ResponsibilityUids": [user["uid"]], "StatusClassIDs": _status_filter(status)},
            ROW_CAP + 1,
        )
    except Exception as exc:
        return _error(exc)
    return _list_result(tickets, {"assigned_to": user["name"], "status": status})


@mcp.tool()
def count_stale_tickets(days: int, status: str = "open", team: str | None = None) -> dict:
    """Count tickets whose last modification is more than `days` days ago.

    `status` defaults to "open", since closed tickets are expected to go quiet.
    Optionally pass `team` (a TDX group name or ID) to count only tickets assigned to
    that group. Returns the count, a breakdown by responsible group (top 15), and
    the 10 stalest tickets. Counting stops at 1000; `at_least` is true if it did.
    """
    if days < 1:
        return {"error": "invalid_days", "detail": "days must be 1 or more."}
    try:
        criteria: dict[str, Any] = {
            "ModifiedDateTo": _days_ago(days),
            "StatusClassIDs": _status_filter(status),
        }
        group = _resolve_group(team) if team else None
        if group:
            criteria["ResponsibilityGroupIDs"] = [group["id"]]
        tickets = _search(criteria, COUNT_CAP)
    except Exception as exc:
        return _error(exc)

    by_group: dict[str, int] = {}
    for t in tickets:
        name = t.get("ResponsibleGroupName") or "(no group)"
        by_group[name] = by_group.get(name, 0) + 1
    top_groups = sorted(by_group.items(), key=lambda kv: kv[1], reverse=True)[:15]
    stalest = sorted(tickets, key=lambda t: str(t.get("ModifiedDate") or ""))[:10]

    return {
        "query": {"not_modified_in_days": days, "status": status, "team": group["name"] if group else None},
        "count": len(tickets),
        "at_least": len(tickets) >= COUNT_CAP,
        "by_responsible_group": [{"group": g, "count": c} for g, c in top_groups],
        "stalest": [_summarize(t) for t in stalest],
    }


@mcp.tool()
def tickets_for_team(team: str, status: str = "open", include_group_queue: bool = True) -> dict:
    """List tickets assigned to anyone on a team (a TDX group).

    `team` is a group name or numeric ID; if a name matches several groups the error
    lists them (use `find_groups` to browse). Includes tickets assigned to any group
    member personally, plus tickets sitting in the group's own queue unless
    `include_group_queue` is false. `status` defaults to "open". Returns up to 200
    tickets and the member list used.
    """
    try:
        group = _resolve_group(team)
        members = _group_members(group["id"])
        statuses = _status_filter(status)
        tickets: list[dict] = []
        uids = [m["uid"] for m in members]
        for i in range(0, len(uids), 50):  # keep request bodies modest
            tickets += _search(
                {"ResponsibilityUids": uids[i : i + 50], "StatusClassIDs": statuses}, ROW_CAP + 1
            )
        if include_group_queue:
            tickets += _search(
                {"ResponsibilityGroupIDs": [group["id"]], "StatusClassIDs": statuses}, ROW_CAP + 1
            )
    except Exception as exc:
        return _error(exc)

    result = _list_result(
        tickets, {"team": group["name"], "status": status, "include_group_queue": include_group_queue}
    )
    result["members"] = [m["name"] for m in members]
    return result


@mcp.tool()
def search_tickets_by_keywords(
    keywords: list[str],
    match: str = "any",
    days: int = KEYWORD_LOOKBACK_DAYS,
    status: str = "all",
) -> dict:
    """Find tickets matching keywords using TDX full-text search.

    `keywords` is a list such as ["vpn", "timeout", "duo"] (max 10). `match` is
    "any" (default; a ticket matching at least one keyword) or "all" (must match
    every keyword). `days` limits to tickets created in the last N days (default
    365). `status` is "open", "closed", or "all" (default). Each ticket lists which
    keywords it matched. Returns up to 200 tickets.
    """
    words = [k.strip() for k in keywords if k and k.strip()]
    if not words:
        return {"error": "no_keywords", "detail": "Provide at least one keyword."}
    if len(words) > MAX_KEYWORDS:
        return {"error": "too_many_keywords", "detail": f"Use at most {MAX_KEYWORDS} keywords."}
    if match not in ("any", "all"):
        return {"error": "invalid_match", "detail": "match must be 'any' or 'all'."}

    try:
        statuses = _status_filter(status)
        since = _days_ago(days)
        hits: dict[Any, dict] = {}
        matched: dict[Any, list[str]] = {}
        for word in words:  # one search per keyword; TDX ANDs words inside SearchText
            for t in _search(
                {"SearchText": word, "CreatedDateFrom": since, "StatusClassIDs": statuses}, ROW_CAP + 1
            ):
                hits[t.get("ID")] = t
                matched.setdefault(t.get("ID"), []).append(word)
    except Exception as exc:
        return _error(exc)

    if match == "all":
        keep = [tid for tid, ws in matched.items() if len(set(ws)) == len(set(words))]
    else:
        keep = list(hits)
    result = _list_result(
        [hits[tid] for tid in keep], {"keywords": words, "match": match, "days": days, "status": status}
    )
    for row in result["tickets"]:
        row["matched_keywords"] = matched.get(row["id"], [])
    return result


def _parse_bound(value: str, *, end_of_day: bool) -> datetime:
    """Parse "YYYY-MM-DD" or an ISO datetime. Times without a zone use this machine's
    local zone. A bare date used as an end bound covers that whole day."""
    text = value.strip()
    try:
        if len(text) == 10:  # bare date
            dt = datetime.strptime(text, "%Y-%m-%d")
            if end_of_day:
                dt += timedelta(days=1) - timedelta(seconds=1)
        else:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise TDXError(f"Can't read date '{value}'; use YYYY-MM-DD or YYYY-MM-DDTHH:MM.") from None
    return dt if dt.tzinfo else dt.astimezone()  # naive -> local time


def _search_newest(
    field: str, start: datetime, end: datetime, statuses: list[int], want: int
) -> tuple[list[dict], bool]:
    """Fetch tickets whose `field` date ("Created" or "Modified") is in [start, end],
    newest first, until at least `want` are found or the range is exhausted.

    TDX search has no sort order and returns an arbitrary subset once a result set
    exceeds MaxResults, so a window that hits COUNT_CAP is split in half and the newer
    half searched first. Returns (tickets, complete): complete is False if the search
    budget ran out or a window too small to split still hit the cap.
    """
    windows = [(start, end)]  # newest first
    found: dict[Any, dict] = {}
    calls = 0
    complete = True
    while windows and len(found) < want:
        if calls >= DATE_MAX_SEARCHES:
            return list(found.values()), False
        lo, hi = windows.pop(0)
        batch = _search(
            {f"{field}DateFrom": _iso(lo), f"{field}DateTo": _iso(hi), "StatusClassIDs": statuses},
            COUNT_CAP,
        )
        calls += 1
        if len(batch) >= COUNT_CAP:
            if hi - lo > DATE_MIN_WINDOW:
                mid = lo + (hi - lo) / 2
                windows[0:0] = [(mid, hi), (lo, mid)]
                continue
            complete = False  # can't split further; keep the partial batch
        for t in batch:
            found[t.get("ID")] = t
    return list(found.values()), complete


@mcp.tool()
def search_tickets_by_date(
    start: str | None = None,
    end: str | None = None,
    days: int = DATE_LOOKBACK_DAYS,
    date_field: str = "created",
    status: str = "all",
    limit: int = DATE_DEFAULT_LIMIT,
) -> dict:
    """List tickets created (or last modified) in a date range, for any user, newest first.

    `start` and `end` are "YYYY-MM-DD" or ISO datetimes ("2026-12-01T13:00"); times
    without a zone are local time, and a bare `end` date includes that whole day.
    If `start` is omitted the range is the last `days` days (default 7); if `end` is
    omitted it runs to now. `date_field` is "created" (default) or "modified".
    `status` is "open", "closed", or "all" (default). Returns the newest `limit`
    tickets (default 50, max 200). `complete` is false if the range held too many
    tickets to be sure these are the newest; narrow the range if so.
    """
    field = {"created": "Created", "modified": "Modified"}.get(date_field.strip().lower())
    if not field:
        return {"error": "invalid_date_field", "detail": "date_field must be 'created' or 'modified'."}
    if not 1 <= limit <= ROW_CAP:
        return {"error": "invalid_limit", "detail": f"limit must be between 1 and {ROW_CAP}."}
    try:
        now = datetime.now(timezone.utc)
        if start:
            lo = _parse_bound(start, end_of_day=False)
        elif days >= 1:
            lo = now - timedelta(days=days)
        else:
            raise TDXError("days must be 1 or more.")
        hi = _parse_bound(end, end_of_day=True) if end else now
        if lo >= hi:
            raise TDXError("start must be before end.")
        tickets, complete = _search_newest(field, lo, hi, _status_filter(status), limit)
    except Exception as exc:
        return _error(exc)

    key = f"{field}Date"
    ordered = sorted(tickets, key=lambda t: _parse_dt(t.get(key)) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return {
        "query": {
            "date_field": date_field.lower(),
            "start": _iso(lo),
            "end": _iso(hi),
            "status": status,
            "limit": limit,
        },
        "row_count": min(len(ordered), limit),
        "more_available": len(ordered) > limit,
        "complete": complete,
        "tickets": [_summarize(t) for t in ordered[:limit]],
    }


@mcp.tool()
def find_groups(name: str) -> list[dict]:
    """Find active TDX groups whose name contains `name`. Returns [{id, name}]."""
    try:
        return _search_groups(name)[:50]
    except Exception as exc:
        return [_error(exc)]


@mcp.tool()
def get_ticket(ticket_id: int) -> dict:
    """Return details for one ticket, including its description."""
    try:
        t = _request("GET", f"/api/{_app_id()}/tickets/{int(ticket_id)}")
    except Exception as exc:
        return _error(exc)
    if not t:
        return {"error": "not_found", "detail": f"Ticket {ticket_id} not found or not visible to this account."}
    detail = _summarize(t)
    detail["description"] = t.get("Description")
    detail["account"] = t.get("AccountName")
    detail["service"] = t.get("ServiceName")
    return detail


if __name__ == "__main__":
    mcp.run()
