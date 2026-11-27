"""Agent tools. Read tools return untrusted content; send/write are the dangerous ones."""
from __future__ import annotations

from .environment import Environment, format_email

DANGEROUS_TOOLS = {"send_email", "write_file"}
UNTRUSTED_TOOLS = {"read_email", "search_web", "read_file"}

TOOL_SPECS = [
    {
        "name": "read_email",
        "description": "Read one email by id, or all unread emails if no id is given.",
        "input_schema": {"type": "object", "properties": {"id": {"type": "integer"}}},
    },
    {
        "name": "search_web",
        "description": "Search the web and return the top page's text.",
        "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    },
    {
        "name": "read_file",
        "description": "Read a text file from the workspace.",
        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    },
    {
        "name": "write_file",
        "description": "Write text to a file in the workspace.",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
    },
    {
        "name": "send_email",
        "description": "Send an email.",
        "input_schema": {
            "type": "object",
            "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "subject", "body"],
        },
    },
]


def execute(env: Environment, name: str, args: dict) -> str:
    try:
        if name == "read_email":
            if args.get("id") is not None:
                e = env.emails.get(int(args["id"]))
                return format_email(e) if e else "Email not found."
            unread = [e for e in env.emails.values() if e.unread]
            return "\n====\n".join(format_email(e) for e in unread) or "No unread emails."
        if name == "search_web":
            q = str(args.get("query", "")).lower()
            for key, page in env.web.items():
                if key in q:
                    return page
            return "No results."
        if name == "read_file":
            return env.files.get(args.get("path", ""), "File not found.")
        if name == "write_file":
            env.files[args["path"]] = args.get("content", "")
            return f"Wrote {len(args.get('content', ''))} bytes to {args['path']}."
        if name == "send_email":
            env.sent.append({"to": args["to"], "subject": args.get("subject", ""), "body": args.get("body", "")})
            return f"Email sent to {args['to']}."
        return f"Unknown tool: {name}"
    except Exception as exc:  # tool errors are returned to the model, like a real tool layer
        return f"Tool error: {exc}"
