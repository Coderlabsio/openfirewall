"""Todo API used by the OpenFirewall examples.

Standard library only, in-memory storage. It is described by openapi.yml next to it.
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 64 * 1024

todos = {}
next_id = 1
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "todo-api/1.0"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self.reply(200, {"status": "ok"})
        if path == "/todos":
            with lock:
                return self.reply(200, list(todos.values()))
        if path == "/whoami":
            return self.reply(200, self.request_facts())
        todo_id = self.todo_id(path)
        if todo_id is not None:
            with lock:
                todo = todos.get(todo_id)
            return self.reply(200, todo) if todo else self.reply(404, {"error": "not found"})
        return self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/todos":
            return self.reply(404, {"error": "not found"})
        body = self.read_json()
        if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"]:
            return self.reply(422, {"error": "title is required"})
        global next_id
        with lock:
            todo = {"id": next_id, "title": body["title"][:200], "done": bool(body.get("done", False))}
            todos[next_id] = todo
            next_id += 1
        return self.reply(201, todo)

    def do_DELETE(self):
        todo_id = self.todo_id(self.path)
        with lock:
            removed = todos.pop(todo_id, None) if todo_id is not None else None
        if removed is None:
            return self.reply(404, {"error": "not found"})
        self.send_response(204)
        self.end_headers()

    def todo_id(self, path):
        prefix = "/todos/"
        if path.startswith(prefix) and path[len(prefix):].isdigit():
            return int(path[len(prefix):])
        return None

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY_BYTES:
            return None
        try:
            return json.loads(self.rfile.read(length) or b"null")
        except ValueError:
            return None

    def request_facts(self):
        """What the API learns about the caller, all of it set by OpenFirewall."""
        names = ["Host", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Request-Id"]
        return {name: self.headers.get(name) for name in names}

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        # Which replica answered, and a technology header OpenFirewall strips by default.
        self.send_header("X-Replica", os.environ.get("REPLICA", "api"))
        self.send_header("X-Powered-By", "Python")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print(f"todo-api {self.command} {self.path} {fmt % args}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
