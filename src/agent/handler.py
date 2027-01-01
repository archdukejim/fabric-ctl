import json
import os
import re
import shutil
import socket
import struct
import sys
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler

from agent.authorize_client import API_HEADER, authorize_client, call_address
from agent.file_answer import FileAnswer
from agent.get_route import get_route
from agent.kept_store import KEPT
from agent.post_route import post_route
from agent.post_upload import post_upload
from agent.route_not_found import RouteNotFound
from fabriclib.clients.client_routes import client_body_refused, client_routes
from fabriclib.common.errors import NotFound, ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.write_audit import write_audit
from fabriclib.keycloak.verify_user_token import verify_user_token
from fabriclib.rbac.required_permission import required_permission
from fabriclib.rbac.user_permissions import user_permissions

MAX_BODY = 64 * 1024
NO_CHANGE = {"events", "kept", "sizing", "themes"}        # POSTs that change nothing a kept read shows (manual 1.8.9.2)
# and these two of the DNS filter's: a search of the query log, a read of the resolver's log started (the kept
# overview follows the log by ingest.json's time: 1.12.3.18)
NO_CHANGE_ROUTES = {("dns-filter", "querylog"), ("dns-filter", "collect")}
ACTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")


class Handler(BaseHTTPRequestHandler):
    """One fabric-agent request: peer check (SO_PEERCRED), token and permission check, then the route modules
    (get_route, post_route) — errors become JSON replies."""
    server_version = "fabric-agent"
    sys_version = ""
    allowed_uids = {0}

    def address_string(self):
        """Purpose: the client name used in request log lines (a unix socket peer has no address).
        Inputs:  none.
        Returns: str, always "fabric-web".
        Fails:   never.
        Feeds:   BaseHTTPRequestHandler's logging (log_request / log_error)."""
        return "fabric-web"

    def log_message(self, fmt, *args):
        """Purpose: write one request log line to stderr (the systemd journal of fabric-agent).
        Inputs:  fmt — %-format string; args — its values (from BaseHTTPRequestHandler).
        Returns: None.
        Fails:   never in practice.
        Feeds:   BaseHTTPRequestHandler (every request and error)."""
        sys.stderr.write(f"{fmt % args}\n")

    def reply(self, status, obj):
        """Purpose: send a complete JSON response.
        Inputs:  status — int HTTP status; obj — any JSON-serialisable object.
        Returns: None; status line, Content-Type application/json, Content-Length and the body are written.
        Fails:   TypeError if obj is not JSON-serialisable (inside dispatch it becomes a 500); OSError (BrokenPipeError)
                 if the peer has gone.
        Feeds:   dispatch (every answer)."""
        body = json.dumps(obj).encode()
        self.status = status
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, answer):
        """Purpose: send a file as the answer, streamed a MiB at a time, never read whole into memory (manual 1.3.7.9:
                 a bundle can be gigabytes).
        Inputs:  answer — FileAnswer (path, name).
        Returns: None; 200 with Content-Type application/octet-stream, Content-Length, Content-Disposition and the
                 file's bytes.
        Fails:   OSError opening or reading the file (inside dispatch: 500 before anything is sent); BrokenPipeError
                 when the peer goes while it is sent.
        Feeds:   dispatch (a GET route's FileAnswer)."""
        with open(answer.path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f'attachment; filename="{answer.name}"')
            self.end_headers()
            shutil.copyfileobj(f, self.wfile, 1 << 20)

    def peer_uid(self):
        """Purpose: the uid of the process on the other end of the unix socket (SO_PEERCRED; kernel-supplied, cannot be
                 forged by the peer).
        Inputs:  none; reads self.connection.
        Returns: int uid.
        Fails:   OSError if the socket option cannot be read (not a unix socket).
        Feeds:   dispatch (allowed_uids check), authorize (root peers skip the token)."""
        creds = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", creds)[1]

    def authorize(self, method, route):
        """Purpose: decide whether this request may run: root peers always; everyone else needs a valid Keycloak ID
                 token that grants the permission the route requires.
        Inputs:  method — "GET" or "POST"; route — list of path segments after /v1/. Reads the "Authorization: Bearer
                 <token>" header and vars (load_vars) for token verification.
        Returns: None when allowed, with self.user = the token's preferred_username, self.perms = its permission set
                 and self.session = its `sid` (all None for a root peer); otherwise (status, error): (401, reason) when
                 verify_user_token rejects
                 the token or it is missing; (403, "not allowed") when required_permission lists no permission for the
                 route (default deny); (403, "you need the permission <p>") when the token lacks it ("session" needs
                 none).
        Fails:   exceptions other than ValidationError (e.g. KeyError on a token without preferred_username, OSError
                 from load_vars) propagate to dispatch, which answers 500.
        Feeds:   dispatch; self.user feeds actor (and the caller fabric-agent's checks name), self.perms the routes that
                 need a second permission, self.session a person's own password change.
        Notes:   a call the web control marks as come through /api/ (API_HEADER, manual 1.3.3.3.2) is a product's
                 client's: authorize_client decides it, from any peer, root included, and never by a person's rule;
                 self.user is then "client:<name>" and self.client is True."""
        self.user, self.perms, self.session, self.client = None, None, None, False
        if self.headers.get(API_HEADER):
            auth = self.headers.get("Authorization", "")
            refused, self.user, self.perms = authorize_client(method, route,
                                                              auth[7:] if auth.startswith("Bearer ") else "")
            self.client = self.user is not None
            return refused
        if self.peer_uid() == 0:
            return None
        auth = self.headers.get("Authorization", "")
        try:
            claims = verify_user_token(load_vars(), auth[7:] if auth.startswith("Bearer ") else "")
        except ValidationError as exc:
            return 401, str(exc)
        need = required_permission(method, route)
        if need is None:
            return 403, "not allowed"
        if need != "session" and need not in user_permissions(claims):
            return 403, f"you need the permission {need}"
        self.user, self.perms = claims["preferred_username"], user_permissions(claims)
        self.session = claims.get("sid")
        return None

    def drain(self):
        """Purpose: read the request's body, whatever its method, before anything is answered. A socket closed with
                 bytes still unread makes the kernel reset it, so the caller gets "connection reset" instead of the
                 answer; one closed while the caller is still sending gets a broken pipe. Either way it never sees
                 the refusal or the result.
        Inputs:  none; reads the Content-Length header and self.rfile.
        Returns: None; self.raw is the body's bytes, or None when its length is not one (body says why).
        Fails:   never.
        Feeds:   do_GET, do_POST."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        self.raw = self.rfile.read(length) if 0 <= length <= MAX_BODY else None

    def body(self):
        """Purpose: parse the request's JSON body, read by drain.
        Inputs:  none; self.raw. An empty body counts as {}.
        Returns: dict, the parsed object.
        Fails:   ValidationError("request too large") for a length over MAX_BODY (64 KiB) or not one,
                 ValidationError("expected a JSON object") for any other JSON value (both -> 400 in dispatch);
                 json.JSONDecodeError for invalid JSON (-> 400 "malformed request").
        Feeds:   dispatch (every POST)."""
        if self.raw is None:
            raise ValidationError("request too large")
        data = json.loads(self.raw or b"{}")
        if not isinstance(data, dict):
            raise ValidationError("expected a JSON object")
        return data

    def actor(self, data):
        """Purpose: the user name recorded in the audit log for this change.
        Inputs:  data — the request body; its "actor" is used only for root peers (no token).
        Returns: str — the verified token's user when there is one, else data["actor"].
        Fails:   ValidationError("invalid actor") (-> 400) when a root peer's actor is missing or does not match
                 ACTOR_RE (1-64 characters of letters, digits, . _ @ -, starting with a letter or digit).
        Feeds:   dispatch -> post_route and every fabriclib change operation."""
        if self.user:                       # the verified token's user, not what the request says
            return self.user
        actor = str(data.get("actor", ""))
        if not ACTOR_RE.match(actor):
            raise ValidationError("invalid actor")
        return actor

    def do_GET(self):
        """Purpose: entry point for GET requests (called by BaseHTTPRequestHandler).
        Inputs:  none; the request is in self.path / self.headers; a body it declares is read and ignored.
        Returns: None; the answer is sent by dispatch.
        Fails:   as dispatch (errors become JSON replies).
        Feeds:   dispatch("GET")."""
        self.drain()
        self.dispatch("GET")

    def do_POST(self):
        """Purpose: entry point for POST requests (called by BaseHTTPRequestHandler).
        Inputs:  none; the request is in self.path / self.headers / self.rfile.
        Returns: None; the answer is sent by dispatch (an upload: by upload).
        Fails:   as dispatch (errors become JSON replies).
        Feeds:   dispatch("POST"), upload."""
        if urllib.parse.urlsplit(self.path).path == "/v1/backup/upload":
            return self.upload()
        self.drain()
        self.dispatch("POST")

    def upload(self):
        """Purpose: POST /v1/backup/upload (manual 1.3.7.9): a bundle of up to 8 GiB, its body passed to post_upload as
                 it arrives instead of read whole (drain's 64 KiB limit); the peer and the token checked first, as
                 every route's. The connection is closed after it, whatever was left unread.
        Inputs:  none; the request is in self.path / self.headers / self.rfile.
        Returns: None; replies 200 {"file", "size"}, or 403/401 as authorize, 400 with why, 500 "internal error".
        Fails:   never raises.
        Feeds:   do_POST."""
        self.close_connection = True
        if self.peer_uid() not in self.allowed_uids:
            return self.reply(403, {"error": "peer not allowed"})
        try:
            refused = self.authorize("POST", ["backup", "upload"])
            if refused:
                return self.reply(refused[0], {"error": refused[1]})
            return self.reply(200, post_upload(self.user, self.headers, self.rfile))
        except ValidationError as exc:
            self.reply(400, {"error": str(exc)})
        except Exception:                   # the journal gets the traceback
            traceback.print_exc()
            self.reply(500, {"error": "internal error"})

    def unsupported(self):
        """Purpose: any other method (PUT, DELETE, PATCH, OPTIONS): its body read first, as for GET and POST, then
                 refused, so the refusal arrives instead of a reset connection.
        Inputs:  none; the request is in self.headers / self.rfile.
        Returns: None; replies 501 {"error": "unsupported method"}.
        Fails:   never.
        Feeds:   BaseHTTPRequestHandler, as do_PUT, do_DELETE, do_PATCH and do_OPTIONS (HEAD carries no body)."""
        self.drain()
        self.reply(501, {"error": "unsupported method"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = unsupported

    def dispatch(self, method):
        """Purpose: route one /v1/ request to its route module and reply with the result as JSON.
        Inputs:  method — "GET" or "POST"; self.path (URL-decoded path segments; the query string is ignored), the
                 Authorization header (see authorize) and, for POST, the JSON body (see body; actor from actor()).
        Returns: None; replies 200 with the result (get_route for GET, post_route for POST).
        Notes:   a product's client's call (authorize) gets, on GET /v1/version, the routes clients may call; a body
                 its route refuses a client is 403; and whatever the answer, one audit line API_CALL with the
                 client, the path, the address it came from and the status.
        Fails:   never raises; replies 403 "peer not allowed" when the peer uid is not in allowed_uids; 404 "not found"
                 for a path outside /v1 or an unknown route, 404 with the message for NotFound (a person,
                 computer, group or grant that is not there); 401/403 from authorize; 400 with the message for
                 ValidationError; 400 "malformed request" for ValueError/JSON errors; 500 "internal error" (traceback to
                 stderr) for anything else.
        Feeds:   do_GET, do_POST."""
        if self.peer_uid() not in self.allowed_uids:
            return self.reply(403, {"error": "peer not allowed"})
        self.client, self.user, self.status = False, None, 0
        try:
            parts = [urllib.parse.unquote(p) for p in urllib.parse.urlsplit(self.path).path.strip("/").split("/")]
            if parts[:1] != ["v1"]:
                return self.reply(404, {"error": "not found"})
            route = parts[1:]
            refused = self.authorize(method, route)
            if refused:
                return self.reply(refused[0], {"error": refused[1]})
            if method == "GET":
                answer = get_route(route, self.user, self.perms)
                if isinstance(answer, FileAnswer):      # a bundle's download (1.3.7.9): the file, not JSON
                    return self.send_file(answer)
                if self.client and route == ["version"]:    # what a product may call in this version (1.3.3.3.2)
                    answer = {**answer, "client_routes": client_routes()}
                return self.reply(200, answer)
            data = self.body()
            if self.client and client_body_refused(route, data):
                return self.reply(403, {"error": client_body_refused(route, data)})
            try:
                answer = post_route(route, self.actor(data), data, self.perms, self.session)
            finally:                            # refused or not: a change may have got part of the way
                if route[:1] and route[0] not in NO_CHANGE and tuple(route) not in NO_CHANGE_ROUTES:
                    KEPT.invalidate()
            return self.reply(200, answer)
        except RouteNotFound:
            self.reply(404, {"error": "not found"})
        except NotFound as exc:                 # one thing a read names is not there (2.1.8.21)
            self.reply(404, {"error": str(exc)})
        except ValidationError as exc:
            self.reply(400, {"error": str(exc)})
        except (ValueError, json.JSONDecodeError):
            self.reply(400, {"error": "malformed request"})
        except Exception:                   # never leak internals to the caller; the journal gets the traceback
            traceback.print_exc()
            self.reply(500, {"error": "internal error"})
        finally:                            # every call a client makes is an audit line (manual 1.3.3.3.4)
            if self.user and self.client:
                path = urllib.parse.urlsplit(self.path).path[:200]
                write_audit(self.user, "API_CALL", f"{method} {path} from={call_address(self.headers)} "
                                                   f"status={self.status}", source="api")
