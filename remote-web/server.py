"""Remote control in the browser.

Every technician gets an own desktop session (own Unix user, own X server) with the RustDesk client. The dashboard
hands over host ID and password in an encrypted one-time ticket, so neither appears in URLs, logs or process lists.
Login and second factor are checked by the reverse proxy, which passes the name in the Remote-User header.
"""
import asyncio
import base64
import contextvars
import hashlib
import hmac
import json
import os
import pwd
import re
import shutil
import signal
import struct
import time
import urllib.parse
from dataclasses import dataclass, field
from html import escape
from pathlib import Path

from aiohttp import WSMsgType, web

ORIGIN = os.environ["REMOTE_ORIGIN"].rstrip("/")
DASHBOARD = os.environ["RMM_BASE_URL"].rstrip("/") + "/result.html"
BRAND = os.environ.get("RMM_BRAND_NAME") or "C'RMM"
KEY = os.environ["REMOTE_TICKET_KEY"]
RD_HOST = os.environ["RMM_RUSTDESK_HOST"]
RD_KEY = os.environ["RMM_RUSTDESK_KEY"]
# External RustDesk server behind port 443 only. The bundled server is reached directly in the Docker network.
RD_WEBSOCKET = (os.environ.get("RMM_RUSTDESK_WEBSOCKET") == "Y"
                and "rustdesk" not in os.environ.get("COMPOSE_PROFILES", "").split(","))
PROXY_IP = os.environ["RMM_TRUSTED_PROXY_IPS"]
LAYOUT, _, VARIANT = (os.environ.get("REMOTE_KEYBOARD") or "us").partition(":")
IDLE_SECONDS = int(os.environ.get("REMOTE_IDLE_MINUTES") or 15) * 60
SESSIONS_DIR = Path("/sessions")
STATIC = Path(__file__).parent / "static"
USERS = sorted((u for u in pwd.getpwall() if re.fullmatch(r"tech\d\d", u.pw_name)), key=lambda u: u.pw_name)

if len(KEY) < 32:
    raise SystemExit("REMOTE_TICKET_KEY must have at least 32 characters")
for name, value in (("RMM_RUSTDESK_HOST", RD_HOST), ("RMM_RUSTDESK_KEY", RD_KEY), ("REMOTE_KEYBOARD", LAYOUT + VARIANT)):
    if not re.fullmatch(r"[A-Za-z0-9.+/=_\-]*", value):
        raise SystemExit(f"{name} contains unsupported characters")


@dataclass
class Session:
    account: pwd.struct_passwd
    display: int
    home: Path
    process: asyncio.subprocess.Process = None
    clients: set = field(default_factory=set)
    last_seen: float = field(default_factory=time.monotonic)


sessions: dict[str, Session] = {}
session_lock = asyncio.Lock()
used_tickets: dict[str, int] = {}


german = contextvars.ContextVar("german", default=False)


def tr(de: str, en: str) -> str:
    return de if german.get() else en


def wants_german(request: web.Request) -> bool:
    """Language of the dashboard (passed along when connecting, then kept in a cookie), otherwise that of the browser."""
    chosen = request.query.get("lang") or request.cookies.get("lang")
    if chosen in ("de", "en"):
        return chosen == "de"
    return request.headers.get("Accept-Language", "").strip().lower().startswith("de")


def localized(name: str) -> str:
    """Page from the static folder. Texts with two languages are written as [[Deutsch|English]]."""
    body = (STATIC / name).read_text(encoding="utf-8")
    return re.sub(r"\[\[([^|\]]*)\|([^\]]*)\]\]", lambda m: tr(m[1], m[2]), body)


class TicketError(Exception):
    pass


def open_ticket(ticket: str, user: str) -> dict:
    """Counterpart of CreateRemoteTicket in server/Pages/JobsPage.cs (encrypt-then-MAC with HMAC-SHA256)."""
    prefix, _, body = ticket.rpartition(".")
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except ValueError:
        raw = b""
    if prefix != "v2.rmm" or len(raw) < 50:
        raise TicketError(tr("Das Verbindungs-Ticket ist ungültig.", "The connection ticket is invalid."))
    nonce, cipher, tag = raw[:16], raw[16:-32], raw[-32:]
    enc_key = hashlib.sha256(f"RMT_BRIDGE_ENC_V2|rmm|{KEY}".encode()).digest()
    mac_key = hashlib.sha256(f"RMT_BRIDGE_MAC_V2|rmm|{KEY}".encode()).digest()
    if not hmac.compare_digest(tag, hmac.digest(mac_key, b"v2|rmm|" + nonce + cipher, "sha256")):
        raise TicketError(tr("Das Verbindungs-Ticket ist ungültig.", "The connection ticket is invalid."))
    stream = b"".join(hmac.digest(enc_key, nonce + struct.pack(">I", i), "sha256") for i in range(len(cipher) // 32 + 1))
    data = json.loads(bytes(a ^ b for a, b in zip(cipher, stream)))
    now = int(time.time())
    for old in [n for n, expires in used_tickets.items() if expires < now]:
        del used_tickets[old]
    if data["usr"] != user:
        raise TicketError(tr("Das Verbindungs-Ticket gehört zu einer anderen Anmeldung.", "The connection ticket belongs to a different login."))
    if data["exp"] < now or nonce.hex() in used_tickets:
        raise TicketError(tr("Das Verbindungs-Ticket ist abgelaufen oder wurde schon benutzt.", "The connection ticket has expired or was already used."))
    used_tickets[nonce.hex()] = data["exp"]
    return data


def run_as(session: Session, *command: str, bus: str = "", **kwargs):
    uid, gid = session.account.pw_uid, session.account.pw_gid
    env = {
        "HOME": str(session.home), "USER": session.account.pw_name, "LOGNAME": session.account.pw_name,
        "XDG_RUNTIME_DIR": str(session.home / "run"), "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
        "TZ": os.environ.get("TZ", "UTC"), "KEYBOARD_LAYOUT": LAYOUT, "KEYBOARD_VARIANT": VARIANT,
    }
    if bus:
        env["DBUS_SESSION_BUS_ADDRESS"] = bus
    return asyncio.create_subprocess_exec(*command, user=uid, group=gid, extra_groups=[], env=env, cwd="/",
                                          start_new_session=True, **kwargs)


# use-texture-render: without a graphics card the picture sometimes stays black otherwise
SETUP = r"""
umask 077; rm -rf "$HOME"; mkdir -p "$HOME/run" "$HOME/.config/rustdesk" && cd "$HOME/.config/rustdesk" || exit 1
cat > RustDesk2.toml <<T
rendezvous_server = '$1:21116'

[options]
custom-rendezvous-server = '$1'
relay-server = '$1'
key = '$2'
stop-service = 'Y'
$3
T
cat > RustDesk_local.toml <<T
[options]
enable-check-update = 'N'
use-texture-render = 'N'
theme = 'dark'
T
cat > RustDesk_default.toml <<T
[options]
view_style = 'adaptive'
T
"""


def kill_user(account: pwd.struct_passwd, sig: int) -> bool:
    found = False
    for status in Path("/proc").glob("[0-9]*"):
        try:
            if status.stat().st_uid == account.pw_uid:
                os.kill(int(status.name), sig)
                found = True
        except OSError:
            pass
    return found


async def stop_session(user: str) -> None:
    session = sessions.pop(user, None)
    if session is None:
        return
    for client in list(session.clients):
        await client.close()
    kill_user(session.account, signal.SIGTERM)
    for _ in range(20):
        if not kill_user(session.account, 0):
            break
        await asyncio.sleep(0.1)
    else:
        kill_user(session.account, signal.SIGKILL)
    if session.process:
        await session.process.wait()
    shutil.rmtree(session.home, ignore_errors=True)
    print(f"[remote] session of {user} closed", flush=True)


async def get_session(user: str) -> Session:
    async with session_lock:
        session = sessions.get(user)
        if session and session.process.returncode is None:
            return session
        await stop_session(user)
        busy = {s.account.pw_name for s in sessions.values()}
        index, account = next(((i, u) for i, u in enumerate(USERS) if u.pw_name not in busy), (0, None))
        if account is None:
            raise web.HTTPServiceUnavailable(text=tr("Alle Fernwartungs-Sitzungen sind belegt.", "All remote control sessions are in use."))
        session = Session(account=account, display=10 + index, home=SESSIONS_DIR / account.pw_name)
        setup = await run_as(session, "sh", "-c", SETUP, "setup", RD_HOST, RD_KEY,
                             f"api-server = 'https://{RD_HOST}'\nallow-websocket = 'Y'" if RD_WEBSOCKET else "")
        if await setup.wait() != 0:
            raise web.HTTPInternalServerError(text=tr("Die Sitzung konnte nicht angelegt werden.", "The session could not be created."))
        # RustDesk writes connection details to its output, so it does not go to the container log
        quiet = None if os.environ.get("REMOTE_DEBUG") == "1" else asyncio.subprocess.DEVNULL
        session.process = await run_as(session, "dbus-run-session", "--", "/app/session.sh", str(session.display),
                                       stdin=asyncio.subprocess.DEVNULL, stdout=quiet, stderr=quiet)
        sessions[user] = session
        print(f"[remote] session of {user} started", flush=True)
        return session


async def wait_for(path: Path, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            return True
        await asyncio.sleep(0.1)
    return False


async def connect(session: Session, host_id: str, password: str) -> None:
    """Hands the connection to the running client over its private message bus."""
    link = f"rustdesk://connect/{host_id}"
    if password:
        link += "?password=" + urllib.parse.quote(password, safe="")
    if not await wait_for(session.home / "bus", 20):
        raise web.HTTPGatewayTimeout(text=tr("Die Sitzung ist nicht gestartet.", "The session has not started."))
    helper = await run_as(session, "python3", "/app/connect.py", stdin=asyncio.subprocess.PIPE,
                          bus=(session.home / "bus").read_text())
    await helper.communicate(link.encode())
    if helper.returncode != 0:
        raise web.HTTPGatewayTimeout(text=tr("Der RustDesk-Client antwortet nicht.", "The RustDesk client does not respond."))


def page(title: str, text: str, status: int) -> web.Response:
    body = localized("message.html")
    for key, value in (("TITLE", title), ("TEXT", text), ("DASHBOARD", DASHBOARD)):
        body = body.replace(f"__{key}__", escape(value))
    return web.Response(text=body, status=status, content_type="text/html")


@web.middleware
async def guard(request: web.Request, handler):
    if request.path == "/healthz":
        return await handler(request)
    user = request.headers.get("Remote-User", "")
    if request.remote != PROXY_IP or not re.fullmatch(r"[A-Za-z0-9._@\-]{1,64}", user):
        return web.Response(status=403, text="Forbidden")
    request["user"] = user.lower()
    german.set(wants_german(request))
    # Only pages of this service may open the screen connection or end a session
    if (request.path == "/ws" or request.method != "GET") and request.headers.get("Origin") != ORIGIN:
        return web.Response(status=403, text="Forbidden")
    try:
        response = await handler(request)
    except web.HTTPException as error:
        if error.status < 400 or request.path.startswith("/novnc/"):
            raise
        response = page(tr("Fernwartung nicht möglich", "Remote control not possible"), error.text, error.status)
    if not response.prepared:
        response.headers.update({
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                                       f"connect-src 'self' {ORIGIN.replace('https:', 'wss:')}; frame-ancestors 'none'; base-uri 'none'",
            "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
        })
    return response


async def index(request: web.Request) -> web.Response:
    await get_session(request["user"])
    body = localized("index.html")
    return web.Response(text=body.replace("__BRAND__", escape(BRAND)).replace("__DASHBOARD__", escape(DASHBOARD)),
                        content_type="text/html")


async def api_connect(request: web.Request) -> web.Response:
    try:
        data = open_ticket(request.query.get("ticket", ""), request["user"])
    except TicketError as error:
        return page(tr("Verbindung abgelehnt", "Connection rejected"),
                    f"{error} " + tr("Bitte im Dashboard erneut auf RustDesk klicken.", "Please click RustDesk in the dashboard again."), 403)
    host_id = str(data.get("id", ""))
    if not re.fullmatch(r"[0-9]{6,15}", host_id):
        return page(tr("Keine RustDesk-ID", "No RustDesk ID"),
                    tr("Dieses Gerät hat noch keine RustDesk-ID gemeldet. Ist RustDesk dort installiert?",
                       "This device has not reported a RustDesk ID yet. Is RustDesk installed there?"), 404)
    session = await get_session(request["user"])
    session.last_seen = time.monotonic()
    await connect(session, host_id, str(data.get("p", "")))
    redirect = web.HTTPSeeOther("/?" + urllib.parse.urlencode({"host": str(data.get("h", ""))}))
    redirect.set_cookie("lang", tr("de", "en"), secure=True, httponly=True, samesite="Lax")
    raise redirect


async def screen(request: web.Request) -> web.WebSocketResponse:
    session = await get_session(request["user"])
    if not await wait_for(session.home / "vnc", 20):
        raise web.HTTPGatewayTimeout(text=tr("Die Sitzung ist nicht gestartet.", "The session has not started."))
    socket = web.WebSocketResponse(protocols=("binary",), max_msg_size=8 * 1024 * 1024, heartbeat=25, compress=False)
    await socket.prepare(request)
    reader, writer = await asyncio.open_unix_connection(str(session.home / "vnc"))
    session.clients.add(socket)

    async def to_browser():
        while chunk := await reader.read(65536):
            await socket.send_bytes(chunk)
        await socket.close()

    task = asyncio.create_task(to_browser())
    try:
        async for message in socket:
            if message.type is WSMsgType.BINARY:
                writer.write(message.data)
                await writer.drain()
    except ConnectionError:
        pass
    finally:
        task.cancel()
        writer.close()
        session.clients.discard(socket)
        session.last_seen = time.monotonic()
    return socket


async def end(request: web.Request) -> web.Response:
    async with session_lock:
        await stop_session(request["user"])
    return web.Response(status=204)


async def reaper(app: web.Application):
    async def loop():
        while True:
            await asyncio.sleep(20)
            for user, session in list(sessions.items()):
                if not session.clients and time.monotonic() - session.last_seen > IDLE_SECONDS:
                    async with session_lock:
                        await stop_session(user)
    task = asyncio.create_task(loop())
    yield
    task.cancel()
    for user in list(sessions):
        await stop_session(user)


async def healthz(_: web.Request) -> web.Response:
    return web.Response(text="ok")


def main() -> None:
    x11 = Path("/tmp/.X11-unix")
    x11.mkdir(exist_ok=True)
    x11.chmod(0o1777)
    app = web.Application(middlewares=[guard])
    app.cleanup_ctx.append(reaper)
    app.add_routes([
        web.get("/healthz", healthz), web.get("/", index), web.get("/api-connect", api_connect),
        web.get("/ws", screen), web.post("/end", end),
        web.static("/static", STATIC), web.static("/novnc", "/usr/share/novnc", follow_symlinks=True),
    ])
    web.run_app(app, port=8080, access_log=None, print=None)   # the access log would contain tickets


if __name__ == "__main__":
    main()
