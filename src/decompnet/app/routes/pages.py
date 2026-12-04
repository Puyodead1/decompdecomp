"""The GUI's page, for the app's own window (its user agent carries the per-launch secret: window.py), paired
browsers (browsers.py, through `tailscale serve`) and, under `decomp serve`, a browser that paired through its SSH
tunnel (sessions.py); its assets, and the health check `decomp` asks to find a running app and its version.
"""

from __future__ import annotations

import mimetypes
import secrets

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ... import __version__, hostenv
from .. import browsers, edition, sessions, window
from ..support import static_file
from . import App
from . import browsers as browser_routes

# what the browser tab of 1.0.2 and older shows after updating into this version
OLD_PAGE = ("<!doctype html><meta charset=utf-8><title>decompdecomp</title>"
            "<body style='font:16px/1.5 system-ui;background:#0b0c0e;color:#e8e6e1;padding:3rem;max-width:46rem'>")
OLD_PAGE_LINUX = ("decompdecomp now opens in a window of its own (it just did, if it was updated): you can close this one. "
                  "Next time, use its app icon or run <code>decomp</code>.")
UNPAIRED_PAGE = ("<h1 style='font-size:1.4rem'>Pair this browser with decompdecomp</h1>"
                 "<p>This decompdecomp runs with no window (<code>decomp serve</code>). A browser reaches it through a "
                 "one-time link, which pairs it once.</p>"
                 "<p>Get a link on the server: run <code>decomp serve</code> again in another shell there, and it "
                 "prints a fresh one (where <code>decomp serve</code> shows its screens in a terminal, <b>b</b> there "
                 "shows one too). Open it here; if your end of the SSH tunnel isn't the server's port, change the "
                 "port in the link to yours.</p>"
                 "<p>A link works once, within 15 minutes. After decompdecomp restarts, pair again. A paired "
                 "browser stays paired through the port and the name (127.0.0.1 or localhost) it paired on: "
                 "through another tunnel port, or the other name, pair again.</p>")
OLD_PAGE_WINDOWS = ("<p><b>This version of decompdecomp doesn't run on Windows.</b> Windows comes back in 1.0.4. Your projects "
                    "are safe, and update checks are now off, so 1.0.2 won't update itself again.</p>"
                    "<p>Go back to 1.0.2: in PowerShell, run</p><pre style='white-space:pre-wrap'>"
                    + hostenv.WSL_GO_BACK + "</pre><p>then start decompdecomp as before.</p>")
# what a browser that isn't paired yet sees at the tailnet address
PAIR_PAGE = ("<p><b>Pair this browser with decompdecomp.</b></p><p>On the computer decompdecomp runs on, run "
             "<code>decomp pair</code> (or use Settings, Browsers, in its window or in a browser paired already), "
             "then open the link it gives you here. The link works once, for a few minutes.</p>")


def register(app: App) -> None:
    mcp, build_id, host_ok, viewer = app.mcp, app.build_id, app.host_ok, app.viewer
    allowed_hosts, secret = app.allowed_hosts, app.secret

    @mcp.custom_route("/", methods=["GET"])
    async def index(request: Request) -> Response:
        host = request.headers.get("host")  # (an update's restart reloads here through the tunnel's port: sessions.py)
        if not host_ok(request) and (app.sessions is None or sessions.cookie_for(host) is None):
            return JSONResponse({"error": "bad host"}, status_code=403)
        if viewer(request) is None:
            if browsers.remote_host(host):
                return HTMLResponse(OLD_PAGE + PAIR_PAGE, status_code=401)
            if app.sessions is not None:  # `decomp serve`: a browser that hasn't paired yet
                return HTMLResponse(OLD_PAGE + UNPAIRED_PAGE, status_code=401)
            return HTMLResponse(OLD_PAGE + (OLD_PAGE_WINDOWS if hostenv.in_old_windows_install() else OLD_PAGE_LINUX), status_code=401)
        return HTMLResponse(static_file("index.html").decode(), headers={"Cache-Control": "no-store"})

    @mcp.custom_route("/pair", methods=["GET"])
    async def pair(request: Request) -> Response:
        """A one-time link that pairs a browser, with either of two codes. `decomp serve`'s, shown once in the
        server's terminal, for a browser through an SSH tunnel: it becomes a session cookie for as long as the app
        runs, and the link may be opened on another port than the app's (the tunnel's end on the user's machine:
        sessions.py). And one from Settings or `decomp pair`, for a browser on another computer through `tailscale
        serve`: paired until it's removed in Settings (browsers.py, routes/browsers.py)."""
        host = request.headers.get("host")
        tunnel = app.sessions is not None and sessions.cookie_for(host) is not None
        if not host_ok(request) and not tunnel:
            return JSONResponse({"error": "bad host"}, status_code=403)
        refused = None
        if tunnel:
            try:
                token = app.sessions.spend(request.query_params.get("code", ""))
            except ValueError as e:
                refused = str(e)
            else:
                response = RedirectResponse("/", status_code=303)
                response.set_cookie(sessions.cookie_for(host), token, httponly=True, samesite="strict")
                return response
        if host_ok(request) and (res := browser_routes.redeem(request, app.browsers)) is not None:
            return res
        if refused is not None:
            return Response(refused, status_code=403)
        return HTMLResponse(browser_routes.REFUSED, status_code=400)

    @mcp.custom_route("/api/pair", methods=["POST"])
    async def new_link(request: Request) -> Response:
        """A fresh one-time code, for `decomp serve` run again beside the running one (cli.py): the first link went
        unused for too long, or another browser needs one. Only `decomp`'s own commands ask (the secret from
        server.json), not a paired browser."""
        if request.headers.get("host") not in allowed_hosts:
            return JSONResponse({"error": "bad host"}, status_code=403)
        if not secrets.compare_digest(window.request_token(request), secret) or request.headers.get("x-decomp") != "1":
            return JSONResponse({"error": "only decompdecomp's own commands ask for a link"}, status_code=401)
        if app.sessions is None:
            return JSONResponse({"error": "this decompdecomp has a window of its own: it doesn't pair browsers"},
                                status_code=404)
        return JSONResponse({"code": app.sessions.new_code()})

    @mcp.custom_route("/assets/{name:path}", methods=["GET"])
    async def asset(request: Request) -> Response:
        host = request.headers.get("host")  # (a paired browser asks through its tunnel's port: sessions.py)
        if not host_ok(request) and (app.sessions is None or sessions.cookie_for(host) is None):
            return Response(status_code=403)
        name = request.path_params["name"]
        data = static_file(name)
        if data is None:
            return Response(status_code=404)
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        return Response(data, media_type=ctype, headers={"Cache-Control": "no-cache"})

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "app": "decomp-wtf", "edition": edition.NAME, "version": __version__,
                             "build": build_id})
