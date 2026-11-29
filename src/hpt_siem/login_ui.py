"""Short-lived loopback dashboard for choosing login and entering an API key."""

import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from .login_page import dashboard, elastic_dashboard, submitted
from .model import Error


def open_browser(url, channel, state, deadline):
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise Error("missing_dependency", "Install the project with its [login] extra first.") from None
    from .browser import disable_browser_debugging
    disable_browser_debugging()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                channel=None if channel == "chromium" else channel, headless=False, timeout=15000)
            try:
                context = browser.new_context(accept_downloads=False)
                page = context.new_page()
                page.goto(url, wait_until="load", timeout=15000)
                while state["choice"] is None and time.monotonic() < deadline:
                    if not browser.is_connected() or not context.pages:
                        raise Error("browser_closed", "The login dashboard closed before a method was selected.")
                    page.wait_for_timeout(200)
                if state["choice"] is not None:
                    page.wait_for_timeout(400)
            finally:
                if browser.is_connected():
                    browser.close()
    except PlaywrightError:
        raise Error("browser_unavailable", "Could not open the dedicated login window.") from None


def select(target, mode, timeout, channel="msedge"):
    nonce = secrets.token_urlsafe(32)
    state = {"choice": None, "key": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                             "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def authorized_path(self):
            return (self.path == "/" + nonce and
                    self.headers.get("Host") == f"127.0.0.1:{server.server_port}")

        def do_GET(self):
            if not self.authorized_path():
                self.reply(404, "Not found")
                return
            page = (elastic_dashboard(target, mode, nonce) if mode in {"elastic-api-key", "elastic-bearer"}
                    else dashboard(target, mode, nonce))
            self.reply(200, page)

        def do_POST(self):
            origin = f"http://127.0.0.1:{server.server_port}"
            if not self.authorized_path() or self.headers.get("Origin") != origin:
                self.reply(403, "Forbidden")
                return
            if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
                self.reply(415, "Unsupported form")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if not 0 < length <= 8192:
                self.reply(413, "Form too large")
                return
            params = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"),
                              keep_blank_values=True)
            method = params.get("method", [None])[0]
            key = params.get("key", [None])[0]
            allowed = {"browser", "api-key"} if mode == "choose" else {mode}
            if (params.get("nonce") != [nonce] or method not in allowed or
                    (method != "browser" and not key)):
                self.reply(400, "Invalid form")
                return
            state["choice"], state["key"] = method, key
            self.reply(200, submitted())

    try:
        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            url = f"http://127.0.0.1:{server.server_port}/{nonce}"
            deadline = time.monotonic() + timeout
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                open_browser(url, channel, state, deadline)
            finally:
                server.shutdown()
                worker.join(timeout=5)
    except OSError:
        raise Error("browser_unavailable", "Could not start the local login dashboard.") from None
    if state["choice"] is None:
        raise Error("login_timeout", "No login method was selected before the deadline. The prior session was retained.")
    return state["choice"], state["key"]
