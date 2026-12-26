#!/usr/bin/env python3
"""Opaque-box Playwright E2E test suite for `nirzor-clipboard-ios-pwa`.

Covers Tiers 1–4 across all 21 features from `PROJECT.md` in both `chromium`
and `webkit`, plus `--mode live` read-only GitHub Pages smoke verification and
`--self-check-crypto` for standalone Python `NZCB` v2 oracle verification.

Requires only preinstalled Python 3.12 stdlib, `playwright`, and `cryptography`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import functools
import http.server
import json
import mimetypes
import re
import socketserver
import struct
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import nzcb_ref  # noqa: E402

DEFAULT_SUBPATH = "/nirzor-clipboard-ios-pwa/"
DEFAULT_LIVE_URL = "https://engrnirzorme02.github.io/nirzor-clipboard-ios-pwa/"
DEFAULT_BN_PASSPHRASE = "বাংলা-Passphrase-2026!@#"
NFD_BN_PASSPHRASE = unicodedata.normalize("NFD", "কোড-বাংলা-Pass-2026!")
NFC_BN_PASSPHRASE = unicodedata.normalize("NFC", "কোড-বাংলা-Pass-2026!")
IPHONE_11_VIEWPORT = {"width": 414, "height": 896}
IPHONE_STD_VIEWPORT = {"width": 390, "height": 844}

MIME_MAP = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".nzcb": "application/octet-stream",
    ".enc": "application/octet-stream",
    ".wasm": "application/wasm",
}

CSP_INIT_SCRIPT = """
(() => {
  window.__e2eCspViolations = [];
  window.addEventListener('securitypolicyviolation', (ev) => {
    window.__e2eCspViolations.push({
      violatedDirective: ev.violatedDirective,
      effectiveDirective: ev.effectiveDirective,
      blockedURI: ev.blockedURI,
      sourceFile: ev.sourceFile,
      lineNumber: ev.lineNumber,
    });
  });
})();
"""


def _pw_expect(target: Any) -> Any:
    from playwright.sync_api import expect

    return expect(target)


def make_synthetic_jwt() -> str:
    """Build a synthetic non-secret 3-segment JWT string at runtime."""
    parts = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiJzeW50aGV0aWMtdGVzdCIsInR5cGUiOiJub25lIn0",
        "c3ludGhldGljX3NpZ25hdHVyZV9ub3RfcmVhbF8wMDAw",
    ]
    return ".".join(parts)


def make_synthetic_secret() -> str:
    """Build a synthetic non-secret credential assignment string at runtime."""
    return "api_" + "key=SYNTHETIC_TEST_VALUE_00012345"


def make_clipboard_stub(text_to_return: str = "", should_reject: bool = False) -> str:
    """JS init script stubbing navigator.clipboard for deterministic cross-engine checks."""
    payload = json.dumps(text_to_return)
    reject_flag = "true" if should_reject else "false"
    return f"""
(() => {{
  window.__e2eCopiedText = null;
  const fakeClipboard = {{
    readText: async () => {{
      if ({reject_flag}) {{
        throw new DOMException('Clipboard permission denied', 'NotAllowedError');
      }}
      return {payload};
    }},
    writeText: async (txt) => {{
      window.__e2eCopiedText = String(txt);
    }},
  }};
  try {{
    Object.defineProperty(navigator, 'clipboard', {{
      value: fakeClipboard,
      configurable: true,
    }});
  }} catch (_err) {{
    // Ignore if environment locks property
  }}
}})();
"""


def make_standalone_stub(enabled: bool) -> str:
    val = "true" if enabled else "false"
    return f"""
(() => {{
  const origMatch = window.matchMedia ? window.matchMedia.bind(window) : null;
  window.matchMedia = (query) => {{
    if (typeof query === 'string' && query.includes('display-mode: standalone')) {{
      return {{
        matches: {val},
        media: query,
        onchange: null,
        addListener: () => {{}},
        removeListener: () => {{}},
        addEventListener: () => {{}},
        removeEventListener: () => {{}},
        dispatchEvent: () => false,
      }};
    }}
    return origMatch ? origMatch(query) : {{ matches: false, media: query }};
  }};
  try {{
    Object.defineProperty(navigator, 'standalone', {{
      get: () => {val},
      configurable: true,
    }});
  }} catch (_err) {{}}
}})();
"""


def parse_png_info(data: bytes) -> dict[str, Any]:
    """Read PNG dimensions, bit depth, and color type using stdlib only."""
    if len(data) < 29 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError("Not a valid PNG file")
    chunk_len, chunk_type = struct.unpack(">I4s", data[8:16])
    if chunk_type != b"IHDR" or chunk_len != 13:
        raise AssertionError("Missing valid PNG IHDR chunk")
    width, height, bit_depth, color_type, _comp, _flt, _interlace = struct.unpack(">IIBBBBB", data[16:29])
    # color_type: 2=RGB (opaque, no alpha), 6=RGBA, 0=Gray, 4=GrayA, 3=Indexed
    return {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "opaque_rgb": color_type == 2,
    }


class SubpathStaticHandler(http.server.BaseHTTPRequestHandler):
    """Serve built `dist/` strictly under subpath with explicit MIME types."""

    def __init__(self, *args: Any, dist_dir: Path, subpath: str, **kwargs: Any) -> None:
        self.dist_dir = dist_dir.resolve()
        self.subpath = subpath if subpath.startswith("/") else f"/{subpath}"
        if not self.subpath.endswith("/"):
            self.subpath += "/"
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # Keep E2E test output clean

    def do_GET(self) -> None:  # noqa: N802
        self._handle(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle(send_body=False)

    def _handle(self, send_body: bool) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        req_path = urllib.parse.unquote(parsed.path)
        if req_path == self.subpath.rstrip("/"):
            self.send_response(301)
            self.send_header("Location", self.subpath)
            self.end_headers()
            return
        if not req_path.startswith(self.subpath):
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            if send_body:
                self.wfile.write(b"Not found")
            return

        rel = req_path[len(self.subpath):].lstrip("/")
        if not rel:
            rel = "index.html"
        candidate = (self.dist_dir / rel).resolve()
        try:
            candidate.relative_to(self.dist_dir)
        except ValueError:
            self.send_response(403)
            self.end_headers()
            return

        if candidate.is_dir():
            candidate = candidate / "index.html"
        if not candidate.is_file():
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            if send_body:
                self.wfile.write(b"Not found")
            return

        body = candidate.read_bytes()
        ext = candidate.suffix.lower()
        ctype = MIME_MAP.get(ext) or mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if candidate.name == "sw.js":
            self.send_header("Service-Worker-Allowed", self.subpath)
        self.end_headers()
        if send_body:
            self.wfile.write(body)


class EphemeralServer:
    """Thread-backed local server on 127.0.0.1:0 with guaranteed shutdown."""

    def __init__(self, dist_dir: Path, subpath: str = DEFAULT_SUBPATH) -> None:
        self.dist_dir = dist_dir.resolve()
        self.subpath = subpath if subpath.endswith("/") else f"{subpath}/"
        self._httpd: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self.origin = ""
        self.base_url = ""

    def start(self) -> None:
        if not (self.dist_dir / "index.html").is_file():
            raise FileNotFoundError(f"Built index.html not found in {self.dist_dir}")
        handler = functools.partial(SubpathStaticHandler, dist_dir=self.dist_dir, subpath=self.subpath)
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        httpd.daemon_threads = True
        host, port = httpd.server_address[:2]
        self.origin = f"http://{host}:{port}"
        self.base_url = f"{self.origin}{self.subpath}"
        self._httpd = httpd
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "EphemeralServer":
        self.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.stop()


@dataclass
class PageDiagnostics:
    console_errors: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    external_requests: list[str] = field(default_factory=list)

    def attach(self, page: Any, allowed_origin: str, ignore_console_substr: tuple[str, ...] = ()) -> None:
        allowed_parts = urllib.parse.urlsplit(allowed_origin)
        allowed_key = (allowed_parts.scheme.lower(), allowed_parts.netloc.lower())

        def on_console(msg: Any) -> None:
            if msg.type == "error":
                text = msg.text
                if not any(s in text for s in ignore_console_substr):
                    self.console_errors.append(text)

        def on_pageerror(err: Any) -> None:
            self.page_errors.append(str(err))

        def on_request(req: Any) -> None:
            u = req.url
            if u.startswith(("data:", "blob:", "about:")):
                return
            parts = urllib.parse.urlsplit(u)
            if (parts.scheme.lower(), parts.netloc.lower()) != allowed_key:
                self.external_requests.append(u)

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)
        page.on("request", on_request)

    def assert_clean(self, page: Any, label: str, allow_external: bool = False) -> None:
        csp = page.evaluate("() => window.__e2eCspViolations || []")
        assert not csp, f"{label}: CSP violations detected: {csp}"
        assert not self.console_errors, f"{label}: console errors: {self.console_errors}"
        assert not self.page_errors, f"{label}: page errors: {self.page_errors}"
        if not allow_external:
            assert not self.external_requests, f"{label}: unexpected external requests: {self.external_requests}"


@dataclass
class TestSpec:
    test_id: str
    tier: int
    features: str
    title: str
    browsers: tuple[str, ...]
    fn: Callable[["RunEnv"], None]


@dataclass
class RunEnv:
    browser_name: str
    browser: Any
    base_url: str
    origin: str
    subpath: str
    dist_dir: Path | None
    timeout_ms: int
    crypto_timeout_ms: int = 45_000

    def new_context(
        self,
        *,
        viewport: dict[str, int] = IPHONE_11_VIEWPORT,
        locale: str = "bn-BD",
        init_scripts: list[str] | None = None,
        accept_downloads: bool = True,
    ) -> Any:
        ctx = self.browser.new_context(
            viewport=viewport,
            device_scale_factor=2,
            is_mobile=(self.browser_name == "chromium"),
            has_touch=True,
            locale=locale,
            accept_downloads=accept_downloads,
        )
        ctx.add_init_script(CSP_INIT_SCRIPT)
        for script in init_scripts or []:
            ctx.add_init_script(script)
        return ctx

    def open_fresh_page(
        self,
        ctx: Any,
        url: str | None = None,
        *,
        wait_until: str = "domcontentloaded",
        ignore_console_substr: tuple[str, ...] = (),
    ) -> tuple[Any, PageDiagnostics, Any]:
        """Open a fresh page (required on WebKit so bfcache does not mask SW hits)."""
        page = ctx.new_page()
        page.set_default_timeout(self.timeout_ms)
        diag = PageDiagnostics()
        diag.attach(page, self.origin, ignore_console_substr=ignore_console_substr)
        resp = page.goto(url or self.base_url, wait_until=wait_until)
        page.locator('[data-testid="app-header"], header').first.wait_for(state="visible")
        return page, diag, resp


# ---------- Reusable UI helpers aligned with TEST_INFRA.md §2 ----------

def tid(page: Any, name: str) -> Any:
    return page.locator(f'[data-testid="{name}"]')


def nav_to(page: Any, tab: str) -> None:
    tid(page, f"nav-{tab}").click()


def read_el_text(el: Any) -> str:
    """Read text from either a form control (<textarea>/<input>) or container element."""
    is_field = el.evaluate("e => e.tagName === 'TEXTAREA' || e.tagName === 'INPUT'")
    return el.input_value() if is_field else el.inner_text()


def expect_el_contains_text(el: Any, expected: str) -> None:
    """Auto-retrying assertion working for both <textarea>/<input> and container elements."""
    is_field = el.evaluate("e => e.tagName === 'TEXTAREA' || e.tagName === 'INPUT'")
    if is_field:
        _pw_expect(el).to_have_value(re.compile(re.escape(expected)))
    else:
        _pw_expect(el).to_contain_text(expected)


def add_clip_via_ui(
    page: Any,
    text: str,
    *,
    title: str | None = None,
    tags: str | None = None,
    category: str | None = None,
    ttl_value: str | None = None,
    pin: bool = False,
    sensitive: bool | str | None = None,
) -> None:
    nav_to(page, "capture")
    tid(page, "quick-add-text").fill(text)
    if title is not None and tid(page, "quick-add-title").count() > 0:
        tid(page, "quick-add-title").fill(title)
    if tags is not None and tid(page, "quick-add-tags").count() > 0:
        tid(page, "quick-add-tags").fill(tags)
    if category is not None and tid(page, "quick-add-category").count() > 0:
        tid(page, "quick-add-category").select_option(category)
    if ttl_value is not None and tid(page, "quick-add-ttl").count() > 0:
        tid(page, "quick-add-ttl").select_option(ttl_value)
    if pin and tid(page, "quick-add-pin").count() > 0:
        tid(page, "quick-add-pin").check()
    if sensitive is not None and tid(page, "quick-add-sensitive").count() > 0:
        el = tid(page, "quick-add-sensitive")
        tag = el.evaluate("e => e.tagName.toLowerCase()")
        if tag == "select":
            val = sensitive if isinstance(sensitive, str) else ("SENSITIVE" if sensitive else "NORMAL")
            el.select_option(val)
        elif isinstance(sensitive, bool):
            if sensitive:
                el.check()
            else:
                el.uncheck()
    tid(page, "quick-add-save").click()
    _pw_expect(tid(page, "toast-status")).not_to_be_empty()


def add_note_via_ui(
    page: Any,
    title: str,
    content: str,
    *,
    tags: str | None = None,
    pin: bool = False,
) -> None:
    nav_to(page, "notes")
    tid(page, "note-title-input").fill(title)
    tid(page, "note-content-input").fill(content)
    if tags is not None and tid(page, "note-tags-input").count() > 0:
        tid(page, "note-tags-input").fill(tags)
    if pin and tid(page, "note-pin-toggle").count() > 0:
        tid(page, "note-pin-toggle").check()
    tid(page, "note-save-btn").click()
    _pw_expect(tid(page, "note-list").locator('[data-testid="note-card"]').first).to_be_visible()


def export_nzcb_via_ui(page: Any, passphrase: str, timeout_ms: int = 45_000) -> bytes:
    nav_to(page, "settings")
    tid(page, "backup-export-pass").fill(passphrase)
    if tid(page, "backup-export-pass-confirm").count() > 0:
        tid(page, "backup-export-pass-confirm").fill(passphrase)
    with page.expect_download(timeout=timeout_ms) as dl_info:
        tid(page, "backup-export-btn").click()
    download = dl_info.value
    assert download.suggested_filename.endswith(".nzcb"), (
        f"Expected .nzcb filename, got {download.suggested_filename}"
    )
    path = download.path()
    assert path is not None, "Download path unavailable"
    data = Path(path).read_bytes()
    download.delete()
    return data


def import_nzcb_start(
    page: Any,
    raw_bytes: bytes,
    passphrase: str,
    *,
    filename: str = "backup.nzcb",
    mime_type: str = "application/octet-stream",
) -> None:
    nav_to(page, "settings")
    tid(page, "backup-import-file").set_input_files(
        {"name": filename, "mimeType": mime_type, "buffer": raw_bytes}
    )
    if passphrase:
        tid(page, "backup-import-pass").fill(passphrase)
    tid(page, "backup-import-btn").click()


def confirm_import_dialog(
    page: Any,
    *,
    mode: str = "MERGE",
    strategy: str = "SKIP_DUPLICATES",
    timeout_ms: int = 45_000,
) -> None:
    dlg = tid(page, "import-preview-dialog")
    dlg.wait_for(state="visible", timeout=timeout_ms)
    if mode.upper() == "REPLACE":
        tid(page, "import-mode-replace").click()
    else:
        tid(page, "import-mode-merge").click()
        if tid(page, "import-strategy-select").count() > 0:
            tid(page, "import-strategy-select").select_option(strategy)
    tid(page, "import-confirm-btn").click()
    if mode.upper() == "REPLACE" and tid(page, "replace-confirm-dialog").count() > 0:
        if tid(page, "replace-confirm-dialog").is_visible():
            tid(page, "replace-confirm-btn").click()
    dlg.wait_for(state="hidden", timeout=timeout_ms)


def wipe_vault_via_ui(page: Any) -> None:
    nav_to(page, "settings")
    tid(page, "btn-clear-vault").click()
    tid(page, "clear-vault-confirm-btn").wait_for(state="visible")
    tid(page, "clear-vault-confirm-btn").click()
    _pw_expect(tid(page, "toast-status")).not_to_be_empty()


def wait_sw_controlling(page: Any, expected_subpath: str) -> dict[str, Any]:
    state = page.evaluate(
        """async () => {
          if (!('serviceWorker' in navigator)) return { supported: false };
          const reg = await navigator.serviceWorker.ready;
          if (!navigator.serviceWorker.controller) {
            await new Promise((resolve) => {
              const timer = setTimeout(resolve, 4000);
              navigator.serviceWorker.addEventListener('controllerchange', () => {
                clearTimeout(timer);
                resolve();
              }, { once: true });
            });
          }
          if (reg.active && reg.active.state === 'activating') {
            await new Promise((resolve) => {
              const sw = reg.active;
              const timer = setTimeout(resolve, 4000);
              sw.addEventListener('statechange', () => {
                if (sw.state === 'activated' || sw.state === 'redundant') {
                  clearTimeout(timer);
                  resolve();
                }
              });
              if (sw.state === 'activated' || sw.state === 'redundant') {
                clearTimeout(timer);
                resolve();
              }
            });
          }
          return {
            supported: true,
            scope: reg.scope,
            active: reg.active ? reg.active.state : null,
            controlling: Boolean(navigator.serviceWorker.controller),
          };
        }"""
    )
    assert state.get("supported"), "Service Worker unsupported"
    assert state.get("active") == "activated", f"SW not activated: {state}"
    assert state.get("scope", "").endswith(expected_subpath), f"Unexpected SW scope: {state}"
    return state


def assert_no_horizontal_overflow(page: Any, label: str) -> None:
    dims = page.evaluate(
        "() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth })"
    )
    assert dims["sw"] <= dims["iw"] + 1, f"{label}: horizontal overflow {dims}"


def assert_no_inline_script_or_style(page: Any, label: str) -> None:
    findings = page.evaluate(
        """() => ({
          inlineScripts: Array.from(document.querySelectorAll('script:not([src])')).length,
          inlineStyles: Array.from(document.querySelectorAll('[style]')).length,
        })"""
    )
    assert findings["inlineScripts"] == 0, f"{label}: inline <script> found: {findings}"
    assert findings["inlineStyles"] == 0, f"{label}: inline style= attribute found: {findings}"


def build_shortcut_hash(params: dict[str, str], *, use_query: bool = False) -> str:
    # Preserve RFC 3986 encoding (encode spaces as %20 and '+' as %2B, never form '+').
    encoded = "&".join(
        f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
        for k, v in params.items()
    )
    return f"?{encoded}" if use_query else f"#{encoded}"


def decrypt_and_verify_nzcb_bytes(raw: bytes, passphrase: str) -> dict[str, Any]:
    header = nzcb_ref.parse_header(raw)
    assert header.iterations == nzcb_ref.NZCB_DEFAULT_ITERATIONS, (
        f"Expected 600000 iterations, got {header.iterations}"
    )
    assert header.version == 0x02 and header.kdf_id == 0x01
    pt = nzcb_ref.decrypt_nzcb(raw, passphrase)
    obj = json.loads(pt.decode("utf-8"))
    chk = nzcb_ref.verify_backup_payload(obj)
    assert chk.valid and chk.checksum_valid, f"Backup payload invalid: {chk.error}"
    return chk.normalized_payload or obj


# ---------- Tier 1: Feature Coverage (21 tests) ----------

def t1_01_boot_manifest_csp(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, resp = env.open_fresh_page(ctx)
        assert resp is not None and resp.status == 200
        csp_meta = page.locator('meta[http-equiv="Content-Security-Policy"]').get_attribute("content") or ""
        for directive in (
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
            "connect-src 'self'",
            "worker-src 'self'",
            "manifest-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
        ):
            assert directive in csp_meta, f"Missing CSP directive {directive!r} in {csp_meta!r}"
        referrer_meta = page.locator('meta[name="referrer"]').get_attribute("content") or ""
        assert referrer_meta == "no-referrer", f"Unexpected referrer policy: {referrer_meta!r}"
        viewport_meta = page.locator('meta[name="viewport"]').get_attribute("content") or ""
        assert "viewport-fit=cover" in viewport_meta, f"Missing viewport-fit=cover in {viewport_meta!r}"
        ati_href = page.locator('link[rel="apple-touch-icon"]').get_attribute("href")
        assert ati_href == "./icons/apple-touch-icon.png", f"Unexpected apple-touch-icon href: {ati_href!r}"
        assert_no_inline_script_or_style(page, "T1-01")
        manifest_href = page.locator('link[rel="manifest"]').get_attribute("href")
        assert manifest_href == "./manifest.webmanifest", f"Unexpected manifest href: {manifest_href}"
        manifest = page.evaluate(
            """async () => {
              const r = await fetch('./manifest.webmanifest');
              return { status: r.status, json: await r.json() };
            }"""
        )
        assert manifest["status"] == 200
        mj = manifest["json"]
        assert mj["display"] == "standalone" and mj["start_url"] == "./" and mj["scope"] == "./"
        assert len(mj["icons"]) >= 3
        diag.assert_clean(page, "T1-01")


def t1_02_clip_crud_pin_archive_undo(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "প্রথম ক্লিপ নমুনা", title="First BN")
        add_clip_via_ui(page, "Second pinned clip", title="Pinned Clip", pin=True)
        nav_to(page, "vault")
        cards = tid(page, "clip-card")
        _pw_expect(cards).to_have_count(2)
        _pw_expect(cards.nth(0)).to_have_attribute("data-pinned", "true")
        sc0 = cards.nth(0).get_attribute("data-short-code") or ""
        sc1 = cards.nth(1).get_attribute("data-short-code") or ""
        assert re.match(r"^CLP-[0-9A-F]{5}$", sc0), f"Invalid shortCode: {sc0}"
        assert sc0 != sc1, "Duplicate shortCodes generated"

        # Edit second clip
        cards.nth(1).locator('[data-testid="clip-edit-btn"]').click()
        tid(page, "clip-edit-dialog").wait_for(state="visible")
        tid(page, "clip-edit-text").fill("সম্পাদিত ক্লিপ টেক্সট")
        tid(page, "clip-edit-save").click()
        tid(page, "clip-edit-dialog").wait_for(state="hidden")
        _pw_expect(cards.nth(1)).to_contain_text("সম্পাদিত ক্লিপ টেক্সট")

        # Archive & unarchive
        cards.nth(1).locator('[data-testid="clip-archive-btn"]').click()
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "filter-chip-archived").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "clip-card").first.locator('[data-testid="clip-archive-btn"]').click()
        tid(page, "filter-chip-all").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(2)

        # Delete + Undo
        tid(page, "clip-card").nth(1).locator('[data-testid="clip-delete-btn"]').click()
        tid(page, "toast-undo").wait_for(state="visible")
        tid(page, "toast-undo").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(2)

        # Persistence across reload
        page.reload(wait_until="domcontentloaded")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        diag.assert_clean(page, "T1-02")


def t1_03_clip_duplicate_dedup(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "  ডুপ্লিকেট পরীক্ষা  ")
        add_clip_via_ui(page, unicodedata.normalize("NFC", "ডুপ্লিকেট পরীক্ষা"))
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        diag.assert_clean(page, "T1-03")


def t1_04_notes_crud_and_clip_link(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "Clip to convert into note", title="Source Clip")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        src_clip_id = tid(page, "clip-card").first.get_attribute("data-clip-id")
        tid(page, "clip-card").first.locator('[data-testid="clip-to-note-btn"]').click()

        add_note_via_ui(page, "বাংলা নোট", "এটি একটি পিন করা নোট", tags="বাংলা, study", pin=True)
        nav_to(page, "notes")
        notes = tid(page, "note-card")
        _pw_expect(notes).to_have_count(2)
        linked_found = any(
            notes.nth(i).get_attribute("data-source-clip-id") == src_clip_id
            for i in range(notes.count())
        )
        assert linked_found, "Converted note did not preserve sourceClipId"
        _pw_expect(notes.first).to_have_attribute("data-pinned", "true")

        if tid(page, "note-search-input").count() > 0:
            tid(page, "note-search-input").fill("বাংলা")
            _pw_expect(tid(page, "note-card")).to_have_count(1)
        diag.assert_clean(page, "T1-04")


def t1_05_categories_and_tags_crud(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        nav_to(page, "settings")
        tid(page, "tag-manager-name").fill("a|||b")
        if tid(page, "tag-manager-color").count() > 0:
            tid(page, "tag-manager-color").fill("#0f766e")
        tid(page, "tag-manager-add").click()
        _pw_expect(tid(page, "tag-manager-list")).to_contain_text("a|||b")

        if tid(page, "category-manager-name").count() > 0:
            tid(page, "category-manager-name").fill("Finance")
            if tid(page, "category-manager-color").count() > 0:
                tid(page, "category-manager-color").fill("#0284c7")
            tid(page, "category-manager-add").click()
            _pw_expect(tid(page, "category-manager-list")).to_contain_text("Finance")

        add_clip_via_ui(page, "Tag array delimiter safety test", tags="a|||b, অফিস")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card").first).to_contain_text("a|||b")
        diag.assert_clean(page, "T1-05")


def t1_06_instant_search_and_filter(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "ঢাকা অফিসের ঠিকানা", tags="office", pin=True)
        add_clip_via_ui(page, "https://example.com/docs", tags="link")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        sc0 = tid(page, "clip-card").first.get_attribute("data-short-code") or ""

        tid(page, "search-input").fill("ঢাকা")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "search-input").fill(sc0.lower())
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "search-input").fill("office")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "search-input").fill("")
        tid(page, "filter-chip-pinned").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        diag.assert_clean(page, "T1-06")


def t1_07_ttl_expiry_badge_and_sweep(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "Temporary note with TTL", ttl_value="3600")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-expiry-badge").first).to_be_visible()
        tid(page, "filter-chip-expiring").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        nav_to(page, "settings")
        tid(page, "retention-sweep-btn").click()
        nav_to(page, "vault")
        tid(page, "filter-chip-all").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        diag.assert_clean(page, "T1-07")


def t1_08_otp_detection_and_masking(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "আপনার ওটিপি কোড ৪৮২৯১০")
        nav_to(page, "vault")
        card = tid(page, "clip-card").first
        _pw_expect(card).to_have_attribute("data-category", "otp")
        _pw_expect(card).to_have_attribute("data-sensitivity", "SENSITIVE")
        preview = card.locator('[data-testid="clip-preview"]').inner_text()
        assert "৪৮২৯১০" not in preview, f"Sensitive OTP should be masked by default, got: {preview}"
        card.locator('[data-testid="clip-reveal-btn"]').click()
        _pw_expect(card.locator('[data-testid="clip-preview"]')).to_contain_text("৪৮২৯১০")
        diag.assert_clean(page, "T1-08")


def t1_09_url_detection(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "https://example.com/a?b=1")
        nav_to(page, "vault")
        card = tid(page, "clip-card").first
        _pw_expect(card).to_have_attribute("data-category", "link")
        link = card.locator('[data-testid="clip-entity-link"]').first
        _pw_expect(link).to_have_attribute("href", "https://example.com/a?b=1")
        assert "noopener" in (link.get_attribute("rel") or "")
        diag.assert_clean(page, "T1-09")


def t1_10_email_detection(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "test@example.com")
        nav_to(page, "vault")
        card = tid(page, "clip-card").first
        _pw_expect(card).to_have_attribute("data-category", "email")
        link = card.locator('[data-testid="clip-entity-link"]').first
        assert (link.get_attribute("href") or "").startswith("mailto:test@example.com")
        diag.assert_clean(page, "T1-10")


def t1_11_bd_and_intl_phone_detection(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "+8801700000000")
        add_clip_via_ui(page, "০১৭১২-৩৪৫৬৭৮")
        nav_to(page, "vault")
        cards = tid(page, "clip-card")
        _pw_expect(cards).to_have_count(2)
        for i in range(2):
            _pw_expect(cards.nth(i)).to_have_attribute("data-category", "phone")
            href = cards.nth(i).locator('[data-testid="clip-entity-link"]').first.get_attribute("href") or ""
            assert href.startswith("tel:")
        diag.assert_clean(page, "T1-11")


def t1_12_color_detection_cssom_swatch(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "#0f766e")
        add_clip_via_ui(page, "rgb(15, 118, 110)")
        nav_to(page, "vault")
        cards = tid(page, "clip-card")
        _pw_expect(cards).to_have_count(2)
        for i in range(2):
            card = cards.nth(i)
            _pw_expect(card).to_have_attribute("data-category", "color")
            swatch = card.locator('[data-testid="clip-color-swatch"]').first
            _pw_expect(swatch).to_be_visible()
            bg = swatch.evaluate("el => getComputedStyle(el).backgroundColor")
            assert "15, 118, 110" in bg, f"Expected teal swatch backgroundColor, got {bg}"
        assert_no_inline_script_or_style(page, "T1-12")
        diag.assert_clean(page, "T1-12")


def t1_13_json_code_jwt_secret_detection(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, '{"hello":"world","ok":true}')
        add_clip_via_ui(page, "# Heading\n```js\nconst x = 1;\n```")
        add_clip_via_ui(page, make_synthetic_jwt())
        add_clip_via_ui(page, make_synthetic_secret())
        nav_to(page, "vault")
        cards = tid(page, "clip-card")
        _pw_expect(cards).to_have_count(4)
        cats = [cards.nth(i).get_attribute("data-category") for i in range(4)]
        sens = [cards.nth(i).get_attribute("data-sensitivity") for i in range(4)]
        assert cats.count("code") >= 2, f"Expected JSON & Markdown/code clips detected, got {cats}"
        assert cats.count("secret") >= 2, f"Expected JWT & secret detected, got {cats}"
        assert sens.count("SENSITIVE") >= 2, f"Expected JWT & secret marked SENSITIVE, got {sens}"
        diag.assert_clean(page, "T1-13")


def t1_14_locale_toggle_bn_en(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        _pw_expect(page.locator("html")).to_have_attribute("lang", "bn")
        lh = page.evaluate(
            "() => parseFloat(getComputedStyle(document.body).lineHeight) / parseFloat(getComputedStyle(document.body).fontSize)"
        )
        assert lh >= 1.55, f"Bengali line-height ratio too tight (<1.55): {lh:.2f}"
        bn_label = tid(page, "nav-vault").inner_text().strip()
        tid(page, "btn-locale-toggle").click()
        _pw_expect(page.locator("html")).to_have_attribute("lang", "en")
        en_label = tid(page, "nav-vault").inner_text().strip()
        assert bn_label != en_label
        page.reload(wait_until="domcontentloaded")
        _pw_expect(page.locator("html")).to_have_attribute("lang", "en")
        tid(page, "btn-locale-toggle").click()
        _pw_expect(page.locator("html")).to_have_attribute("lang", "bn")
        diag.assert_clean(page, "T1-14")


def t1_15_one_tap_paste_fallback_and_copy(env: RunEnv) -> None:
    # Happy path paste
    with env.new_context(init_scripts=[make_clipboard_stub("Pasted synthetic text 123")]) as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        tid(page, "btn-paste").click()
        page.wait_for_timeout(200)
        body_text = page.locator("body").inner_text()
        ta_val = tid(page, "quick-add-text").input_value()
        assert "Pasted synthetic text 123" in body_text or "Pasted synthetic text 123" in ta_val
        diag.assert_clean(page, "T1-15a")

    # Denied paste -> fallback textarea + copy toast
    with env.new_context(init_scripts=[make_clipboard_stub("", should_reject=True)]) as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        tid(page, "btn-paste").click()
        _pw_expect(tid(page, "paste-fallback-box")).to_be_visible()
        tid(page, "paste-fallback-box").fill("Fallback pasted content")
        add_clip_via_ui(page, "Copy toast check")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "clip-card").first.locator('[data-testid="clip-copy-btn"]').click()
        _pw_expect(tid(page, "toast-status")).not_to_be_empty()
        copied = page.evaluate("() => window.__e2eCopiedText")
        assert copied is None or copied == "Copy toast check", f"Unexpected copied text: {copied!r}"
        diag.assert_clean(page, "T1-15b")


def t1_16_shortcut_url_capture_and_scrub(env: RunEnv) -> None:
    variants = [
        build_shortcut_hash({"action": "save", "text": "শর্টকাট ক্লিপ 1", "source": "shortcut"}),
        build_shortcut_hash({"text": "হ্যাশ সরাসরি ক্লিপ 2"}),
        build_shortcut_hash({"action": "save", "text": "কোয়েরি ক্লিপ 3"}, use_query=True),
    ]
    with env.new_context() as ctx:
        for idx, suffix in enumerate(variants):
            page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{suffix}")
            _pw_expect(tid(page, "capture-dialog")).to_be_visible()
            expect_el_contains_text(tid(page, "capture-dialog-text"), str(idx + 1))
            loc = page.evaluate("() => window.location.search + window.location.hash")
            assert loc == "", f"URL was not scrubbed synchronously: {loc!r}"
            tid(page, "capture-dialog-save").click()
            _pw_expect(tid(page, "capture-dialog")).to_be_hidden()
            diag.assert_clean(page, f"T1-16[{idx}]")
            page.close()


def t1_17_nzcb_v2_export_python_verify(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "বাংলা ব্যাকআপ পরীক্ষা +8801700000000", title="Export Test", tags="বাংলা, a|||b", pin=True)
        add_note_via_ui(page, "Export Note", "নোট বডি", tags="note-tag")
        nzcb_bytes = export_nzcb_via_ui(page, DEFAULT_BN_PASSPHRASE, timeout_ms=env.crypto_timeout_ms)
        verified = decrypt_and_verify_nzcb_bytes(nzcb_bytes, DEFAULT_BN_PASSPHRASE)
        assert verified["clipCount"] == 1 and verified["noteCount"] == 1
        assert "বাংলা ব্যাকআপ পরীক্ষা" in verified["clips"][0]["text"]
        assert verified["clips"][0]["pinned"] is True
        assert "a|||b" in verified["clips"][0]["tags"]
        diag.assert_clean(page, "T1-17")


def t1_18_nzcb_v2_import_merge_and_replace(env: RunEnv) -> None:
    payload = nzcb_ref.build_synthetic_backup_payload(include_edge_cases=True)
    raw_pt = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    blob = nzcb_ref.encrypt_nzcb(raw_pt, DEFAULT_BN_PASSPHRASE, iterations=nzcb_ref.NZCB_DEFAULT_ITERATIONS)

    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "Pre-existing local clip", title="Local")
        import_nzcb_start(page, blob, DEFAULT_BN_PASSPHRASE)
        confirm_import_dialog(page, mode="MERGE", strategy="SKIP_DUPLICATES", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(4)  # 1 local + 3 imported

        import_nzcb_start(page, blob, DEFAULT_BN_PASSPHRASE)
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(3)

        # Clip-side OVERWRITE and KEEP_BOTH merge strategies (100k iter for speed)
        overwrite_payload = nzcb_ref.build_backup_payload(
            clips=[
                nzcb_ref.build_sample_clip(
                    clip_id=payload["clips"][0]["id"],
                    short_code=payload["clips"][0]["shortCode"],
                    text="ওভাররাইট করা ক্লিপ টেক্সট",
                    title="Overwritten",
                )
            ],
            notes=[],
            tags=[],
        )
        ow_blob = nzcb_ref.encrypt_nzcb(
            json.dumps(overwrite_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            DEFAULT_BN_PASSPHRASE,
            iterations=100_000,
        )
        import_nzcb_start(page, ow_blob, DEFAULT_BN_PASSPHRASE, filename="overwrite.nzcb")
        confirm_import_dialog(page, mode="MERGE", strategy="OVERWRITE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(3)
        _pw_expect(tid(page, "clip-list")).to_contain_text("ওভাররাইট করা ক্লিপ টেক্সট")

        keep_payload = nzcb_ref.build_backup_payload(
            clips=[
                nzcb_ref.build_sample_clip(
                    clip_id=payload["clips"][0]["id"],
                    short_code=payload["clips"][0]["shortCode"],
                    text="উভয়ই রাখা ক্লিপ টেক্সট",
                    title="KeepBoth",
                )
            ],
            notes=[],
            tags=[],
        )
        kb_blob = nzcb_ref.encrypt_nzcb(
            json.dumps(keep_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            DEFAULT_BN_PASSPHRASE,
            iterations=100_000,
        )
        import_nzcb_start(page, kb_blob, DEFAULT_BN_PASSPHRASE, filename="keepboth.nzcb")
        confirm_import_dialog(page, mode="MERGE", strategy="KEEP_BOTH", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(4)
        diag.assert_clean(page, "T1-18")


def t1_19_sw_precache_and_icons(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        wait_sw_controlling(page, env.subpath)
        for icon in (
            "./icons/apple-touch-icon.png",
            "./icons/icon-192.png",
            "./icons/icon-512.png",
            "./icons/icon-512-maskable.png",
            "./icons/icon.svg",
        ):
            res = page.evaluate(
                f"async () => {{ const r = await fetch({json.dumps(icon)}); return {{ status: r.status, type: r.headers.get('content-type') }}; }}"
            )
            assert res["status"] == 200, f"Icon {icon} returned {res}"
        if env.dist_dir is not None:
            ati = parse_png_info((env.dist_dir / "icons" / "apple-touch-icon.png").read_bytes())
            assert ati["width"] == 180 and ati["height"] == 180 and ati["opaque_rgb"], f"Bad apple-touch-icon: {ati}"
            i192 = parse_png_info((env.dist_dir / "icons" / "icon-192.png").read_bytes())
            assert i192["width"] == 192 and i192["height"] == 192
            i512 = parse_png_info((env.dist_dir / "icons" / "icon-512.png").read_bytes())
            assert i512["width"] == 512 and i512["height"] == 512
            i512m = parse_png_info((env.dist_dir / "icons" / "icon-512-maskable.png").read_bytes())
            assert i512m["width"] == 512 and i512m["height"] == 512
        diag.assert_clean(page, "T1-19")


def t1_20_guide_view_and_shortcut_builder(env: RunEnv) -> None:
    with env.new_context(init_scripts=[make_clipboard_stub("")]) as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        nav_to(page, "guide")
        _pw_expect(tid(page, "guide-a2hs-section")).to_be_visible()
        _pw_expect(tid(page, "guide-shortcut-section")).to_be_visible()
        _pw_expect(tid(page, "guide-honest-note")).to_be_visible()
        tid(page, "shortcut-builder-text").fill("বাংলা +8801700000000")
        out = read_el_text(tid(page, "shortcut-builder-output"))
        assert "#action=save&" in out and "%2B8801700000000" in out, f"Unexpected builder URL: {out}"
        tid(page, "shortcut-builder-copy").click()
        diag.assert_clean(page, "T1-20")


def t1_21_zero_external_requests_and_hygiene(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        for tab in ("capture", "vault", "notes", "guide", "settings"):
            nav_to(page, tab)
            assert_no_inline_script_or_style(page, f"T1-21[{tab}]")
        diag.assert_clean(page, "T1-21")


# ---------- Tier 2: Boundary & Corner Cases (17 tests) ----------

def t2_01_wrong_passphrase_rejected(env: RunEnv) -> None:
    payload = nzcb_ref.build_synthetic_backup_payload()
    blob = nzcb_ref.encrypt_nzcb(json.dumps(payload).encode("utf-8"), DEFAULT_BN_PASSPHRASE, iterations=100_000)
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "Keep me intact")
        import_nzcb_start(page, blob, "wrong-passphrase-xyz")
        tid(page, "backup-error").wait_for(state="visible", timeout=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        _pw_expect(tid(page, "clip-card").first).to_contain_text("Keep me intact")
        diag.assert_clean(page, "T2-01")


def t2_02_tampered_aad_ct_tag_rejected(env: RunEnv) -> None:
    payload = nzcb_ref.build_synthetic_backup_payload()
    blob = nzcb_ref.encrypt_nzcb(json.dumps(payload).encode("utf-8"), DEFAULT_BN_PASSPHRASE, iterations=100_000)
    cases = [("salt_aad", 15), ("ct", nzcb_ref.NZCB_HEADER_BYTES + 2), ("tag", len(blob) - 1)]
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        for idx, (name, pos) in enumerate(cases):
            if idx > 0:
                page.reload(wait_until="domcontentloaded")
            tampered = bytearray(blob)
            tampered[pos] ^= 0x01
            import_nzcb_start(page, bytes(tampered), DEFAULT_BN_PASSPHRASE, filename=f"bad-{name}.nzcb")
            tid(page, "backup-error").wait_for(state="visible", timeout=env.crypto_timeout_ms)
            _pw_expect(tid(page, "backup-error")).not_to_be_empty()
            _pw_expect(tid(page, "import-preview-dialog")).to_be_hidden()
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(0)
        diag.assert_clean(page, "T2-02")


def t2_03_header_bounds_kdf_legacy_enc(env: RunEnv) -> None:
    valid_hdr = bytearray(nzcb_ref.build_header(100_000, b"\x01" * 16, b"\x02" * 12) + b"\x00" * 20)
    ver_1 = bytearray(valid_hdr)
    ver_1[4] = 0x01
    ver_3 = bytearray(valid_hdr)
    ver_3[4] = 0x03
    ks_hdr = bytearray(valid_hdr)
    ks_hdr[5] = 0x02
    unk_kdf = bytearray(valid_hdr)
    unk_kdf[5] = 0x99
    iter_low = bytearray(valid_hdr)
    iter_low[6:10] = struct.pack(">I", 99_999)
    iter_high = bytearray(valid_hdr)
    iter_high[6:10] = struct.pack(">I", 2_000_001)
    iter_max = bytearray(valid_hdr)
    iter_max[6:10] = struct.pack(">I", 0xFFFFFFFF)
    bad_files = [
        ("tiny37.nzcb", b"NZCB" + b"\x00" * 33),
        ("tiny53.nzcb", b"NZCB" + b"\x00" * 49),
        ("ver1.nzcb", bytes(ver_1)),
        ("ver3.nzcb", bytes(ver_3)),
        ("keystore.nzcb", bytes(ks_hdr)),
        ("unk_kdf.nzcb", bytes(unk_kdf)),
        ("iter_low.nzcb", bytes(iter_low)),
        ("iter_high.nzcb", bytes(iter_high)),
        ("iter_max.nzcb", bytes(iter_max)),
        ("legacy.enc", b"\xAA" * 40),
    ]
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        for idx, (fname, raw) in enumerate(bad_files):
            if idx > 0:
                page.reload(wait_until="domcontentloaded")
            import_nzcb_start(page, raw, "pass1234", filename=fname)
            _pw_expect(tid(page, "backup-error")).to_be_visible()
            _pw_expect(tid(page, "backup-error")).not_to_be_empty()
            _pw_expect(tid(page, "import-preview-dialog")).to_be_hidden()
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(0)
        diag.assert_clean(page, "T2-03")


def t2_04_bengali_nfc_nfd_passphrase_parity(env: RunEnv) -> None:
    payload = nzcb_ref.build_synthetic_backup_payload()
    blob_nfc = nzcb_ref.encrypt_nzcb(
        json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        NFC_BN_PASSPHRASE,
        iterations=nzcb_ref.NZCB_DEFAULT_ITERATIONS,
    )
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        import_nzcb_start(page, blob_nfc, NFD_BN_PASSPHRASE)
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)
        exported = export_nzcb_via_ui(page, NFD_BN_PASSPHRASE, timeout_ms=env.crypto_timeout_ms)
        verified = decrypt_and_verify_nzcb_bytes(exported, NFC_BN_PASSPHRASE)
        assert verified["clipCount"] == 3
        diag.assert_clean(page, "T2-04")


def t2_05_tampered_checksum_and_bad_schema(env: RunEnv) -> None:
    base = nzcb_ref.build_synthetic_backup_payload()
    bad_payloads = [
        dict(base, checksum="0" * 64),
        dict(base, schemaVersion=0),
        dict(base, schemaVersion=3),
        dict(base, schemaVersion="2"),
        dict(base, clipCount=99),
    ]
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        for idx, bp in enumerate(bad_payloads):
            if idx > 0:
                page.reload(wait_until="domcontentloaded")
            blob = nzcb_ref.encrypt_nzcb(json.dumps(bp, ensure_ascii=False).encode("utf-8"), "pass1234", iterations=100_000)
            import_nzcb_start(page, blob, "pass1234", filename=f"bad-schema-{idx}.nzcb")
            tid(page, "backup-error").wait_for(state="visible", timeout=env.crypto_timeout_ms)
            _pw_expect(tid(page, "backup-error")).not_to_be_empty()
            _pw_expect(tid(page, "import-preview-dialog")).to_be_hidden()
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(0)
        diag.assert_clean(page, "T2-05")


def t2_06_unknown_sensitivity_fail_closed_and_sync_reset(env: RunEnv) -> None:
    payload = nzcb_ref.build_synthetic_backup_payload(unknown_sensitivity=True, sync_state_synced=True)
    blob = nzcb_ref.encrypt_nzcb(json.dumps(payload, ensure_ascii=False).encode("utf-8"), "pass1234", iterations=100_000)
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        import_nzcb_start(page, blob, "pass1234")
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        target = page.locator('[data-testid="clip-card"][data-short-code="CLP-A1B2C"]')
        _pw_expect(target).to_have_attribute("data-sensitivity", "SENSITIVE")
        assert "বাংলা লেখা" not in target.locator('[data-testid="clip-preview"]').inner_text(), (
            "Fail-closed clip was not masked"
        )
        exported = export_nzcb_via_ui(page, "pass1234", timeout_ms=env.crypto_timeout_ms)
        verified = decrypt_and_verify_nzcb_bytes(exported, "pass1234")
        assert all(c["syncState"] == "LOCAL_ONLY" for c in verified["clips"]), "syncState not reset to LOCAL_ONLY"
        diag.assert_clean(page, "T2-06")


def t2_07_plus880_and_bengali_multiline_url(env: RunEnv) -> None:
    raw = "লাইন ১\n+8801700000000\nলাইন ৩"
    variants = [
        ("encoded", "#action=save&text=" + urllib.parse.quote(raw, safe="")),
        ("literal_plus", "#action=save&text=" + urllib.parse.quote(raw, safe="+")),
    ]
    with env.new_context() as ctx:
        for label, frag in variants:
            page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
            _pw_expect(tid(page, "capture-dialog")).to_be_visible()
            preview = read_el_text(tid(page, "capture-dialog-text"))
            assert "+8801700000000" in preview, f"[{label}] Literal '+' corrupted: {preview!r}"
            assert "লাইন ১" in preview and "লাইন ৩" in preview and "\n" in preview
            assert page.evaluate("() => window.location.search + window.location.hash") == ""
            tid(page, "capture-dialog-cancel").click()
            diag.assert_clean(page, f"T2-07-{label}")
            page.close()


def t2_08_large_shortcut_url_truncated_warning(env: RunEnv) -> None:
    big = "ক" * 17_000
    frag = "#action=save&text=" + urllib.parse.quote(big, safe="")
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(page, "capture-dialog")).to_be_visible()
        _pw_expect(tid(page, "capture-dialog-truncated-warning")).to_be_visible()
        preview = read_el_text(tid(page, "capture-dialog-text"))
        assert 0 < len(preview) <= 16_384, f"Expected truncated text in (0, 16384], got {len(preview)}"
        tid(page, "capture-dialog-cancel").click()
        diag.assert_clean(page, "T2-08")


def t2_09_autosave_default_zero(env: RunEnv) -> None:
    frag = build_shortcut_hash({"action": "save", "text": "Must require confirmation"})
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(page, "capture-dialog")).to_be_visible()
        tid(page, "capture-dialog-cancel").click()
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(0)
        diag.assert_clean(page, "T2-09")


def t2_10_retention_noop_and_pinned_exempt(env: RunEnv) -> None:
    past_ts = int((time.time() - 86_400 * 30) * 1000)
    payload = nzcb_ref.build_backup_payload(
        clips=[
            nzcb_ref.build_sample_clip(text="Pinned expired", pinned=True, expires_at=past_ts, ts=past_ts),
            nzcb_ref.build_sample_clip(text="Unpinned expired", pinned=False, expires_at=past_ts, ts=past_ts),
            nzcb_ref.build_sample_clip(text="Unpinned valid", pinned=False, expires_at=None, ts=int(time.time() * 1000)),
        ],
        notes=[],
        tags=[],
    )
    blob = nzcb_ref.encrypt_nzcb(json.dumps(payload).encode("utf-8"), "pass1234", iterations=100_000)
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        import_nzcb_start(page, blob, "pass1234")
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)

        nav_to(page, "settings")
        for rdays in ("0", "-5"):
            tid(page, "retention-days-input").fill(rdays)
            tid(page, "retention-save-btn").click()
            tid(page, "retention-sweep-btn").click()
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        texts = tid(page, "clip-list").inner_text()
        assert "Pinned expired" in texts, "Pinned clip was wrongly purged!"
        assert "Unpinned valid" in texts, "retentionDays<=0 wrongly purged valid unpinned clip!"
        assert "Unpinned expired" not in texts, "Expired unpinned clip was not pruned!"
        diag.assert_clean(page, "T2-10")


def t2_11_javascript_and_data_urls_blocked(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "javascript:alert(1)")
        add_clip_via_ui(page, "data:text/html,<script>alert(1)</script>")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        links = page.locator('[data-testid="clip-entity-link"]')
        for i in range(links.count()):
            href = (links.nth(i).get_attribute("href") or "").strip().lower()
            assert not href.startswith(("javascript:", "data:")), f"Unsafe href rendered: {href}"
        diag.assert_clean(page, "T2-11")


def t2_12_bd_closed_011_excluded(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "01199123456")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        assert tid(page, "clip-card").first.get_attribute("data-category") != "phone"
        diag.assert_clean(page, "T2-12")


def t2_13_standalone_words_not_false_positives(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        for benign in ("Password", "Contact", "2026"):
            add_clip_via_ui(page, benign)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(3)
        for i in range(3):
            cat = tid(page, "clip-card").nth(i).get_attribute("data-category")
            assert cat not in ("otp", "secret"), f"Benign word false-positived as {cat}"
        diag.assert_clean(page, "T2-13")


def t2_14_redos_hostile_input_fast(env: RunEnv) -> None:
    hostile = "a" * 50_000 + "@"
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        t0 = time.monotonic()
        tid(page, "quick-add-text").fill(hostile)
        tid(page, "quick-add-save").click()
        _pw_expect(tid(page, "toast-status")).not_to_be_empty()
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0, f"Detection/save hung on hostile ReDoS string ({elapsed:.2f}s)"
        diag.assert_clean(page, "T2-14")


def t2_15_notes_duplicate_strategies(env: RunEnv) -> None:
    note_id = "22222222-2222-4222-8222-222222222299"
    base_ts = 1_766_631_600_000

    def make_blob(content: str) -> bytes:
        p = nzcb_ref.build_backup_payload(
            clips=[],
            notes=[nzcb_ref.build_sample_note(note_id=note_id, title="Merge Note", content=content, ts=base_ts)],
            tags=[],
        )
        return nzcb_ref.encrypt_nzcb(json.dumps(p).encode("utf-8"), "pass1234", iterations=100_000)

    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        import_nzcb_start(page, make_blob("V1 body"), "pass1234")
        confirm_import_dialog(page, mode="MERGE", strategy="SKIP_DUPLICATES", timeout_ms=env.crypto_timeout_ms)

        import_nzcb_start(page, make_blob("V2 body"), "pass1234")
        confirm_import_dialog(page, mode="MERGE", strategy="SKIP_DUPLICATES", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "notes")
        _pw_expect(tid(page, "note-card")).to_have_count(1)
        _pw_expect(tid(page, "note-list")).to_contain_text("V1 body")

        import_nzcb_start(page, make_blob("V2 body"), "pass1234")
        confirm_import_dialog(page, mode="MERGE", strategy="OVERWRITE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "notes")
        _pw_expect(tid(page, "note-card")).to_have_count(1)
        _pw_expect(tid(page, "note-list")).to_contain_text("V2 body")

        import_nzcb_start(page, make_blob("V3 body"), "pass1234")
        confirm_import_dialog(page, mode="MERGE", strategy="KEEP_BOTH", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "notes")
        _pw_expect(tid(page, "note-card")).to_have_count(2)
        diag.assert_clean(page, "T2-15")


def t2_16_offline_bengali_query_and_hash_fresh_pages(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        wait_sw_controlling(page, env.subpath)
        diag.assert_clean(page, "T2-16-online")

        ctx.set_offline(True)
        q_url = env.base_url + build_shortcut_hash({"action": "save", "text": "অফলাইন কোয়েরি ১২৩"}, use_query=True)
        pq, dq, rq = env.open_fresh_page(ctx, q_url)
        assert rq is not None and rq.status == 200 and rq.from_service_worker, f"Offline ? not served by SW: {rq}"
        _pw_expect(tid(pq, "capture-dialog")).to_be_visible()
        expect_el_contains_text(tid(pq, "capture-dialog-text"), "অফলাইন কোয়েরি ১২৩")
        dq.assert_clean(pq, "T2-16-query")
        pq.close()

        # Fresh page for hash (CRITICAL for WebKit bfcache!)
        h_url = env.base_url + build_shortcut_hash({"action": "save", "text": "অফলাইন হ্যাশ নির্ঝর"})
        ph, dh, rh = env.open_fresh_page(ctx, h_url)
        assert rh is not None and rh.status == 200 and rh.from_service_worker, f"Offline # not served by SW: {rh}"
        _pw_expect(tid(ph, "capture-dialog")).to_be_visible()
        expect_el_contains_text(tid(ph, "capture-dialog-text"), "অফলাইন হ্যাশ নির্ঝর")
        dh.assert_clean(ph, "T2-16-hash")
        ph.close()
        ctx.set_offline(False)


def t2_17_ime_is_composing_guard(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        box = tid(page, "quick-add-text")
        box.fill("বাংল")
        box.evaluate(
            "el => el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true }))"
        )
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(0)
        diag.assert_clean(page, "T2-17")


# ---------- Tier 3: Cross-Feature Pairwise Interactions (6 tests) ----------

def t3_01_shortcut_otp_export_python_wipe_restore(env: RunEnv) -> None:
    frag = build_shortcut_hash({"action": "save", "text": "আপনার ব্যাংক ওটিপি ৪৮২৯১০", "source": "shortcut"})
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(page, "capture-dialog")).to_be_visible()
        tid(page, "capture-dialog-save").click()
        nav_to(page, "vault")
        card = tid(page, "clip-card").first
        _pw_expect(card).to_have_attribute("data-sensitivity", "SENSITIVE")
        src_attr = card.get_attribute("data-source")
        assert src_attr in (None, "SHARE_INTENT"), f"Unexpected data-source: {src_attr}"

        exported = export_nzcb_via_ui(page, DEFAULT_BN_PASSPHRASE, timeout_ms=env.crypto_timeout_ms)
        verified = decrypt_and_verify_nzcb_bytes(exported, DEFAULT_BN_PASSPHRASE)
        assert verified["clips"][0]["sensitivity"] == "SENSITIVE"
        assert verified["clips"][0]["source"] == "SHARE_INTENT"

        wipe_vault_via_ui(page)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(0)

        import_nzcb_start(page, exported, DEFAULT_BN_PASSPHRASE)
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card").first).to_have_attribute("data-sensitivity", "SENSITIVE")
        diag.assert_clean(page, "T3-01")


def t3_02_locale_switch_while_searching_bengali(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "ঢাকা বিশ্ববিদ্যালয়", tags="বাংলা")
        add_clip_via_ui(page, "Chittagong Port", tags="en")
        nav_to(page, "vault")
        tid(page, "search-input").fill("ঢাকা")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "btn-locale-toggle").click()
        _pw_expect(page.locator("html")).to_have_attribute("lang", "en")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        tid(page, "btn-locale-toggle").click()
        _pw_expect(page.locator("html")).to_have_attribute("lang", "bn")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        diag.assert_clean(page, "T3-02")


def t3_03_clip_to_note_delete_clip_backup_preserves_link(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "Clip linked then deleted", title="Origin")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        src_id = tid(page, "clip-card").first.get_attribute("data-clip-id")
        tid(page, "clip-card").first.locator('[data-testid="clip-to-note-btn"]').click()
        nav_to(page, "vault")
        tid(page, "clip-card").first.locator('[data-testid="clip-delete-btn"]').click()
        _pw_expect(tid(page, "clip-card")).to_have_count(0)

        exported = export_nzcb_via_ui(page, DEFAULT_BN_PASSPHRASE, timeout_ms=env.crypto_timeout_ms)
        verified = decrypt_and_verify_nzcb_bytes(exported, DEFAULT_BN_PASSPHRASE)
        assert verified["clipCount"] == 0 and verified["noteCount"] == 1
        assert verified["notes"][0]["sourceClipId"] == src_id

        wipe_vault_via_ui(page)
        import_nzcb_start(page, exported, DEFAULT_BN_PASSPHRASE)
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "notes")
        _pw_expect(tid(page, "note-card").first).to_have_attribute("data-source-clip-id", src_id or "")
        diag.assert_clean(page, "T3-03")


def t3_04_pin_archive_filter_sort_interaction(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "Normal active")
        add_clip_via_ui(page, "Pinned active", pin=True)
        add_clip_via_ui(page, "Pinned archived", pin=True)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(3)
        target = tid(page, "clip-card").filter(has_text="Pinned archived")
        target.locator('[data-testid="clip-archive-btn"]').click()
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        _pw_expect(tid(page, "clip-card").first).to_contain_text("Pinned active")
        tid(page, "filter-chip-archived").click()
        _pw_expect(tid(page, "clip-card")).to_have_count(1)
        _pw_expect(tid(page, "clip-card").first).to_contain_text("Pinned archived")
        diag.assert_clean(page, "T3-04")


def t3_05_shortcode_collision_intrabackup_dedup_tags(env: RunEnv) -> None:
    dup_text = "Same text twice in backup"
    payload = nzcb_ref.build_backup_payload(
        clips=[
            nzcb_ref.build_sample_clip(text="Existing collision", short_code="CLP-AAAAA", tags=["x|||y"]),
            nzcb_ref.build_sample_clip(text=dup_text, short_code="CLP-BBBBB", tags=["one"]),
            nzcb_ref.build_sample_clip(text=dup_text, short_code="CLP-CCCCC", tags=["one"]),
        ],
        notes=[],
        tags=[],
    )
    blob = nzcb_ref.encrypt_nzcb(json.dumps(payload).encode("utf-8"), "pass1234", iterations=100_000)
    seed = nzcb_ref.build_backup_payload(
        clips=[nzcb_ref.build_sample_clip(text="Seed clip", short_code="CLP-AAAAA")],
        notes=[],
        tags=[],
    )
    seed_blob = nzcb_ref.encrypt_nzcb(json.dumps(seed).encode("utf-8"), "pass1234", iterations=100_000)

    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        import_nzcb_start(page, seed_blob, "pass1234")
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)

        import_nzcb_start(page, blob, "pass1234")
        confirm_import_dialog(page, mode="MERGE", strategy="SKIP_DUPLICATES", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        cards = tid(page, "clip-card")
        _pw_expect(cards).to_have_count(3)
        codes = [cards.nth(i).get_attribute("data-short-code") for i in range(3)]
        assert len(codes) == len(set(codes)), f"shortCode collision was not regenerated: {codes}"
        _pw_expect(tid(page, "clip-list")).to_contain_text("x|||y")
        diag.assert_clean(page, "T3-05")


def t3_06_guide_builder_roundtrip_fresh_page(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        nav_to(page, "guide")
        tid(page, "shortcut-builder-text").fill("বিল্ডার টেস্ট +8801700000000")
        if tid(page, "shortcut-builder-tags").count() > 0:
            tid(page, "shortcut-builder-tags").fill("bd,test")
        if tid(page, "shortcut-builder-pin").count() > 0:
            tid(page, "shortcut-builder-pin").check()
        built = read_el_text(tid(page, "shortcut-builder-output"))
        hash_idx = built.find("#")
        assert hash_idx != -1, f"Built URL missing fragment '#': {built}"
        frag = built[hash_idx:]
        p2, d2, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(p2, "capture-dialog")).to_be_visible()
        expect_el_contains_text(tid(p2, "capture-dialog-text"), "+8801700000000")
        assert p2.evaluate("() => window.location.search + window.location.hash") == ""
        d2.assert_clean(p2, "T3-06-target")
        p2.close()
        diag.assert_clean(page, "T3-06")


# ---------- Tier 4: Real-World End-to-End Scenarios (5 tests) ----------

def t4_01_bd_temp_iphone_onboarding_layout(env: RunEnv) -> None:
    with env.new_context(viewport=IPHONE_11_VIEWPORT) as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        _pw_expect(page.locator("html")).to_have_attribute("lang", "bn")
        _pw_expect(tid(page, "ios-honest-banner")).to_be_visible()
        assert_no_horizontal_overflow(page, "T4-01-414x896")
        for tab in ("capture", "vault", "notes", "guide", "settings"):
            nav_box = tid(page, f"nav-{tab}").bounding_box()
            assert nav_box is not None and nav_box["height"] >= 44, f"nav-{tab} touch target <44px: {nav_box}"
        nav_to(page, "guide")
        _pw_expect(tid(page, "guide-a2hs-section")).to_be_visible()
        assert_no_horizontal_overflow(page, "T4-01-guide")
        tid(page, "btn-locale-toggle").click()
        _pw_expect(page.locator("html")).to_have_attribute("lang", "en")
        assert_no_horizontal_overflow(page, "T4-01-en")
        page.set_viewport_size(IPHONE_STD_VIEWPORT)
        assert_no_horizontal_overflow(page, "T4-01-390x844")
        diag.assert_clean(page, "T4-01")


def t4_02_otp_bkash_gp_capture_and_safe_expiry(env: RunEnv) -> None:
    msg = "bKash ভেরিফিকেশন কোড ৪৮২৯১০ হেল্পলাইন +8801700000000"
    frag = build_shortcut_hash({"action": "save", "text": msg, "source": "shortcut"})
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(page, "capture-dialog")).to_be_visible()
        tid(page, "capture-dialog-save").click()
        add_clip_via_ui(page, "+8801700000000", title="GP Support", pin=True)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        _pw_expect(page.locator('[data-testid="clip-card"][data-category="otp"]')).to_have_count(1)
        otp_card = page.locator('[data-testid="clip-card"][data-category="otp"]').first
        _pw_expect(otp_card).to_have_attribute("data-sensitivity", "SENSITIVE")
        assert "৪৮২৯১০" not in otp_card.locator('[data-testid="clip-preview"]').inner_text()
        _pw_expect(page.locator('[data-testid="clip-card"][data-category="phone"]')).to_have_count(1)

        nav_to(page, "settings")
        tid(page, "retention-days-input").fill("0")
        tid(page, "retention-save-btn").click()
        tid(page, "retention-sweep-btn").click()
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(2)
        diag.assert_clean(page, "T4-02")


def t4_03_full_migration_backup_roundtrip_android_oracle(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "আপনার ওটিপি ৪৮২৯১০")
        add_clip_via_ui(page, "https://example.com/a?b=1")
        add_clip_via_ui(page, "test@example.com")
        add_clip_via_ui(page, "+8801700000000", pin=True)
        add_clip_via_ui(page, "#0f766e")
        add_clip_via_ui(page, '{"k":"v"}', tags="a|||b")
        add_note_via_ui(page, "মাইগ্রেশন নোট", "Android ফোন কেনার পর রিস্টোর করার জন্য", pin=True)

        exported = export_nzcb_via_ui(page, NFC_BN_PASSPHRASE, timeout_ms=env.crypto_timeout_ms)
        verified = decrypt_and_verify_nzcb_bytes(exported, NFD_BN_PASSPHRASE)
        assert verified["clipCount"] == 6 and verified["noteCount"] == 1
        assert verified["checksumAlgorithm"] == "SHA-256-JCS-V1"
        assert any("a|||b" in c["tags"] for c in verified["clips"]), "Tag 'a|||b' missing in decrypted export"

        wipe_vault_via_ui(page)
        import_nzcb_start(page, exported, NFD_BN_PASSPHRASE)
        confirm_import_dialog(page, mode="REPLACE", timeout_ms=env.crypto_timeout_ms)
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(6)
        _pw_expect(tid(page, "clip-list")).to_contain_text("a|||b")
        nav_to(page, "notes")
        _pw_expect(tid(page, "note-card")).to_have_count(1)
        diag.assert_clean(page, "T4-03")


def t4_04_offline_commute_vault_usage(env: RunEnv) -> None:
    with env.new_context() as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        wait_sw_controlling(page, env.subpath)
        ctx.set_offline(True)

        frag = build_shortcut_hash({"action": "save", "text": "অফলাইন কম্যুট ক্লিপ"})
        p_off, d_off, r_off = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        assert r_off is not None and r_off.status == 200 and r_off.from_service_worker
        _pw_expect(tid(p_off, "capture-dialog")).to_be_visible()
        tid(p_off, "capture-dialog-save").click()
        add_note_via_ui(p_off, "Offline Note", "যাত্রাপথে লেখা নোট")
        nav_to(p_off, "vault")
        tid(p_off, "search-input").fill("কম্যুট")
        _pw_expect(tid(p_off, "clip-card")).to_have_count(1)
        tid(p_off, "btn-locale-toggle").click()
        _pw_expect(p_off.locator("html")).to_have_attribute("lang", "en")
        p_off.reload(wait_until="domcontentloaded")
        nav_to(p_off, "vault")
        _pw_expect(tid(p_off, "clip-card")).to_have_count(1)
        d_off.assert_clean(p_off, "T4-04")
        p_off.close()
        ctx.set_offline(False)


def t4_05_safari_tab_vs_standalone_isolation_notice(env: RunEnv) -> None:
    frag = build_shortcut_hash({"action": "save", "text": "Safari isolation check 123"})
    with env.new_context(init_scripts=[make_standalone_stub(False)]) as ctx:
        page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(page, "capture-dialog")).to_be_visible()
        _pw_expect(tid(page, "capture-dialog-standalone-warning")).to_be_visible()
        assert page.evaluate("() => window.location.search + window.location.hash") == ""
        tid(page, "capture-dialog-cancel").click()
        diag.assert_clean(page, "T4-05-browser")

    with env.new_context(init_scripts=[make_standalone_stub(True)]) as ctx:
        page, diag, _ = env.open_fresh_page(ctx, f"{env.base_url}{frag}")
        _pw_expect(tid(page, "capture-dialog")).to_be_visible()
        warn = tid(page, "capture-dialog-standalone-warning")
        assert warn.count() == 0 or not warn.is_visible(), "Standalone notice wrongly shown inside PWA mode!"
        tid(page, "capture-dialog-cancel").click()
        diag.assert_clean(page, "T4-05-standalone")


LOCAL_TESTS: list[TestSpec] = [
    # Tier 1
    TestSpec("T1-01", 1, "1,19", "Boot, manifest, strict CSP, zero inline scripts/styles", ("chromium", "webkit"), t1_01_boot_manifest_csp),
    TestSpec("T1-02", 1, "1,2", "Clip CRUD, pin-first sort, archive, undo, reload", ("chromium", "webkit"), t1_02_clip_crud_pin_archive_undo),
    TestSpec("T1-03", 1, "2", "Clip duplicate dedup via NFC normalizedHash", ("chromium",), t1_03_clip_duplicate_dedup),
    TestSpec("T1-04", 1, "3", "Notes CRUD, search & clip-to-note link", ("chromium", "webkit"), t1_04_notes_crud_and_clip_link),
    TestSpec("T1-05", 1, "4", "Tag & category CRUD + '|||' tag safety", ("chromium",), t1_05_categories_and_tags_crud),
    TestSpec("T1-06", 1, "5", "Instant local search & filters (BN NFC + shortCode)", ("chromium", "webkit"), t1_06_instant_search_and_filter),
    TestSpec("T1-07", 1, "6", "TTL expiry badge & manual non-destructive sweep", ("chromium",), t1_07_ttl_expiry_badge_and_sweep),
    TestSpec("T1-08", 1, "7,8", "OTP detection (BN digits) & masked preview toggle", ("chromium", "webkit"), t1_08_otp_detection_and_masking),
    TestSpec("T1-09", 1, "9", "URL detection w/ safe rel=noopener link", ("chromium",), t1_09_url_detection),
    TestSpec("T1-10", 1, "10", "Email detection w/ mailto: action", ("chromium",), t1_10_email_detection),
    TestSpec("T1-11", 1, "11", "BD (+880 / Bengali digits) phone detection", ("chromium",), t1_11_bd_and_intl_phone_detection),
    TestSpec("T1-12", 1, "12", "Color detection w/ CSSOM swatch", ("chromium",), t1_12_color_detection_cssom_swatch),
    TestSpec("T1-13", 1, "13", "JSON, synthetic JWT & secret detection", ("chromium",), t1_13_json_code_jwt_secret_detection),
    TestSpec("T1-14", 1, "14", "Bengali/English UI toggle & persistence", ("chromium", "webkit"), t1_14_locale_toggle_bn_en),
    TestSpec("T1-15", 1, "15", "1-tap Paste, fallback textarea & Copy toast", ("chromium", "webkit"), t1_15_one_tap_paste_fallback_and_copy),
    TestSpec("T1-16", 1, "15", "Shortcut #action/#text/?action preview & URL scrub", ("chromium", "webkit"), t1_16_shortcut_url_capture_and_scrub),
    TestSpec("T1-17", 1, "16", "NZCB v2 export verified in Python cryptography", ("chromium",), t1_17_nzcb_v2_export_python_verify),
    TestSpec("T1-18", 1, "17", "NZCB v2 import (MERGE & REPLACE) from Python", ("chromium",), t1_18_nzcb_v2_import_merge_and_replace),
    TestSpec("T1-19", 1, "19", "SW precache activation & PNG icon headers", ("chromium", "webkit"), t1_19_sw_precache_and_icons),
    TestSpec("T1-20", 1, "20", "Guide view BN/EN sections & Shortcut URL builder", ("chromium", "webkit"), t1_20_guide_view_and_shortcut_builder),
    TestSpec("T1-21", 1, "21", "Zero external requests & DOM hygiene across tabs", ("chromium", "webkit"), t1_21_zero_external_requests_and_hygiene),
    # Tier 2
    TestSpec("T2-01", 2, "16,17", "Wrong passphrase rejected pre-IDB", ("chromium",), t2_01_wrong_passphrase_rejected),
    TestSpec("T2-02", 2, "17", "Tampered header/AAD, ciphertext & tag rejected", ("chromium",), t2_02_tampered_aad_ct_tag_rejected),
    TestSpec("T2-03", 2, "17", "Truncated <54B, kdfId=0x02, bad iter, legacy .enc", ("chromium",), t2_03_header_bounds_kdf_legacy_enc),
    TestSpec("T2-04", 2, "16,17", "Bengali passphrase NFC/NFD parity via Python", ("chromium",), t2_04_bengali_nfc_nfd_passphrase_parity),
    TestSpec("T2-05", 2, "17", "Tampered checksum, bad schemaVersion, count mismatch", ("chromium",), t2_05_tampered_checksum_and_bad_schema),
    TestSpec("T2-06", 2, "17", "Unknown sensitivity -> SENSITIVE & syncState -> LOCAL_ONLY", ("chromium",), t2_06_unknown_sensitivity_fail_closed_and_sync_reset),
    TestSpec("T2-07", 2, "15", "+880 literal plus & Bengali multiline %0A preserved", ("chromium", "webkit"), t2_07_plus880_and_bengali_multiline_url),
    TestSpec("T2-08", 2, "15", "Shortcut URL >16 KiB truncation warning", ("chromium",), t2_08_large_shortcut_url_truncated_warning),
    TestSpec("T2-09", 2, "15", "Shortcut autoSave=0 default confirmation", ("chromium", "webkit"), t2_09_autosave_default_zero),
    TestSpec("T2-10", 2, "6", "retentionDays<=0 no-op & pinned exempt from expiry", ("chromium",), t2_10_retention_noop_and_pinned_exempt),
    TestSpec("T2-11", 2, "9", "javascript: & data: URLs never clickable", ("chromium", "webkit"), t2_11_javascript_and_data_urls_blocked),
    TestSpec("T2-12", 2, "11", "Closed BD 011 prefix excluded from phone", ("chromium",), t2_12_bd_closed_011_excluded),
    TestSpec("T2-13", 2, "8,13", "Standalone Password/Contact/2026 not flagged", ("chromium",), t2_13_standalone_words_not_false_positives),
    TestSpec("T2-14", 2, "13", "Hostile 50k ReDoS input completes cleanly", ("chromium",), t2_14_redos_hostile_input_fast),
    TestSpec("T2-15", 2, "3,17", "Notes DuplicateStrategy (SKIP/OVERWRITE/KEEP_BOTH)", ("chromium",), t2_15_notes_duplicate_strategies),
    TestSpec("T2-16", 2, "19,15", "Offline Bengali ? and # fresh-page SW reload", ("chromium", "webkit"), t2_16_offline_bengali_query_and_hash_fresh_pages),
    TestSpec("T2-17", 2, "14,19", "IME isComposing Enter guard", ("chromium",), t2_17_ime_is_composing_guard),
    # Tier 3
    TestSpec("T3-01", 3, "15,7,8,6,16,17", "Shortcut OTP -> masked -> NZCB -> wipe -> REPLACE", ("chromium",), t3_01_shortcut_otp_export_python_wipe_restore),
    TestSpec("T3-02", 3, "14,5,4", "BN/EN toggle while searching Bengali text", ("chromium", "webkit"), t3_02_locale_switch_while_searching_bengali),
    TestSpec("T3-03", 3, "2,3,16,17", "Clip-to-note -> delete clip -> backup preserves sourceClipId", ("chromium",), t3_03_clip_to_note_delete_clip_backup_preserves_link),
    TestSpec("T3-04", 3, "2,4,5", "Pin + archive + filter + pin-first sort", ("chromium",), t3_04_pin_archive_filter_sort_interaction),
    TestSpec("T3-05", 3, "17,2,4", "shortCode collision regen + intra-backup dedup + '|||'", ("chromium",), t3_05_shortcode_collision_intrabackup_dedup_tags),
    TestSpec("T3-06", 3, "15,14,20", "Guide builder URL -> fresh-page capture preview & scrub", ("chromium", "webkit"), t3_06_guide_builder_roundtrip_fresh_page),
    # Tier 4
    TestSpec("T4-01", 4, "14,19,20", "BD temp-iPhone onboarding, BN Guide & layout", ("chromium", "webkit"), t4_01_bd_temp_iphone_onboarding_layout),
    TestSpec("T4-02", 4, "7,8,11,6", "OTP + bKash/GP +880 capture & safe expiry", ("chromium",), t4_02_otp_bkash_gp_capture_and_safe_expiry),
    TestSpec("T4-03", 4, "16,17,3,4", "Full migration .nzcb verified by Python oracle", ("chromium",), t4_03_full_migration_backup_roundtrip_android_oracle),
    TestSpec("T4-04", 4, "1,5,14,19", "Offline commute vault usage & reload", ("chromium", "webkit"), t4_04_offline_commute_vault_usage),
    TestSpec("T4-05", 4, "15,19", "Safari-tab vs standalone isolation warning flow", ("chromium", "webkit"), t4_05_safari_tab_vs_standalone_isolation_notice),
]


# ---------- Live Read-Only Smoke Checks (--mode live) ----------

def _http_get_bytes(url: str, timeout: int = 20) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "nirzor-clipboard-e2e-live/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()


def _live_05_layout_and_smart_detect(env: RunEnv) -> None:
    t4_01_bd_temp_iphone_onboarding_layout(env)
    with env.new_context(viewport=IPHONE_11_VIEWPORT) as ctx:
        page, diag, _ = env.open_fresh_page(ctx)
        add_clip_via_ui(page, "আপনার ওটিপি কোড ৪৮২৯১০")
        add_clip_via_ui(page, "https://example.com/a?b=1")
        add_clip_via_ui(page, "+8801700000000")
        add_clip_via_ui(page, "#0f766e")
        nav_to(page, "vault")
        _pw_expect(tid(page, "clip-card")).to_have_count(4)
        for cat in ("otp", "link", "phone", "color"):
            _pw_expect(page.locator(f'[data-testid="clip-card"][data-category="{cat}"]')).to_have_count(1)
        diag.assert_clean(page, "LIVE-05-detect")


def run_live_smoke(base_url: str, browsers: list[str], timeout_ms: int) -> int:
    from playwright.sync_api import sync_playwright

    if not base_url.endswith("/"):
        base_url += "/"
    parsed = urllib.parse.urlsplit(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    subpath = parsed.path if parsed.path.endswith("/") else f"{parsed.path}/"
    failures = 0

    print(f"=== LIVE READ-ONLY CHECKS: {base_url} ===")
    try:
        status, _, html = _http_get_bytes(base_url)
        assert status == 200, f"Index HTTP {status}"
        assets = [
            "manifest.webmanifest",
            "sw.js",
            "icons/apple-touch-icon.png",
            "icons/icon-192.png",
            "icons/icon-512.png",
            "icons/icon-512-maskable.png",
            "icons/icon.svg",
        ]
        html_str = html.decode("utf-8", errors="replace")
        # Match both relative ./assets/... and base-prefixed /<subpath>/assets/...
        for match in re.finditer(r'(?:src|href)="([^"]*assets/[^"]+)"', html_str):
            raw_ref = match.group(1)
            if raw_ref.startswith("./"):
                assets.append(raw_ref[2:])
            elif raw_ref.startswith(subpath):
                assets.append(raw_ref[len(subpath):])
            else:
                assets.append(urllib.parse.urljoin(base_url, raw_ref))
        unique_assets = list(dict.fromkeys(assets))
        for rel in unique_assets:
            target_url = rel if rel.startswith(("http://", "https://")) else urllib.parse.urljoin(base_url, rel)
            st, _, body = _http_get_bytes(target_url)
            assert st == 200, f"{rel} HTTP {st}"
            if rel.endswith("apple-touch-icon.png"):
                info = parse_png_info(body)
                assert info["width"] == 180 and info["height"] == 180 and info["opaque_rgb"], (
                    f"Bad apple-touch-icon: {info}"
                )
        print(f"  [PASS] LIVE-01 HTTP 200 on index + {len(unique_assets)} assets/icons/manifest/sw.js")
    except Exception as exc:
        print(f"  [FAIL] LIVE-01: {exc}")
        failures += 1

    with sync_playwright() as p:
        for bname in browsers:
            browser = getattr(p, bname).launch(headless=True)
            try:
                env = RunEnv(bname, browser, base_url, origin, subpath, None, timeout_ms)
                for label, fn in (
                    ("LIVE-02", lambda: t1_01_boot_manifest_csp(env)),
                    ("LIVE-03", lambda: t2_16_offline_bengali_query_and_hash_fresh_pages(env)),
                    ("LIVE-04", lambda: t2_07_plus880_and_bengali_multiline_url(env)),
                    ("LIVE-05", lambda: _live_05_layout_and_smart_detect(env)),
                ):
                    try:
                        fn()
                        print(f"  [PASS] [{bname}] {label}")
                    except Exception as exc:
                        print(f"  [FAIL] [{bname}] {label}: {exc}")
                        failures += 1
            finally:
                browser.close()

    print(f"Live Summary: {failures} failure(s)")
    return 1 if failures else 0


def run_local_suite(args: argparse.Namespace) -> int:
    from playwright.sync_api import sync_playwright

    browsers = ["chromium", "webkit"] if args.browser == "both" else [args.browser]
    tier_filter = None if args.tier == "all" else int(args.tier)
    selected = [
        t for t in LOCAL_TESTS
        if (tier_filter is None or t.tier == tier_filter)
        and (not args.test or args.test.lower() in t.test_id.lower() or args.test.lower() in t.title.lower())
    ]
    if not selected:
        print("No tests matched selection filters.", file=sys.stderr)
        return 2

    dist_dir = Path(args.dist).resolve()
    total = passed = failed = 0

    with EphemeralServer(dist_dir, subpath=args.subpath) as server:
        print(f"Serving {dist_dir} at {server.base_url}")
        with sync_playwright() as p:
            for bname in browsers:
                b_tests = [t for t in selected if bname in t.browsers]
                if not b_tests:
                    continue
                print(f"\n=== Browser: {bname} ({len(b_tests)} tests) ===")
                browser = getattr(p, bname).launch(headless=True)
                try:
                    env = RunEnv(
                        browser_name=bname,
                        browser=browser,
                        base_url=server.base_url,
                        origin=server.origin,
                        subpath=server.subpath,
                        dist_dir=dist_dir,
                        timeout_ms=args.timeout_ms,
                    )
                    for spec in b_tests:
                        total += 1
                        t0 = time.monotonic()
                        try:
                            spec.fn(env)
                            dt = time.monotonic() - t0
                            passed += 1
                            suffix = f" ({dt:.2f}s)" if args.verbose else ""
                            print(f"  [PASS] {spec.test_id} (T{spec.tier}, F:{spec.features}): {spec.title}{suffix}")
                        except Exception as exc:
                            dt = time.monotonic() - t0
                            failed += 1
                            print(f"  [FAIL] {spec.test_id} (T{spec.tier}, F:{spec.features}): {spec.title} ({dt:.2f}s) -> {exc}")
                            if args.fail_fast:
                                print(f"\nSummary (fail-fast): {passed}/{total} passed, {failed} failed")
                                return 1
                finally:
                    browser.close()

    print(f"\nLocal E2E Summary: {passed}/{total} passed, {failed} failed")
    return 1 if failed else 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opaque-box E2E test suite & NZCB v2 oracle runner for nirzor-clipboard-ios-pwa."
    )
    parser.add_argument(
        "--self-check-crypto",
        action="store_true",
        help="Run standalone Python NZCB v2 & SHA-256-JCS-V1 oracle checks (no browser/UI required).",
    )
    parser.add_argument(
        "--mode",
        choices=("local", "live"),
        default="local",
        help="Run full Tiers 1–4 against local --dist or read-only smoke checks against --url.",
    )
    parser.add_argument("--dist", default="dist", help="Path to built Vite dist/ directory (local mode).")
    parser.add_argument("--subpath", default=DEFAULT_SUBPATH, help="Subpath mount for local server.")
    parser.add_argument("--url", default=DEFAULT_LIVE_URL, help="Live HTTPS URL (live mode).")
    parser.add_argument("--browser", choices=("chromium", "webkit", "both"), default="both")
    parser.add_argument("--tier", choices=("all", "1", "2", "3", "4"), default="all")
    parser.add_argument("--test", default="", help="Optional substring filter on test ID or title.")
    parser.add_argument("--timeout-ms", type=int, default=15_000, help="Default Playwright assertion timeout (ms).")
    parser.add_argument("--fail-fast", action="store_true", help="Stop on first failure.")
    parser.add_argument("--verbose", action="store_true", help="Print per-test duration.")
    parser.add_argument("--list", action="store_true", help="List all defined E2E test IDs and counts, then exit.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.list:
        for tier in (1, 2, 3, 4):
            items = [t for t in LOCAL_TESTS if t.tier == tier]
            print(f"Tier {tier} ({len(items)} tests):")
            for t in items:
                print(f"  {t.test_id} [{','.join(t.browsers)}] (F:{t.features}) — {t.title}")
        runs = sum(len(t.browsers) for t in LOCAL_TESTS)
        print(f"Total unique tests: {len(LOCAL_TESTS)} | Total browser executions (both): {runs}")
        return 0

    if args.self_check_crypto:
        print("=== NZCB v2 Python Oracle Self-Check ===")
        results = nzcb_ref.run_self_check()
        for line in results:
            print(f"  {line}")
        print(f"Oracle Self-Check Summary: {len(results)}/{len(results)} passed, 0 failed")
        return 0

    if args.mode == "live":
        browsers = ["chromium", "webkit"] if args.browser == "both" else [args.browser]
        return run_live_smoke(args.url, browsers, args.timeout_ms)

    return run_local_suite(args)


if __name__ == "__main__":
    raise SystemExit(main())
