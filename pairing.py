"""
C-Store 24/7 relay - pairing (relay 2.1, store PC 2.68.0): one store's own cloud back office, made with the
"Deploy to Render" button (render.yaml). Render makes AGENT_KEY and PAIR_PASSWORD for each new site.

  /pair            page (HTTPS only): the owner types PAIR_PASSWORD (Render -> the service -> Environment) and gets
                   the PAIRING CODE = this site's address + AGENT_KEY, with a Copy button. Once the store PC has
                   connected with that key, the page shows only the key's last 4 characters (make a new key in
                   Render to get a new code). 5 wrong passwords from one address -> 15 minutes.
  GET /pair/check  the store PC's Connect button: 200 with the right key (Authorization: Bearer), else 401.

The code:  CS247-<base32 of "<address>\\n<key>">-<6 check characters>   (no padding, letters A-Z and 2-7 only)
The same format is read by the store PC (agent/pairing.go). Nothing here is ever logged.
"""
import base64
import hashlib
import os
import secrets
import time

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

PW_FAILS, PW_BLOCK = 5, 15 * 60


def make_code(url: str, key: str) -> str:
    payload = (url.rstrip("/") + "\n" + key).encode()
    body = base64.b32encode(payload).decode().rstrip("=")
    check = base64.b32encode(hashlib.sha256(b"cs247-pair:" + payload).digest()[:5]).decode()[:6]
    return "CS247-" + body + "-" + check


def read_code(code: str):
    """(url, key) or None - the store PC does the same in Go"""
    c = "".join(code.split()).upper()
    if not c.startswith("CS247-") or c.count("-") < 2:
        return None
    body, check = c[6:].rsplit("-", 1)
    try:
        payload = base64.b32decode(body + "=" * (-len(body) % 8))
    except Exception:
        return None
    want = base64.b32encode(hashlib.sha256(b"cs247-pair:" + payload).digest()[:5]).decode()[:6]
    if not secrets.compare_digest(check, want) or b"\n" not in payload:
        return None
    url, key = payload.decode().split("\n", 1)
    return url, key


def mount(app, *, allow_http, client_ip, add_fail, is_blocked, lock_keys, secure, agent_key, agent):
    fails, blocked = {}, {}
    password = lambda: os.environ.get("PAIR_PASSWORD", "").strip()

    def https_ok(request: Request):
        return allow_http or request.headers.get("x-forwarded-proto", request.url.scheme) == "https"

    def plain(text, code):
        return secure(Response(text, status_code=code, media_type="text/plain", headers={"Cache-Control": "no-store"}))

    def site_url(request: Request) -> str:
        u = os.environ.get("RENDER_EXTERNAL_URL", "").strip().rstrip("/")   # Render sets it for every web service
        return u or "https://" + request.headers.get("host", "")

    def paired() -> bool:  # the store PC has connected with this key since the site started
        return bool(agent.connected() or agent.last_contact())

    @app.get("/pair")
    async def pair_page(request: Request):
        if not https_ok(request):
            return plain("HTTPS only", 400)
        on = len(password()) >= 12 and len(agent_key()) >= 32
        return secure(HTMLResponse(PAGE.replace("{{ON}}", "1" if on else "0"), headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'"}))

    @app.post("/pair/show")
    async def pair_show(request: Request):
        if not https_ok(request):
            return plain("HTTPS only", 400)
        ip = client_ip(request)
        now = time.time()
        if blocked.get(ip, 0) > now:
            return plain("Too many wrong passwords. Try again in 15 minutes.", 429)
        pw, key = password(), agent_key()
        if len(pw) < 12 or len(key) < 32:
            return plain("This site is not set up: PAIR_PASSWORD and AGENT_KEY are made by the Deploy to Render button.", 403)
        try:
            given = str((await request.json()).get("password", "")).strip()
        except ValueError:
            given = ""
        if not secrets.compare_digest(given.encode(), pw.encode()):
            l = [t for t in fails.get(ip, []) if t > now - PW_BLOCK] + [now]
            fails[ip] = l
            if len(l) >= PW_FAILS:
                blocked[ip] = now + PW_BLOCK
                fails.pop(ip, None)
            return plain("Wrong password. Copy PAIR_PASSWORD again from Render -> your service -> Environment.", 403)
        fails.pop(ip, None)
        if paired():
            return secure(JSONResponse({"paired": True, "last4": key[-4:]}, headers={"Cache-Control": "no-store"}))
        return secure(JSONResponse({"paired": False, "code": make_code(site_url(request), key),
                                    "service": os.environ.get("RENDER_SERVICE_NAME", "").strip()},
                                   headers={"Cache-Control": "no-store"}))

    @app.get("/pair/check")
    async def pair_check(request: Request):
        if not https_ok(request):
            return plain("HTTPS only", 400)
        ip = client_ip(request)
        who, ceiling = lock_keys(request, ip)
        if is_blocked(who, ceiling):
            return plain("Too many tries. Wait 15 minutes.", 429)
        key = agent_key()
        given = request.headers.get("authorization", "")
        given = given[7:].strip() if given.lower().startswith("bearer ") else ""
        if len(key) >= 32 and given and secrets.compare_digest(given.encode(), key.encode()):
            return secure(JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"}))
        add_fail(who, ceiling)
        return plain("The key is not this site's key.", 401)

    app.state.pair = {"fails": fails, "blocked": blocked}


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>C-Store 24/7 - pairing code</title>
<style>
 body{margin:0;background:#f6f7f9;color:#1d2530;font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
 main{max-width:560px;margin:0 auto;padding:24px 16px} .card{background:#fff;border:1px solid #dde2e8;border-radius:10px;padding:18px}
 h1{font-size:22px;margin:0 0 6px} .hint{color:#5b6673;font-size:14px} input{width:100%;box-sizing:border-box;font:inherit;padding:10px;border:1px solid #c6ccd4;border-radius:8px;margin-top:6px}
 button{font:inherit;font-weight:600;padding:10px 16px;border:0;border-radius:8px;background:#1d4ed8;color:#fff;cursor:pointer;margin-top:12px}
 .code{word-break:break-all;font:14px/1.5 ui-monospace,Consolas,monospace;background:#eef2f7;border-radius:8px;padding:10px;margin-top:10px}
 .bad{color:#b91c1c} .ok{color:#15803d}
 @media (prefers-color-scheme:dark){body{background:#12161b;color:#e5e9ee}.card{background:#1b2129;border-color:#2c3540}.code{background:#232b35}input{background:#12161b;color:#e5e9ee;border-color:#3a4552}.hint{color:#9aa6b2}}
</style></head><body><main><div class="card">
<h1>Pairing code</h1>
<div class="hint">For the store's owner. Type PAIR_PASSWORD from Render (your service &rarr; Environment), then copy the code and paste it on the store PC: Setup &rarr; Remote view. Never type your GitHub or Render password here.</div>
<div id="off" class="bad" style="display:none;margin-top:10px">This site is not set up for pairing - it was not made with the Deploy to Render button.</div>
<div id="form"><input id="pw" type="password" autocomplete="off" placeholder="PAIR_PASSWORD"><button id="go">Show the pairing code</button></div>
<div id="out" style="margin-top:10px"></div>
</div></main>
<script>
"use strict";
const $ = id => document.getElementById(id);
if ("{{ON}}" !== "1") { $("off").style.display = ""; $("form").style.display = "none"; }
$("go").onclick = async () => {
  $("out").className = ""; $("out").textContent = "…";
  const r = await fetch("/pair/show", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({password: $("pw").value}), cache: "no-store"});
  $("pw").value = "";
  if (!r.ok) { $("out").className = "bad"; $("out").textContent = await r.text(); return; }
  const d = await r.json();
  if (d.paired) { $("out").className = "ok"; $("out").textContent = "The store PC is already paired (key ending " + d.last4 + "). To pair again: Render -> your service -> Environment -> AGENT_KEY -> Generate, Save, then come back here."; return; }
  $("out").innerHTML = '<div class="hint" id="svc"></div><div class="code" id="code"></div><button id="copy">Copy the code</button> <span id="cmsg" class="hint"></span>';
  $("svc").textContent = "Pairing code of the Render service: " + (d.service || "(this site)") + " - paste it on that store's PC only.";
  $("code").textContent = d.code;
  $("copy").onclick = async () => { try { await navigator.clipboard.writeText(d.code); $("cmsg").textContent = "Copied - paste it on the store PC."; } catch (e) { $("cmsg").textContent = "Select the code and copy it."; } };
};
</script></body></html>"""
