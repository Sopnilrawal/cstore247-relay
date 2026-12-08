"""
C-Store 24/7 relay - store provisioning (2.38): the installer types the store's profile BEFORE the visit; at the
store, the PC program's first run asks only for the Store key.

  /provision           page (HTTPS only), opened with PROVISION_PASSWORD (Render -> Environment). 5 wrong
                       passwords from one address -> 15 minutes.
  The page encrypts the profile IN THE BROWSER (AES-256-GCM, key = PBKDF2-SHA256(Store key secret, 600 000 rounds)):
  this relay only ever holds ciphertext and a hash of the claim token - never the Store key, never the profile.
  The encrypted profile is kept in memory and, so it survives a restart (the free plan sleeps after 15 quiet
  minutes), the page asks the installer to paste it into Render -> Environment -> STORE_PROFILE.

  Store key:  <relay name>-XXXX-XXXX-XXXX-XXXX   (80 random bits, Crockford base32; the name is the Render
              address, so the key alone tells the store PC where its relay is)
  POST /provision/claim   the store PC sends the claim token (derived from the key). Right token, not expired
              (7 days), not claimed yet -> the encrypted profile + AGENT_KEY (the PC's own permanent key from then
              on). Once only: the memory copy is deleted; the store PC's final check stays red until
              STORE_PROFILE is removed from Render. Wrong tokens count as failures (10 -> this address waits 15 min).
"""
import os
import re
import time
import json
import hashlib
import secrets
from fastapi import Request
from fastapi.responses import Response, JSONResponse, HTMLResponse

MAX_BLOB = 64 * 1024
LIFE = 7 * 24 * 3600
PW_FAILS, PW_BLOCK = 5, 15 * 60
SESSION_LIFE = 30 * 60
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class Provision:
    def __init__(self):
        self.pending = None          # the encrypted profile (dict) entered on the page, until claimed
        self.claimed = set()         # profile ids claimed since this relay started
        self.sessions = {}           # page login token -> (expires, csrf)
        self.pw_fails = {}           # ip -> [times]
        self.pw_blocked = {}         # ip -> until

    # ---- the profile: memory first, else Render's STORE_PROFILE
    def env_blob(self):
        raw = os.environ.get("STORE_PROFILE", "").strip()
        if not raw:
            return None
        try:
            b = json.loads(raw)
            return b if valid_blob(b) else None
        except ValueError:
            return None

    def current(self):
        for b in (self.pending, self.env_blob()):
            if b and b["id"] not in self.claimed and b["expires"] > time.time():
                return b
        return None


def valid_blob(b) -> bool:
    try:
        return (isinstance(b, dict) and b.get("v") == 1 and ID_RE.match(b["id"]) and HEX64.match(b["verifier"])
                and isinstance(b["salt"], str) and isinstance(b["iv"], str) and isinstance(b["ct"], str)
                and isinstance(b["expires"], (int, float)) and len(json.dumps(b)) <= MAX_BLOB)
    except (KeyError, TypeError):
        return False


def mount(app, *, allow_http, client_ip, add_fail, is_blocked, lock_keys, secure, agent_key_ok, bearer, agent_key):
    p = Provision()
    app.state.provision = p
    password = lambda: os.environ.get("PROVISION_PASSWORD", "").strip()

    def https_ok(request: Request):
        return allow_http or request.headers.get("x-forwarded-proto", request.url.scheme) == "https"

    def plain(text, code):
        return secure(Response(text, status_code=code, media_type="text/plain", headers={"Cache-Control": "no-store"}))

    def logged_in(request: Request, need_csrf: bool):
        tok = request.cookies.get("cs247_prov", "")
        s = p.sessions.get(tok)
        if not s or s[0] < time.time():
            p.sessions.pop(tok, None)
            return False
        return not need_csrf or secrets.compare_digest(request.headers.get("x-csrf", ""), s[1])

    @app.get("/provision")
    async def provision_page(request: Request):
        if not https_ok(request):
            return plain("HTTPS only", 400)
        return secure(HTMLResponse(PAGE.replace("{{ON}}", "1" if len(password()) >= 12 else "0"),
                                   headers={"Cache-Control": "no-store",
                                            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:"}))

    @app.post("/provision/login")
    async def provision_login(request: Request):
        if not https_ok(request):
            return plain("HTTPS only", 400)
        ip = client_ip(request)
        now = time.time()
        if p.pw_blocked.get(ip, 0) > now:
            return plain("Too many wrong passwords. Try again in 15 minutes.", 429)
        pw = password()
        if len(pw) < 12:
            return plain("Store setup is off: set PROVISION_PASSWORD (12+ characters) in Render -> Environment.", 403)
        try:
            given = str((await request.json()).get("password", ""))
        except ValueError:
            given = ""
        if not secrets.compare_digest(given.encode(), pw.encode()):
            l = [t for t in p.pw_fails.get(ip, []) if t > now - PW_BLOCK] + [now]
            p.pw_fails[ip] = l
            if len(l) >= PW_FAILS:
                p.pw_blocked[ip] = now + PW_BLOCK
                p.pw_fails.pop(ip, None)
            return plain("Wrong password.", 403)
        p.pw_fails.pop(ip, None)
        tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        p.sessions = {k: v for k, v in p.sessions.items() if v[0] > now}
        p.sessions[tok] = (now + SESSION_LIFE, csrf)
        r = JSONResponse({"csrf": csrf, "host": request.headers.get("host", "")}, headers={"Cache-Control": "no-store"})
        r.set_cookie("cs247_prov", tok, max_age=SESSION_LIFE, httponly=True, samesite="strict", secure=not allow_http,
                     path="/provision")
        return secure(r)

    @app.post("/provision/save")
    async def provision_save(request: Request):
        if not https_ok(request) or not logged_in(request, True):
            return plain("Log in again.", 401)
        try:
            b = await request.json()
        except ValueError:
            return plain("bad request", 400)
        if not valid_blob(b) or b["expires"] > time.time() + LIFE + 60:
            return plain("bad profile", 400)
        p.pending = b
        return secure(JSONResponse({"ok": True}))

    @app.get("/provision/status")
    async def provision_status(request: Request):
        if not logged_in(request, False):
            return plain("Log in again.", 401)
        env = p.env_blob()
        cur = p.current()
        return secure(JSONResponse({
            "pending": bool(cur), "id": cur["id"] if cur else "",
            "inRender": bool(env and cur and env["id"] == cur["id"]),
            "renderHasOld": bool(env and (env["id"] in p.claimed or env["expires"] <= time.time())),
            "expires": cur["expires"] if cur else 0,
        }, headers={"Cache-Control": "no-store"}))

    @app.post("/provision/claim")
    async def provision_claim(request: Request):
        if not https_ok(request):
            return plain("HTTPS only", 400)
        ip = client_ip(request)
        who, ceiling = lock_keys(request, ip)
        if is_blocked(who, ceiling):
            return plain("Too many wrong Store keys. Try again in 15 minutes.", 429)
        try:
            token = str((await request.json()).get("token", ""))
        except ValueError:
            token = ""
        b = p.current()
        if not b or not HEX64.match(token) or not secrets.compare_digest(
                hashlib.sha256(token.encode()).hexdigest(), b["verifier"]):
            add_fail(who, ceiling)
            return plain("This Store key doesn't match a store waiting to be set up. Check the key, or make a new "
                         "one on the relay's /provision page (keys work once, for 7 days).", 404)
        if len(agent_key()) < 32:
            return plain("The relay has no AGENT_KEY yet (Render -> Environment).", 409)
        p.claimed.add(b["id"])
        p.pending = None
        return secure(JSONResponse({"profile": b, "agentKey": agent_key()}, headers={"Cache-Control": "no-store"}))

    @app.get("/provision/leftover")
    async def provision_leftover(request: Request):
        """The store PC's final check: is an old STORE_PROFILE still in Render? (store PC key only)"""
        if not agent_key_ok(bearer(request.headers)):
            return plain("no", 401)
        return secure(JSONResponse({"storeProfileInRender": bool(os.environ.get("STORE_PROFILE", "").strip())}))

    return p


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>C-Store 24/7 – new store</title>
<style>
:root{--bg:#F2F4F8;--s:#fff;--l:#DDE2EC;--t:#1C2333;--m:#5B6478;--gold:#FFC53D;--ok:#16A34A;--bad:#DC2626}
@media (prefers-color-scheme:dark){:root{--bg:#0F1320;--s:#181E30;--l:#2A3350;--t:#E8ECF5;--m:#9AA4BC}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--t);padding:16px}
main{max-width:760px;margin:0 auto}.card{background:var(--s);border:1px solid var(--l);border-radius:14px;padding:18px;margin:12px 0}
h1{font-size:24px;margin:4px 0}h2{font-size:18px;margin:0 0 8px}.m{color:var(--m);font-size:14px}
label{display:block;font-size:14px;color:var(--m);margin:10px 0 4px}input,select,textarea{width:100%;font-size:16px;padding:10px;border:1px solid var(--l);border-radius:10px;background:var(--s);color:var(--t)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}@media(max-width:560px){.row{grid-template-columns:1fr}}
button{font-size:16px;font-weight:600;padding:12px 18px;border:0;border-radius:10px;background:var(--gold);color:#231700;cursor:pointer;margin-top:14px}
button.sec{background:transparent;border:1px solid var(--l);color:var(--t)}.bad{color:var(--bad)}.ok{color:var(--ok)}
.key{font:700 26px/1.3 ui-monospace,Consolas,monospace;letter-spacing:1px;word-break:break-all;padding:12px;border:2px dashed var(--gold);border-radius:10px;text-align:center}
.hidden{display:none}table{width:100%;border-collapse:collapse}td{padding:4px}
</style></head><body><main>
<h1>New store</h1><div class="m">C-Store 24/7 · fill this in before the visit. At the store, the PC program asks only for the Store key.</div>

<div class="card" id="off"><h2>Store setup is off</h2>Set <b>PROVISION_PASSWORD</b> (12+ characters) in Render → this service → Environment, then reload.</div>

<form class="card hidden" id="loginF"><h2>Log in</h2><label for="pw">Setup password (PROVISION_PASSWORD)</label>
<input id="pw" type="password" autocomplete="current-password" required><button>Log in</button><div id="lmsg" class="bad"></div></form>

<form class="hidden" id="profF" autocomplete="off">
<div class="card" id="statusC"></div>
<div class="card"><h2>1. Store</h2>
<div class="row"><div><label>Store name</label><input id="storeName" required></div><div><label>Phone</label><input id="storePhone"></div></div>
<label>Address</label><input id="storeAddress"></div>
<div class="card"><h2>2. Tax, hours, shifts</h2>
<div class="row"><div><label>Sales tax %</label><input id="taxPct" inputmode="decimal" placeholder="8.25"></div><div><label>Shifts (comma separated)</label><input id="shifts" placeholder="Morning, Evening"></div></div>
<div class="row"><div><label>Opens</label><input id="open" type="time" value="06:00"></div><div><label>Closes</label><input id="close" type="time" value="22:00"></div></div></div>
<div class="card"><h2>3. Register and lottery</h2>
<label>Where do this store's reports come from?</label><select id="usesPDI"><option value="">Not sure – ask at the store</option><option value="yes">The back-office system's POS Link folder</option><option value="no">The Passport share</option></select>
<label>Passport XML Gateway share (optional – the PC finds it by itself)</label><input id="gateway" placeholder="\\server\XMLGateway">
<div class="row"><div><label>Lottery retailer #</label><input id="lotteryRetailer"></div><div><label>Lottery terminal #</label><input id="lotteryTerminal"></div></div>
<label><input type="checkbox" id="noLottery" style="width:auto"> This store does not sell lottery</label></div>
<div class="card"><h2>4. Owner</h2>
<div class="row"><div><label>Owner's name</label><input id="ownerName" required></div><div><label>Owner's email (gets a "set your password" link)</label><input id="ownerEmail" type="email" required></div></div>
<label>Setup PIN (8 digits – the owner keeps it; it resets the Owner's password and installs updates on the store PC)</label><input id="setupPin" inputmode="numeric" pattern="[0-9]{8}" required></div>
<div class="card"><h2>5. Email sender (for password links)</h2>
<select id="emMode"><option value="smtp">Gmail / other mail server (SMTP)</option><option value="resend">Resend (API key)</option><option value="">Set it up later</option></select>
<div class="row"><div><label>Server</label><input id="emHost" value="smtp.gmail.com"></div><div><label>Port</label><input id="emPort" value="587" inputmode="numeric"></div></div>
<div class="row"><div><label>User (the Gmail address)</label><input id="emUser"></div><div><label>From address</label><input id="emFrom" type="email"></div></div>
<label>App password / API key (encrypted on this page – the relay never sees it)</label><input id="emSecret" type="password" autocomplete="new-password"></div>
<div class="card"><h2>6. Staff (they get an invitation email)</h2>
<table id="staffT"></table><button type="button" class="sec" id="addStaff">+ Add a person</button></div>
<div class="card"><button>Make the Store key</button> <span class="m">Works once, for 7 days. A new key replaces the old one.</span><div id="pmsg" class="bad"></div></div>
</form>

<div class="card hidden" id="done"><h2>Store key</h2>
<div class="key" id="key"></div>
<p>Write it down for the visit (or keep it in your password manager). It is shown <b>only now</b>. At the store PC: install, then type this key.</p>
<h2>Keep it safe over a restart</h2>
<p>Render's free plan forgets this after 15 quiet minutes. Render → this service → <b>Environment</b> → <b>Add</b> → key <code>STORE_PROFILE</code>, value: <button type="button" class="sec" id="copyBlob">Copy the encrypted profile</button> → <b>Save</b>. (It's locked with the Store key – nobody can read it without the key.)</p>
<div id="saved" class="m"></div>
<p class="m">After the store is set up, remove STORE_PROFILE from Render (the store PC's final check reminds you).</p>
</div>
<div class="m" style="text-align:center">C-Store 24/7 · Built with Claude by Anthropic</div>
</main>
<script>
"use strict";
const $=id=>document.getElementById(id); let CSRF="", HOST="", BLOB="";
if ("{{ON}}"==="1"){$("off").classList.add("hidden");$("loginF").classList.remove("hidden");}
const B32="0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u)));
const hex=async s=>[...new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)))].map(x=>x.toString(16).padStart(2,"0")).join("");
function relayName(h){h=h.split(":")[0];return h.endsWith(".onrender.com")?h.slice(0,-13):h;}
function staffRow(v){const tr=document.createElement("tr");tr.innerHTML=`<td><input placeholder="Name" class="sn"></td><td><input placeholder="Email or user name" class="se"></td><td><select class="sr"><option value="staff">Staff</option><option value="manager">Manager</option><option value="owner">Owner</option></select></td>`;$("staffT").appendChild(tr);}
$("addStaff").onclick=()=>staffRow();
async function post(u,b){const r=await fetch(u,{method:"POST",headers:{"Content-Type":"application/json","X-CSRF":CSRF},credentials:"same-origin",body:JSON.stringify(b)});if(!r.ok)throw new Error((await r.text()).trim());return r.json();}
async function status(){try{const s=await (await fetch("/provision/status",{credentials:"same-origin",cache:"no-store"})).json();
 $("statusC").innerHTML=s.pending?`<b class="ok">A store is waiting to be set up</b> <span class="m">(key works until ${new Date(s.expires*1000).toLocaleString()}; ${s.inRender?"saved in Render ✓":"<span class=bad>not saved in Render yet</span>"})</span>. Making a new key replaces it.`:(s.renderHasOld?`<b class="bad">STORE_PROFILE in Render is used or expired – remove it.</b>`:`No store waiting.`);
 $("saved").innerHTML=s.inRender?`<b class="ok">✓ Saved in Render.</b>`:`Not in Render yet – after Save, Render restarts (about a minute); this line turns green.`;}catch(e){}}
$("loginF").onsubmit=async e=>{e.preventDefault();$("lmsg").textContent="";try{const j=await post("/provision/login",{password:$("pw").value});CSRF=j.csrf;HOST=j.host;$("pw").value="";$("loginF").classList.add("hidden");$("profF").classList.remove("hidden");staffRow();status();}catch(x){$("lmsg").textContent=x.message;}};
$("profF").onsubmit=async e=>{e.preventDefault();$("pmsg").textContent="";
 const v=id=>$(id).value.trim();
 if(!/^[0-9]{8}$/.test(v("setupPin"))){$("pmsg").textContent="The Setup PIN is 8 digits.";return;}
 const staff=[...$("staffT").querySelectorAll("tr")].map(r=>({name:r.querySelector(".sn").value.trim(),login:r.querySelector(".se").value.trim(),role:r.querySelector(".sr").value})).filter(s=>s.name&&s.login);
 const prof={v:1,storeName:v("storeName"),storeAddress:v("storeAddress"),storePhone:v("storePhone"),taxPct:v("taxPct"),open:v("open"),close:v("close"),
  shifts:v("shifts").split(",").map(s=>s.trim()).filter(Boolean),usesPDI:v("usesPDI"),gateway:v("gateway"),lotteryRetailer:v("lotteryRetailer"),lotteryTerminal:v("lotteryTerminal"),noLottery:$("noLottery").checked,
  owner:{name:v("ownerName"),email:v("ownerEmail")},setupPin:v("setupPin"),
  email:{mode:v("emMode"),host:v("emHost"),port:parseInt(v("emPort")||"0",10),user:v("emUser"),from:v("emFrom"),secret:$("emSecret").value},staff,createdAt:new Date().toISOString()};
 const rnd=crypto.getRandomValues(new Uint8Array(16)); let sec=""; for(const b of rnd)sec+=B32[b&31]; sec=sec.slice(0,16);
 const key=relayName(HOST)+"-"+sec.match(/.{4}/g).join("-");
 const salt=crypto.getRandomValues(new Uint8Array(16)), iv=crypto.getRandomValues(new Uint8Array(12)), id=b64(crypto.getRandomValues(new Uint8Array(12))).replace(/[+/=]/g,c=>({"+":"-","/":"_","=":""})[c]);
 const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(sec),"PBKDF2",false,["deriveKey"]);
 const k=await crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt,iterations:600000},base,{name:"AES-GCM",length:256},false,["encrypt"]);
 const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:new TextEncoder().encode(id)},k,new TextEncoder().encode(JSON.stringify(prof)));
 const token=await hex("cs247-claim:"+sec);
 const blob={v:1,id,salt:b64(salt),iv:b64(iv),ct:b64(ct),verifier:await hex(token),expires:Math.floor(Date.now()/1000)+7*86400};
 try{await post("/provision/save",blob);}catch(x){$("pmsg").textContent=x.message;return;}
 BLOB=JSON.stringify(blob); $("emSecret").value=""; $("setupPin").value="";
 $("key").textContent=key; $("profF").classList.add("hidden"); $("done").classList.remove("hidden"); status(); setInterval(status,15000);};
$("copyBlob").onclick=async()=>{try{await navigator.clipboard.writeText(BLOB);$("copyBlob").textContent="Copied ✓";}catch(e){prompt("Copy this:",BLOB);}};
</script></body></html>
"""
