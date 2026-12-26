"""QRSR Premium Multi: share any format, including multiple files with one QR."""
from pathlib import Path
from threading import RLock, Thread
from contextlib import contextmanager
from flask import Flask, abort, jsonify, redirect, render_template_string, request, send_file, url_for
import base64
import hashlib
import io
import os
import qrcode
import re
import secrets
import socket
import sqlite3
import time
import uuid

app = Flask(__name__)
MIB = 1024 * 1024
TTL = 30 * 60
MAX_FILE = 25 * MIB
MAX_GROUP = 100 * MIB
MAX_FILES = 10
MAX_DISK = 1024 * MIB
app.config["MAX_CONTENT_LENGTH"] = 101 * MIB
DATA = Path(__file__).resolve().parent / "qrsr_fixed30_data"
FILES = DATA / "files"
DB = DATA / "qrsr.sqlite3"
LOCK = RLock()


def uid():
    return uuid.uuid4().hex


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def recovery_key():
    return secrets.token_hex(16).upper()


@contextmanager
def database():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def init():
    FILES.mkdir(parents=True, exist_ok=True)
    with database() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY,
                recovery_hash TEXT UNIQUE,
                expires REAL NOT NULL,
                mode TEXT NOT NULL CHECK(mode IN ('send','receive')),
                deleted INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                group_id TEXT NOT NULL REFERENCES groups(id),
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                created REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS files_group ON files(group_id);
        """)


def local_ip():
    if os.environ.get("QRSR_IP"):
        return os.environ["QRSR_IP"]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return socket.gethostbyname(socket.gethostname())


def link(path):
    return f"http://{local_ip()}:5000{path}"


def qr(url):
    b = io.BytesIO()
    qrcode.make(url).save(b, format="PNG")
    return base64.b64encode(b.getvalue()).decode()


def group(db, gid):
    row = db.execute("SELECT * FROM groups WHERE id=? AND deleted=0", (gid,)).fetchone()
    if row is None:
        abort(404, "Link or session not found.")
    return row


def recovered(db, key):
    key = key.strip().upper()
    if not re.fullmatch(r"[0-9A-F]{32}", key):
        abort(404, "Invalid recovery key.")
    row = db.execute("SELECT * FROM groups WHERE recovery_hash=? AND mode='receive' AND deleted=0", (digest(key),)).fetchone()
    if row is None:
        abort(404, "Recovery key not found.")
    return row


def safe_name(value):
    # Keep Unicode names and extensions, but remove directory traversal and
    # characters that are unsafe on Windows or inside an archive.
    name = str(value).replace(chr(92), "/").split("/")[-1]
    name = "".join("_" if ord(ch) < 32 or ord(ch) == 127 or ch in '<>:"|?*' else ch for ch in name).strip(" .")
    if not name:
        return "download"
    stem, ext = os.path.splitext(name)
    if stem.upper() in {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}:
        stem = "_" + stem
    return (stem[:max(1,200-len(ext[:40]))] + ext[:40]).strip(" .") or "download"


def save(db, gid, upload, commit=True):
    if not upload or not upload.filename:
        abort(400, "Select a file first.")
    g = group(db, gid)
    if g["expires"] <= time.time():
        abort(410, "The 30-minute QR session has expired.")
    count, total = db.execute("SELECT COUNT(*),COALESCE(SUM(size),0) FROM files WHERE group_id=?", (gid,)).fetchone()
    if count >= MAX_FILES:
        abort(409, "Maximum 10 files per session.")
    fid = uid()
    path = FILES / fid
    try:
        upload.save(path)
        size = path.stat().st_size
        if size > MAX_FILE:
            abort(413, "Each file must be at most 25 MiB.")
        if total + size > MAX_GROUP:
            abort(409, "Session storage limit is 100 MiB.")
        used = db.execute("SELECT COALESCE(SUM(size),0) FROM files").fetchone()[0]
        if used + size > MAX_DISK:
            abort(409, "Local storage is full. Delete old recovered files.")
        if g["expires"] <= time.time():
            abort(410, "QR expired before upload was saved.")
        name = safe_name(upload.filename)
        db.execute("INSERT INTO files VALUES(?,?,?,?,?)", (fid, gid, name, size, time.time()))
        if commit:
            db.commit()
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return fid


def cleanup(now=None):
    now = time.time() if now is None else now
    with LOCK, database() as db:
        # Only PC-to-mobile items expire, or receive groups the owner manually deleted.
        rows = db.execute("""
            SELECT f.id FROM files f JOIN groups g ON g.id=f.group_id
            WHERE g.deleted=1 OR (g.mode='send' AND g.expires<=?)
        """, (now,)).fetchall()
        for row in rows:
            try:
                (FILES / row["id"]).unlink(missing_ok=True)
            except OSError:
                continue
            db.execute("DELETE FROM files WHERE id=?", (row["id"],))
        db.execute("""DELETE FROM groups WHERE (deleted=1 OR (mode='send' AND expires<=?))
                      AND NOT EXISTS(SELECT 1 FROM files WHERE group_id=groups.id)""", (now,))


def cleanup_loop():
    while True:
        time.sleep(15)
        try:
            cleanup()
        except Exception as exc:
            print("Cleanup retry:", type(exc).__name__)


@app.after_request
def headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


HEAD = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#f6f8fc"><title>QRSR — Quick Response Share Receive</title>
<script>try{document.documentElement.dataset.theme=localStorage.getItem('qrsr-theme')||'light'}catch{}</script>
<style>
:root{color-scheme:light;--bg:#f4f6fa;--surface:#fff;--soft:#f8fafc;--line:#e2e8f2;--text:#111c32;--muted:#66758c;--blue:#2563eb;--blue2:#1d4ed8;--tint:#eff5ff;--green:#087f5b;--greenbg:#eaf8f1;--red:#b42332;--redbg:#fff0f0;--shadow:0 13px 44px rgba(26,47,82,.075)}
:root[data-theme=dark]{color-scheme:dark;--bg:#0b1220;--surface:#131e31;--soft:#18253a;--line:#2b3b55;--text:#eff4ff;--muted:#a5b4cb;--blue:#5487ff;--blue2:#3266e7;--tint:#1a2b4c;--green:#6ee7b7;--greenbg:#12382d;--red:#fda4af;--redbg:#3a1e29;--shadow:0 15px 44px #0003}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{font:15px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:var(--bg);color:var(--text);min-height:100vh}
button,input{font:inherit}button,a,input{outline-offset:4px}button:focus-visible,a:focus-visible,input:focus-visible{outline:3px solid #82aaff}a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}
nav{height:72px;background:var(--surface);border-bottom:1px solid var(--line)}.nav-inner{max-width:1180px;margin:auto;padding:0 28px;display:flex;align-items:center;justify-content:space-between;height:100%;gap:16px}
.brand{display:flex;align-items:center;gap:11px;color:var(--text);font-size:23px;font-weight:800;letter-spacing:-1.3px}.brand:hover{text-decoration:none}.brand b{color:var(--blue)}
.mark{width:36px;height:36px;border-radius:11px;background:linear-gradient(145deg,#578bff,#2459e0);color:white;display:grid;place-items:center;font-size:24px;font-weight:800;box-shadow:0 4px 12px #2563eb33}
.nav-right{display:flex;align-items:center;gap:12px}.nav-link{color:var(--muted);font-size:14px;font-weight:600}.theme{background:var(--soft);border:1px solid var(--line);color:var(--text);width:38px;height:38px;border-radius:11px;cursor:pointer;font-size:17px}
main{max-width:1120px;margin:0 auto;padding:36px 28px 10px}.hero{position:relative;overflow:hidden;background:#11254b;background:linear-gradient(125deg,#101f40,#153b83 78%,#2156ca);border-radius:24px;padding:34px 40px;color:white;margin-bottom:28px;box-shadow:0 15px 30px #14366b1a}
.hero h1{font-size:clamp(28px,4vw,43px);line-height:1.12;letter-spacing:-1.9px;margin:0 0 12px;max-width:590px}.hero p{color:#c8d8f7;margin:0;max-width:590px;font-size:15px}.hero-content{position:relative;z-index:1}.hero-art{position:absolute;width:230px;height:230px;right:14px;top:-13px;opacity:.54;transform:rotate(-12deg);pointer-events:none}.hero-art:before,.hero-art:after{content:"";position:absolute;border:1px solid #a4c5fc55;border-radius:32px;width:175px;height:175px;top:31px;left:28px}.hero-art:after{width:125px;height:125px;top:56px;left:53px}.hero-art span{position:absolute;left:75px;top:71px;border:1px solid #b6d6ff77;background:#608de433;border-radius:22px;width:80px;height:80px;display:grid;place-items:center;color:white;font-size:47px}
h1,h2,h3{line-height:1.2;letter-spacing:-.5px}h1{font-size:32px;margin:0 0 8px}h2{font-size:20px;margin:0 0 8px}h3{font-size:15px;margin:0 0 10px}p{color:var(--muted);margin:0 0 14px}
.pagehead{display:flex;justify-content:space-between;gap:14px;align-items:center;margin-bottom:24px}.pagehead p{margin:0}.grid{display:grid;grid-template-columns:1.2fr 1fr;gap:18px;align-items:stretch}.card{background:var(--surface);border:1px solid var(--line);border-radius:21px;padding:25px;box-shadow:var(--shadow);min-width:0;margin-bottom:18px;animation:enter .35s ease both}.card-head{display:flex;gap:13px;align-items:center;margin-bottom:18px}.card-head p{margin:0;font-size:13px}.icon-box{width:42px;height:42px;flex:none;border-radius:13px;display:grid;place-items:center;background:var(--tint);color:var(--blue);font-size:24px;font-weight:600}.icon-box.green{background:var(--greenbg);color:var(--green)}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;border:1px solid transparent;background:#2563eb;color:white;border-radius:11px;padding:12px 18px;font-size:14px;font-weight:650;cursor:pointer;transition:background .18s,transform .18s,box-shadow .18s;text-decoration:none;min-height:45px}
button:hover,.btn:hover{color:white;background:#1d4ed8;box-shadow:0 5px 15px #2563eb22;text-decoration:none}button:active,.btn:active{transform:translateY(1px)}button:disabled{opacity:.5;cursor:not-allowed;transform:none;box-shadow:none}.wide{width:100%}.secondary{background:var(--surface);border-color:var(--line);color:var(--text)}.secondary:hover{background:var(--soft);color:var(--text);box-shadow:none}.danger{background:var(--redbg);color:var(--red);border-color:transparent}.danger:hover{background:var(--redbg);color:var(--red);filter:brightness(.95)}
input[type=text]{width:100%;min-width:0;height:47px;background:var(--soft);color:var(--text);border:1px solid var(--line);border-radius:10px;padding:12px;outline:none}input[type=text]:focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--tint)}label{display:block;font-weight:650;margin-bottom:8px}.small{font-size:12px;color:var(--muted);line-height:1.55}.key{font-family:ui-monospace,Consolas,monospace;font-size:13px;letter-spacing:.3px}
.drop{display:block;text-align:center;border:1.5px dashed #94b5ef;border-radius:15px;background:var(--tint);padding:23px 12px;margin:0 0 14px;cursor:pointer;transition:background .2s,border .2s}.drop:hover,.drop.drag{border-color:var(--blue);background:var(--soft)}.drop .upload-icon{display:block;font-size:23px;color:var(--blue);line-height:1;margin:0 0 9px}.drop strong{display:block;color:var(--text);font-size:14px}.drop small{display:block;font-weight:400;color:var(--muted);margin-top:6px;font-size:12px}.visually-hidden{position:absolute;width:1px;height:1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}
.selected{display:flex;align-items:center;justify-content:space-between;gap:9px;border:1px solid var(--line);border-radius:11px;padding:11px 12px;margin:0 0 11px;font-size:13px}.selected span{overflow-wrap:anywhere;min-width:0}.selection-list{display:block}.selection-summary{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;font-weight:650}.selection-row{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 0;border-top:1px solid var(--line)}.selection-row span{flex:1}.selection-row small{display:block;color:var(--muted);font-weight:400}.selected button{min-height:29px;padding:3px 8px}.qr-well{padding:18px;border-radius:16px;background:var(--soft);border:1px solid var(--line);display:grid;place-items:center;margin:16px 0}.qr-frame{background:#fff;padding:12px;border-radius:15px;border:1px solid #dde7f5;display:inline-flex}.qr{display:block;width:224px;max-width:100%;height:auto;image-rendering:pixelated}.qr-guide{font-size:12px;color:var(--muted);margin:12px 0 0;text-align:center}.receive-flow{display:grid;gap:9px;margin:8px 0 19px}.flowrow{display:flex;align-items:center;gap:12px;padding:11px 12px;background:var(--soft);border:1px solid var(--line);border-radius:12px;font-size:13px}.flowrow b{color:var(--blue);background:var(--tint);border-radius:8px;width:28px;height:28px;display:grid;place-items:center}
.timer{display:inline-flex;align-items:center;gap:7px;color:var(--blue);background:var(--tint);padding:8px 11px;border-radius:9px;font-size:13px;font-weight:700;white-space:nowrap;margin:0}.timer.expired{color:var(--muted);background:var(--soft)}.timerbar{height:4px;background:var(--line);border-radius:999px;margin:12px 0;overflow:hidden}.timerbar span{display:block;width:100%;height:100%;background:#2563eb;transition:width .6s linear}
.success{color:var(--green)}.error{color:var(--red)}.file{display:flex;align-items:center;gap:11px;justify-content:space-between;border:1px solid var(--line);border-radius:12px;padding:12px;margin-top:10px;animation:enter .25s ease}.name{overflow-wrap:anywhere;min-width:0;flex:1;font-size:13px;font-weight:600}.file-icon{display:grid;place-items:center;background:var(--tint);color:var(--blue);border-radius:9px;width:34px;height:39px;flex:none;font-size:17px}.file .btn{padding:9px 12px;min-height:36px;font-size:12px}
.empty{ text-align:center;padding:31px 12px;background:var(--soft);border:1px dashed var(--line);border-radius:15px;margin:14px 0}.empty .icon-box{margin:0 auto 12px}.empty p{margin:0;font-size:13px}.statusline{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--muted)}.dot{height:8px;width:8px;background:#13ad74;border-radius:50%;box-shadow:0 0 0 4px #13ad741c;flex:none}.rule{border:0;border-top:1px solid var(--line);margin:20px 0}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.between{justify-content:space-between}.recover-layout{display:grid;grid-template-columns:1fr 1.15fr;gap:18px;align-items:center}.recover-layout p{margin:0;font-size:13px}.key-row{display:flex;gap:9px}.key-row input{flex:1}.key-row button{flex:none}.link{overflow-wrap:anywhere}.hidden,[hidden]{display:none!important}
progress{width:100%;height:8px;appearance:none;accent-color:#2563eb;margin:10px 0}progress::-webkit-progress-bar{background:var(--line);border-radius:99px}progress::-webkit-progress-value{background:#2563eb;border-radius:99px}
.footer{max-width:1120px;margin:auto;color:var(--muted);font-size:12px;padding:12px 28px 32px;display:flex;justify-content:space-between;gap:15px;border-top:1px solid var(--line)}@keyframes enter{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
@media(max-width:720px){nav{height:62px}.nav-inner{padding:0 17px}.nav-link{display:none}main{padding:22px 16px 4px}.hero{padding:27px 23px}.hero h1{letter-spacing:-1px}.hero-art{display:none}.grid,.recover-layout{grid-template-columns:1fr;gap:0}.card{padding:19px;border-radius:17px;margin-bottom:14px}.recover-layout{gap:14px}.pagehead{align-items:flex-start;flex-direction:column}.pagehead h1{font-size:27px}.footer{padding:12px 16px 25px;flex-direction:column}.file{padding:10px}.file .btn{padding:9px}.key-row{flex-wrap:wrap}.key-row input{min-width:160px}.key{font-size:12px}}
</style></head><body>
<nav><div class="nav-inner"><a class="brand" href="/"><span class="mark" aria-hidden="true">⇄</span>QRS<b>R</b></a><div class="nav-right"><a href="/" class="nav-link">Transfer workspace</a><button type="button" class="theme" id="theme" aria-label="Toggle dark mode">◐</button></div></div></nav>
<main>"""
TAIL = """</main><footer class="footer"><span>QRSR · Quick Response Share Receive</span><span>Local network prototype</span></footer>
<script>
const themeButton=document.getElementById('theme');
function syncTheme(){const dark=document.documentElement.dataset.theme==='dark';themeButton.textContent=dark?'☀':'◐';themeButton.setAttribute('aria-label',dark?'Switch to light mode':'Switch to dark mode');}
themeButton.onclick=()=>{const value=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=value;try{localStorage.setItem('qrsr-theme',value)}catch{}syncTheme()};syncTheme();
document.querySelectorAll('[data-drop]').forEach(zone=>{
 const input=document.getElementById(zone.dataset.drop);
 const selected=document.getElementById(zone.dataset.drop+'-selected');
 function update(){
  const files=Array.from(input.files);selected.replaceChildren();selected.hidden=!files.length;if(!files.length)return;
  const size=n=>n===0?'0 B':n>=1048576?(n/1048576).toFixed(2)+' MiB':Math.ceil(n/1024)+' KiB';
  const summary=document.createElement('div');summary.className='selection-summary';
  const info=document.createElement('span');info.textContent=files.length+' file(s) · '+size(files.reduce((n,f)=>n+f.size,0));
  const clear=document.createElement('button');clear.type='button';clear.className='secondary';clear.textContent='Clear all';clear.onclick=()=>{if(input.disabled)return;input.value='';update();};summary.append(info,clear);selected.append(summary);
  files.forEach((f,i)=>{const row=document.createElement('div');row.className='selection-row';const info=document.createElement('span');info.textContent=f.name;const detail=document.createElement('small');detail.textContent=size(f.size);info.append(detail);const remove=document.createElement('button');remove.type='button';remove.className='secondary';remove.textContent='×';remove.setAttribute('aria-label','Remove '+f.name);remove.onclick=()=>{if(input.disabled)return;const dt=new DataTransfer();files.forEach((item,j)=>{if(i!==j)dt.items.add(item)});input.files=dt.files;update();};row.append(info,remove);selected.append(row);});
 }
 input.addEventListener('change',update);
 zone.addEventListener('dragover',e=>{e.preventDefault();if(!input.disabled)zone.classList.add('drag')});
 zone.addEventListener('dragleave',()=>zone.classList.remove('drag'));
 zone.addEventListener('drop',e=>{e.preventDefault();zone.classList.remove('drag');if(input.disabled)return;const files=e.dataTransfer.files;if(files.length){const dt=new DataTransfer();Array.from(files).slice(0,input.multiple?files.length:1).forEach(f=>dt.items.add(f));input.files=dt.files;update();}});
 zone.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();if(!input.disabled)input.click()}});
});
</script></body></html>"""

TIMER = """
<script>
const deadline={{ expires_ms|tojson }}, offset={{ now_ms|tojson }}-Date.now();
function clock(){
 const remaining=Math.max(0,Math.ceil((deadline-Date.now()-offset)/1000));
 document.getElementById('timer').textContent=remaining? 'QR expires in '+Math.floor(remaining/60)+':'+String(remaining%60).padStart(2,'0'):'QR expired';
 const bar=document.getElementById('timerBar');if(bar)bar.style.width=Math.min(100,remaining/1800*100)+'%';if(!remaining){document.getElementById('timer').classList.add('expired');const target=document.getElementById('qrArea');if(target)target.classList.add('hidden');const msg=document.getElementById('expiredMessage');if(msg)msg.classList.remove('hidden');}
}
clock();setInterval(clock,1000);
</script>"""


@app.get("/")
def home():
    return render_template_string(HEAD+"""
    <section class="hero"><div class="hero-content"><h1>Share files in a scan.</h1><p>Move files between your computer and phone with a temporary QR code. No apps or accounts required.</p></div><div class="hero-art" aria-hidden="true"><span>⇄</span></div></section>
    <div class="pagehead"><div><h2>Transfer workspace</h2><p>Choose a transfer direction to get started.</p></div><span class="timer">◷ &nbsp; 30-minute QR validity</span></div>
    <div class="grid">
      <section class="card"><div class="card-head"><span class="icon-box" aria-hidden="true">↗</span><div><h2>Send files</h2><p>PC to mobile</p></div></div>
        <form id="sendForm" action="{{url_for('send')}}" method="post" enctype="multipart/form-data">
          <label class="drop" for="sendFile" data-drop="sendFile" tabindex="0"><span class="upload-icon" aria-hidden="true">↑</span><strong>Drop files or browse</strong><small>All formats · up to 10 files · 100 MiB total</small></label>
          <input class="visually-hidden" id="sendFile" type="file" name="file" multiple required>
          <div class="selected selection-list" id="sendFile-selected" hidden></div>
          <button class="wide" type="submit" id="sendButton">Generate download QR <span aria-hidden="true">→</span></button>
          <p id="sendMessage" role="status" class="small" style="margin-top:10px"></p>
        </form>
      </section>
      <section class="card"><div class="card-head"><span class="icon-box green" aria-hidden="true">↙</span><div><h2>Receive files</h2><p>Mobile to PC</p></div></div>
        <div class="receive-flow"><div class="flowrow"><b>1</b> Create your upload QR</div><div class="flowrow"><b>2</b> Scan and upload from your phone</div><div class="flowrow"><b>3</b> Save the recovery key to fetch later</div></div>
        <form action="{{url_for('receive')}}" method="post"><button class="wide" type="submit">Generate receive QR <span aria-hidden="true">→</span></button></form>
      </section>
    </div>
    <section class="card recover-layout"><div class="card-head" style="margin:0"><span class="icon-box" aria-hidden="true">⌘</span><div><h2>Fetch files</h2><p>Recover completed mobile uploads with your unique key, even after the QR expires.</p></div></div>
      <form action="{{url_for('fetch')}}" method="post"><label for="key">Recovery key</label><div class="key-row">
        <input id="key" type="text" name="key" placeholder="Enter your 32-character key" required autocomplete="off" spellcheck="false" maxlength="32">
        <button type="submit">Fetch files →</button></div></form>
    </section>
    <script>
    const sf=document.getElementById('sendForm');sf.addEventListener('submit',e=>{const files=Array.from(document.getElementById('sendFile').files);if(!files.length||files.length>10||files.some(f=>f.size>25*1024*1024)||files.reduce((n,f)=>n+f.size,0)>100*1024*1024){e.preventDefault();document.getElementById('sendMessage').textContent='Select up to 10 files, 25 MiB each and 100 MiB in total.';return;}document.getElementById('sendButton').disabled=true;document.getElementById('sendButton').textContent='Uploading and generating QR…';document.getElementById('sendMessage').textContent='Please keep this page open.';});
    </script>
    """+TAIL)


@app.post("/send")
def send():
    uploads = request.files.getlist("file")
    if not uploads or any(not f.filename for f in uploads):
        abort(400, "Choose at least one file.")
    if len(uploads) > MAX_FILES:
        abort(409, "Maximum 10 files per session.")
    stored = []
    gid = uid()
    try:
        with LOCK, database() as db:
            db.execute("INSERT INTO groups VALUES(?,?,?,'send',0)",(gid,None,time.time()+TTL))
            for upload in uploads:
                stored.append(save(db,gid,upload,commit=False))
            expires = time.time()+TTL
            db.execute("UPDATE groups SET expires=? WHERE id=?",(expires,gid))
            names = [row["name"] for row in db.execute("SELECT name FROM files WHERE group_id=? ORDER BY created,id",(gid,))]
    except Exception:
        for fid in stored:
            (FILES/fid).unlink(missing_ok=True)
        raise
    url=link(url_for("direct_download",gid=gid))
    return render_template_string(HEAD+"""
      <div class="pagehead"><div><h1>Your QR is ready.</h1><p>Scan with your phone to download {{ 'each file individually' if names|length > 1 else 'the original file' }}.</p></div><a class="btn secondary" href="/">← New transfer</a></div>
      <div class="grid"><section class="card"><div class="card-head"><span class="icon-box">↗</span><div><h2>Download QR</h2><p>PC to mobile</p></div></div>
        <p class="timer" id="timer"></p><div class="timerbar"><span id="timerBar"></span></div>
        <div id="qrArea"><div class="qr-well"><div class="qr-frame"><img class="qr" src="data:image/png;base64,{{qr_data}}" alt="Direct download QR"></div><p class="qr-guide">Open the camera app on your other device.</p></div>
        <a class="btn wide" href="{{url}}">{{ 'Open file downloads' if names|length > 1 else 'Download file' }} ↓</a></div><p id="expiredMessage" class="small hidden">This QR has expired. Start a new transfer from the home page.</p>
      </section><section class="card"><h2>Transfer details</h2><p>{{ names|length }} file(s) ready. {% if names|length > 1 %}Every file is available in its original format.{% endif %}</p>{% for filename in names %}<div class="file"><span class="file-icon">↗</span><span class="name">{{filename}}</span></div>{% endfor %}<hr class="rule"><h3>How to download</h3><div class="receive-flow"><div class="flowrow"><b>1</b> Scan the QR with your mobile camera</div><div class="flowrow"><b>2</b> Open the scanned link</div><div class="flowrow"><b>3</b> {{ "Download all files individually or choose each file" if names|length > 1 else "Download starts directly" }}</div></div><p class="small">The download link is temporary and expires after 30 minutes.</p></section></div>
    """+TIMER+TAIL,qr_data=qr(url),url=url,names=names,expires_ms=int(expires*1000),now_ms=int(time.time()*1000))


@app.get("/d/<gid>")
def direct_download(gid):
    with LOCK,database() as db:
        g=group(db,gid)
        if g["mode"]!="send":
            abort(404)
        if g["expires"]<=time.time():
            abort(410,"Download QR has expired.")
        rows=db.execute("SELECT * FROM files WHERE group_id=? ORDER BY created,id",(gid,)).fetchall()
        if not rows or any(not (FILES/f["id"]).is_file() for f in rows):
            abort(404, "One or more files are missing.")
        if len(rows)==1:
            f=rows[0]
            return send_file(FILES/f["id"],as_attachment=True,download_name=f["name"],mimetype="application/octet-stream",conditional=False)
        expires=g["expires"]
        items=[{"name":f["name"],"size":f["size"],"url":url_for("send_file_direct",gid=gid,fid=f["id"])} for f in rows]
    return render_template_string(HEAD+"""
    <div class="pagehead"><div><h1>Your files are ready.</h1><p>Download each file separately in its original format.</p></div></div>
    <section class="card" style="max-width:660px;margin-inline:auto">
      <div class="card-head"><span class="icon-box">↓</span><div><h2>Shared files</h2><p>{{items|length}} files · {{total}}</p></div></div>
      <p class="timer" id="timer"></p><div class="timerbar"><span id="timerBar"></span></div>
      <div id="qrArea">
        <button class="wide" type="button" id="downloadAll">Download all individually ↓</button>
        <progress id="downloadProgress" class="hidden" max="{{items|length}}" value="0"></progress>
        <p class="small" id="downloadStatus" role="status" style="margin-top:10px">Tap once to request each file in order. Your browser may ask to allow multiple downloads.</p>
        <hr class="rule">
        {% for file in items %}<div class="file"><span class="file-icon">↓</span>
          <span class="name">{{file.name}}<small style="display:block;color:var(--muted);font-weight:400">{{ "%.1f"|format(file.size/1048576) }} MiB</small></span>
          <a class="btn secondary" href="{{file.url}}" download>Download ↓</a></div>{% endfor %}
        <p class="small" style="margin-top:14px">If your browser blocks multiple downloads, use the separate Download buttons above.</p>
      </div>
      <p id="expiredMessage" class="small hidden">This link has expired. Ask the sender for a new QR code.</p>
    </section>
    <script>
    const files={{items|tojson}}, allButton=document.getElementById('downloadAll');
    const status=document.getElementById('downloadStatus'), progress=document.getElementById('downloadProgress');
    let downloading=false;
    allButton.addEventListener('click',async()=>{
      if(downloading)return;
      downloading=true;allButton.disabled=true;progress.classList.remove('hidden');progress.value=0;
      let completed=0;
      try{
        for(const file of files){
          status.textContent='Preparing '+(completed+1)+' of '+files.length+': '+file.name;
          const res=await fetch(file.url,{cache:'no-store'});
          if(!res.ok){throw Error(res.status===410||res.status===404?'The link expired or a file is missing.':'Could not fetch '+file.name);}
          const blob=await res.blob(), href=URL.createObjectURL(blob);
          const a=document.createElement('a');a.href=href;a.download=file.name;document.body.appendChild(a);a.click();a.remove();
          setTimeout(()=>URL.revokeObjectURL(href),60000);
          progress.value=++completed;
          await new Promise(resolve=>setTimeout(resolve,700));
        }
        status.textContent='Requested all '+completed+' downloads. Check your browser downloads; use the individual buttons for any missing files.';
      }catch(e){status.textContent=completed+' download(s) requested. '+e.message+' Use the individual links to retry.';}
      finally{downloading=false;allButton.disabled=false;}
    });
    </script>
    """+TIMER+TAIL,items=items,total=f"{sum(f['size'] for f in items)/MIB:.1f} MiB",expires_ms=int(expires*1000),now_ms=int(time.time()*1000))


@app.get("/d/<gid>/file/<fid>")
def send_file_direct(gid,fid):
    with LOCK,database() as db:
        g=group(db,gid)
        if g["mode"]!="send":
            abort(404)
        if g["expires"]<=time.time():
            abort(410,"Download QR has expired.")
        f=db.execute("SELECT * FROM files WHERE group_id=? AND id=?",(gid,fid)).fetchone()
        if not f or not (FILES/f["id"]).is_file():
            abort(404,"File not found in this session.")
        return send_file(FILES/f["id"],as_attachment=True,download_name=f["name"],mimetype="application/octet-stream",conditional=False)


@app.post("/receive")
def receive():
    key=recovery_key()
    with LOCK,database() as db:
        db.execute("INSERT INTO groups VALUES(?,?,?,'receive',0)",(uid(),digest(key),time.time()+TTL))
    return redirect(url_for("fetch_view",key=key),code=303)


@app.post("/fetch")
def fetch():
    key=request.form.get("key","").strip().upper()
    with LOCK,database() as db:
        recovered(db,key)
    return redirect(url_for("fetch_view",key=key),code=303)


@app.get("/fetch/<key>")
def fetch_view(key):
    key=key.upper()
    with LOCK,database() as db:
        g=recovered(db,key)
    upload_url=link(url_for("mobile_upload",gid=g["id"]))
    return render_template_string(HEAD+"""
    <div class="pagehead"><div><h1>Receive files</h1><p>Scan from your phone or fetch your saved uploads.</p></div><a class="btn secondary" href="/">← New transfer</a></div>
    <div class="grid">
      <section class="card"><div class="card-head"><span class="icon-box green">↙</span><div><h2>Upload QR</h2><p>Mobile to PC</p></div></div>
        <p class="timer" id="timer"></p><div class="timerbar"><span id="timerBar"></span></div>
        <div id="qrArea"><div class="qr-well"><div class="qr-frame"><img class="qr" src="data:image/png;base64,{{qr_data}}" alt="Mobile upload QR"></div><p class="qr-guide">Scan on your phone · upload up to 10 files</p></div><a class="btn secondary wide" href="{{upload_url}}">Open upload page ↗</a></div>
        <p id="expiredMessage" class="small hidden">QR expired. Your completed uploads can still be recovered.</p>
        <hr class="rule"><h3>Recovery key</h3><div class="key-row"><input class="key" type="text" readonly value="{{key}}" id="key" aria-label="Recovery key"><button id="copy" class="secondary">Copy key</button></div>
        <p class="small" style="margin-top:10px">Save this key to recover completed uploads after the QR expires. Anyone with the key can access and delete the files.</p><p id="copyStatus" class="success small" role="status"></p>
      </section>
      <section class="card"><div class="card-head"><span class="icon-box">↓</span><div><h2>Incoming files</h2><p>Automatically refreshes every 2 seconds</p></div></div>
        <div class="statusline"><span class="dot"></span><span id="status" role="status">Waiting for files…</span></div><div id="list"></div>
        <div id="empty" class="empty"><span class="icon-box">↓</span><h3>No files yet</h3><p>Uploaded files appear here automatically.</p></div>
        <hr class="rule"><form action="{{delete_url}}" method="post" onsubmit="return confirm('Permanently delete every file for this key and revoke the QR?')">
          <button class="danger" type="submit">Delete recovered files</button>
        </form>
      </section>
    </div>
    <script>
    document.getElementById('copy').onclick=async()=>{
      const el=document.getElementById('key');el.select();
      try{await navigator.clipboard.writeText(el.value);document.getElementById('copyStatus').textContent='Key copied.';}
      catch{document.getElementById('copyStatus').textContent='Copy the selected key manually.';}
    };
    let last=null;
    async function refresh(){
      const status=document.getElementById('status'),list=document.getElementById('list');
      try{
        const r=await fetch({{api_url|tojson}},{cache:'no-store'});
        if(r.status===404){status.textContent='Recovery key revoked.';list.replaceChildren();document.getElementById('empty').hidden=true;return;}
        if(!r.ok)throw Error();
        const d=await r.json();status.textContent=d.files.length?d.files.length+' file(s) available': 'No completed uploads yet.';
        document.getElementById('empty').hidden=d.files.length>0; const json=JSON.stringify(d.files);
        if(json!==last){list.replaceChildren();for(const f of d.files){
          const row=document.createElement('div');row.className='file';
          const name=document.createElement('span');name.className='name';name.textContent=f.name+' ('+Math.ceil(f.size/1024)+' KiB)';
          const a=document.createElement('a');a.className='btn';a.href=f.url;a.textContent='Download';const icon=document.createElement('span');icon.className='file-icon';icon.textContent='↓';row.append(icon,name,a);list.append(row);
        }last=json;}
      }catch{status.textContent='Connection interrupted. Retrying…';}
      setTimeout(refresh,2000);
    }
    refresh();
    </script>
    """+TIMER+TAIL,key=key,qr_data=qr(upload_url),upload_url=upload_url,
      api_url=url_for("fetch_status",key=key),delete_url=url_for("delete_recovered",key=key),
      expires_ms=int(g["expires"]*1000),now_ms=int(time.time()*1000))


@app.get("/upload/<gid>")
def mobile_upload(gid):
    with LOCK,database() as db:
        g=group(db,gid)
        if g["mode"]!="receive":
            abort(404)
        if g["expires"]<=time.time():
            abort(410,"Upload QR expired. Ask the PC user for a new QR.")
    return render_template_string(HEAD+"""
      <div class="pagehead"><div><h1>Send to your PC</h1><p>Select files to upload to the receiving session.</p></div></div>
      <section class="card" style="max-width:620px;margin-inline:auto"><div class="card-head"><span class="icon-box">↑</span><div><h2>Upload files</h2><p>All file formats accepted</p></div></div>
       <p class="timer" id="timer"></p><div class="timerbar"><span id="timerBar"></span></div>
       <div id="qrArea"><form id="uploadForm">
       <label class="drop" for="picker" data-drop="picker" tabindex="0"><span class="upload-icon">↑</span><strong>Tap to choose files</strong><small>25 MiB per file · 10 files · 100 MiB total</small></label>
       <input class="visually-hidden" id="picker" type="file" multiple required><div id="picker-selected" class="selected selection-list" hidden></div>
       <button class="wide" id="submit" type="submit">Upload files →</button></form></div>
       <p id="expiredMessage" class="small hidden">QR expired. Ask the receiving user for a new upload QR.</p>
       <progress id="progress" class="hidden" max="100" value="0"></progress><p id="message" role="status" style="margin-top:12px"></p>
       <p class="small">Completed uploads are stored on the PC. If an upload fails, reconnect and retry it before the QR expires.</p>
      </section>
      <script>
      const picker=document.getElementById('picker'),button=document.getElementById('submit'),bar=document.getElementById('progress'),message=document.getElementById('message');
      const endpoint={{api_url|tojson}};let busy=false;
      function send(file){
        return new Promise((resolve,reject)=>{
          const xhr=new XMLHttpRequest();xhr.open('POST',endpoint);xhr.timeout=180000;
          xhr.upload.onprogress=e=>{if(e.lengthComputable){bar.value=Math.round(e.loaded/e.total*100);message.textContent=file.name+' — '+(bar.value===100?'Saving…':bar.value+'%');}};
          xhr.onload=()=>{if(xhr.status===201)return resolve();let m='Upload failed';try{m=JSON.parse(xhr.responseText).error||m}catch{}reject(Error(m));};
          xhr.onerror=()=>reject(Error('Internet connection lost. Check with the receiver before retrying.'));
          xhr.ontimeout=()=>reject(Error('Upload timed out. Check with the receiver before retrying.'));
          const form=new FormData();form.append('file',file);xhr.send(form);
        });
      }
      document.getElementById('uploadForm').onsubmit=async e=>{
        e.preventDefault();if(busy)return;const selected=Array.from(picker.files);
        if(!selected.length||selected.length>10||selected.some(f=>f.size>25*1024*1024)||selected.reduce((n,f)=>n+f.size,0)>100*1024*1024){message.textContent='Select up to 10 files, 25 MiB each and 100 MiB in total.';return;}
        busy=true;picker.disabled=true;button.disabled=true;bar.classList.remove('hidden');let done=0;
        try{for(const f of selected){bar.value=0;await send(f);done++;}message.textContent=done+' file(s) uploaded successfully.';message.className='success';}
        catch(e){message.textContent=done+' completed. '+e.message;message.className='error';}
        finally{busy=false;picker.disabled=false;button.disabled=false;picker.value='';picker.dispatchEvent(new Event('change'));bar.classList.add('hidden');}
      };
      </script>
    """+TIMER+TAIL,api_url=url_for("upload_api",gid=gid),expires_ms=int(g["expires"]*1000),now_ms=int(time.time()*1000))


@app.post("/api/upload/<gid>")
def upload_api(gid):
    if request.content_length is not None and request.content_length > 26*MIB:
        abort(413, "Each mobile upload must be at most 25 MiB.")
    f=request.files.get("file")
    with LOCK,database() as db:
        g=group(db,gid)
        if g["mode"]!="receive":
            abort(403)
        save(db,gid,f)
    return jsonify(ok=True),201


@app.get("/api/fetch/<key>")
def fetch_status(key):
    with LOCK,database() as db:
        g=recovered(db,key)
        rows=db.execute("SELECT * FROM files WHERE group_id=? ORDER BY created",(g["id"],)).fetchall()
        return jsonify(files=[{"name":f["name"],"size":f["size"],"url":url_for("recovery_download",key=key,fid=f["id"])} for f in rows])


@app.get("/fetch/<key>/file/<fid>")
def recovery_download(key,fid):
    with LOCK,database() as db:
        g=recovered(db,key)
        f=db.execute("SELECT * FROM files WHERE id=? AND group_id=?",(fid,g["id"])).fetchone()
        if not f or not (FILES/fid).is_file():
            abort(404,"File not found.")
        return send_file(FILES/fid,as_attachment=True,download_name=f["name"],mimetype="application/octet-stream",conditional=False)


@app.post("/fetch/<key>/delete")
def delete_recovered(key):
    with LOCK,database() as db:
        g=recovered(db,key)
        db.execute("UPDATE groups SET deleted=1 WHERE id=?",(g["id"],))
    cleanup()
    return redirect(url_for("home"),code=303)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(409)
@app.errorhandler(410)
@app.errorhandler(413)
def error(e):
    if request.path.startswith("/api/"):
        return jsonify(error=e.description),e.code
    return render_template_string(HEAD+'<section class="card"><h2>{{code}}</h2><p>{{message}}</p><a href="/">Return to QRSR</a></section>'+TAIL,code=e.code,message=e.description),e.code


if __name__=="__main__":
    init()
    cleanup()
    Thread(target=cleanup_loop,daemon=True).start()
    print("QRSR Premium Individual running")
    print("PC: http://localhost:5000")
    print("Mobile: "+link("/"))
    app.run(host="0.0.0.0",port=5000,debug=False)
