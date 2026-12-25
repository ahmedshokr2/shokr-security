from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import sqlite3
from typing import Literal
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

DB = Path(os.environ.get("SHOKR_DB", Path(__file__).resolve().parent.parent / "shokr_security.db"))
app = FastAPI(title="SHOKR Security", version="0.1.0", description="Defensive local security log monitoring")
THRESHOLD, WINDOW_MINUTES = 5, 10

@contextmanager
def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()

_ready = False

def init():
    """Create the tables if they are missing.

    Runs at import time and on the ASGI startup event, so the app also works
    behind WSGI adapters such as a2wsgi and on hosts that never fire startup.
    """
    global _ready
    if _ready:
        return
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, username TEXT NOT NULL, source_ip TEXT NOT NULL, event_type TEXT NOT NULL, created_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, source_ip TEXT NOT NULL, reason TEXT NOT NULL, event_count INTEGER NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open')")
    _ready = True

@app.on_event("startup")
def _on_startup():
    init()

init()

class Event(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    source_ip: str = Field(min_length=3, max_length=45)
    event_type: Literal['login_success', 'login_failed']

def detect(ip):
    cutoff = (datetime.now(timezone.utc)-timedelta(minutes=WINDOW_MINUTES)).isoformat()
    reason = f"{THRESHOLD}+ failed logins within {WINDOW_MINUTES} minutes"
    with db() as c:
        n = c.execute("SELECT COUNT(*) n FROM events WHERE source_ip=? AND event_type='login_failed' AND created_at>=?", (ip, cutoff)).fetchone()['n']
        exists = c.execute("SELECT id FROM alerts WHERE source_ip=? AND reason=? AND status='open'", (ip, reason)).fetchone()
        if n >= THRESHOLD and not exists:
            c.execute("INSERT INTO alerts(source_ip,reason,event_count,created_at) VALUES(?,?,?,?)", (ip, reason, n, datetime.now(timezone.utc).isoformat()))

@app.get('/health')
def health(): return {'status':'ok','service':'SHOKR Security','version':'0.1.0'}

HOME_HTML = '''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SHOKR Security — defensive log monitoring</title>
<meta name="description" content="Local-first defensive security log monitoring MVP. Raises an alert after 5 failed logins from one IP within 10 minutes.">
<style>
:root{--bg:#070c16;--bg2:#0b1220;--panel:#111a2b;--panel2:#0e1626;--line:#22314a;--line2:#2c3f5c;--text:#eaf1ff;--muted:#8fa1bd;--cyan:#48d7e8;--cyan-dim:#1c6b76;--bad:#ff657a;--good:#5cdda5;--warn:#ffc46b}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:radial-gradient(1200px 600px at 15% -10%,#12203a 0%,transparent 60%),radial-gradient(900px 500px at 95% 0%,#0f2a2e 0%,transparent 55%),var(--bg);color:var(--text);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;min-height:100vh}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1080px;margin:0 auto;padding:0 20px 56px}
header.top{position:sticky;top:0;z-index:5;backdrop-filter:blur(10px);background:rgba(7,12,22,.82);border-bottom:1px solid var(--line)}
.top-in{max-width:1080px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.brand{display:flex;align-items:baseline;gap:9px;font-weight:800;letter-spacing:2.5px;font-size:19px}
.brand b{color:var(--cyan);font-weight:800}
.badge{font:600 11px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;color:#9fd8e2;background:#0d2630;border:1px solid var(--cyan-dim);padding:6px 8px;border-radius:999px}
.live{margin-left:auto;display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--good);box-shadow:0 0 0 0 rgba(92,221,165,.6);animation:pulse 2.4s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(92,221,165,.45)}70%{box-shadow:0 0 0 9px rgba(92,221,165,0)}100%{box-shadow:0 0 0 0 rgba(92,221,165,0)}}
.hero{padding:34px 0 6px}
.hero h1{margin:0 0 8px;font-size:clamp(24px,3.4vw,33px);letter-spacing:-.5px;line-height:1.2}
.hero p{margin:0;color:var(--muted);max-width:640px}
.rule{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0 4px}
.chip{font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;color:#bcd3f2;background:var(--panel2);border:1px solid var(--line);padding:8px 10px;border-radius:9px}
.chip b{color:var(--cyan);font-weight:700}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(158px,1fr));gap:12px;margin:22px 0 18px}
.card{position:relative;background:linear-gradient(180deg,var(--panel) 0%,var(--panel2) 100%);border:1px solid var(--line);border-radius:14px;padding:16px 16px 15px;overflow:hidden}
.card::before{content:"";position:absolute;inset:0 auto auto 0;height:2px;width:100%;background:linear-gradient(90deg,var(--cyan),transparent 70%);opacity:.55}
.card .label{font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);font-weight:600}
.card .num{font:800 30px/1.1 ui-monospace,SFMono-Regular,Menlo,monospace;margin-top:10px;letter-spacing:-1px}
.card .num.bad{color:var(--bad)}.card .num.good{color:var(--good)}.card .num.warn{color:var(--warn)}
.card .sub{margin-top:6px;font-size:11.5px;color:#6f83a1}
.layout{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media(max-width:760px){.layout{grid-template-columns:1fr}}
.panel{background:var(--panel2);border:1px solid var(--line);border-radius:14px;padding:6px 16px 12px}
.panel h2{display:flex;align-items:center;gap:8px;font-size:13px;letter-spacing:.07em;text-transform:uppercase;color:#b9cbe6;margin:14px 0 6px}
.panel h2 .count{font:600 11px/1 ui-monospace,monospace;color:var(--muted);background:#0a1424;border:1px solid var(--line);padding:5px 7px;border-radius:999px;letter-spacing:0}
.list{max-height:390px;overflow:auto}
.row{display:flex;gap:10px;align-items:flex-start;padding:11px 0;border-top:1px solid var(--line)}
.row:first-child{border-top:0}
.tag{flex:0 0 auto;font:700 10.5px/1 ui-monospace,monospace;letter-spacing:.06em;padding:6px 7px;border-radius:7px;border:1px solid;text-transform:uppercase;margin-top:1px}
.tag.failed{color:#ffb3c0;background:#2a1119;border-color:#5a2233}
.tag.success{color:#a9f0cd;background:#0e2620;border-color:#215a45}
.tag.open{color:#ffd9a3;background:#2a1f0e;border-color:#5c4520}
.tag.resolved{color:#a9f0cd;background:#0e2620;border-color:#215a45}
.meta{min-width:0}
.meta .main{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;color:#dbe7fb;word-break:break-word}
.meta .sub{font-size:12px;color:var(--muted);margin-top:3px;word-break:break-word}
.empty{padding:22px 0;color:var(--muted);font-size:13.5px}
.empty b{display:block;color:#c9d8ef;font-size:14px;margin-bottom:4px}
footer{margin-top:22px;border-top:1px solid var(--line);padding-top:16px;color:#6f83a1;font-size:12.5px;display:flex;gap:14px;flex-wrap:wrap;align-items:center}
.err{color:var(--bad);font-size:13px;padding:10px 0}
</style></head>
<body>
<header class="top"><div class="top-in">
  <div class="brand">SHOKR <b>SECURITY</b></div>
  <span class="badge">v0.1.0</span>
  <div class="live"><span class="dot" id="dot"></span><span id="livetext">Live · refreshes every 5s</span></div>
</div></header>
<div class="wrap">
  <section class="hero">
    <h1>Defensive login monitoring</h1>
    <p>Events submitted to this service are stored and checked for brute-force patterns. Nothing is scanned, guessed or attacked: this only looks at logs you send it.</p>
    <div class="rule">
      <span class="chip">Rule <b id="rule">5 failed logins / 10 min / IP</b></span>
      <span class="chip">Store <b>SQLite</b></span>
      <span class="chip">API docs <a href="/docs">/docs</a></span>
    </div>
  </section>

  <section class="cards">
    <div class="card"><div class="label">Total events</div><div class="num" id="total">—</div><div class="sub">submitted auth events</div></div>
    <div class="card"><div class="label">Failed logins</div><div class="num bad" id="failed">—</div><div class="sub">counted by the rule</div></div>
    <div class="card"><div class="label">Successful logins</div><div class="num good" id="success">—</div><div class="sub">no action needed</div></div>
    <div class="card"><div class="label">Open alerts</div><div class="num warn" id="alerts">—</div><div class="sub">awaiting review</div></div>
  </section>

  <div class="layout">
    <section class="panel">
      <h2>Recent events <span class="count" id="ecount">0</span></h2>
      <div class="list" id="events"><div class="empty">Loading…</div></div>
    </section>
    <section class="panel">
      <h2>Security alerts <span class="count" id="acount">0</span></h2>
      <div class="list" id="alertlist"><div class="empty">Loading…</div></div>
    </section>
  </div>

  <footer>
    <span>Version 0.1.0</span>
    <span>·</span>
    <span>Events must be submitted by an authorized administrator.</span>
    <span>·</span>
    <a href="/docs">Swagger UI</a>
  </footer>
</div>
<script>
const $ = (id) => document.getElementById(id);
function ago(iso){
  if(!iso) return '';
  const t = Date.parse(iso); if(Number.isNaN(t)) return '';
  const s = Math.max(0, Math.round((Date.now()-t)/1000));
  if(s < 60) return s+'s ago';
  if(s < 3600) return Math.round(s/60)+'m ago';
  if(s < 86400) return Math.round(s/3600)+'h ago';
  return Math.round(s/86400)+'d ago';
}
function el(tag, cls, text){const n=document.createElement(tag); if(cls) n.className=cls; if(text!=null) n.textContent=text; return n;}
function emptyBox(title, sub){
  const d = el('div','empty'); d.appendChild(el('b',null,title)); d.appendChild(el('span',null,sub)); return d;
}
function eventRow(e){
  const row = el('div','row');
  row.appendChild(el('span','tag '+(e.event_type==='login_failed'?'failed':'success'), e.event_type==='login_failed'?'failed':'success'));
  const meta = el('div','meta');
  meta.appendChild(el('div','main', e.username));
  meta.appendChild(el('div','sub', e.source_ip + ' · ' + ago(e.created_at) + ' · #' + e.id));
  row.appendChild(meta);
  return row;
}
function alertRow(a){
  const row = el('div','row');
  row.appendChild(el('span','tag '+(a.status==='open'?'open':'resolved'), a.status));
  const meta = el('div','meta');
  meta.appendChild(el('div','main', a.reason));
  meta.appendChild(el('div','sub', a.source_ip + ' · ' + a.event_count + ' events · ' + ago(a.created_at)));
  row.appendChild(meta);
  return row;
}
function fill(box, items, makeRow, title, sub){
  box.textContent = '';
  if(!items.length){ box.appendChild(emptyBox(title, sub)); return; }
  items.forEach(x => box.appendChild(makeRow(x)));
}
async function refresh(){
  try{
    const [s, e, a] = await Promise.all(['/api/stats','/api/events?limit=15','/api/alerts'].map(u => fetch(u).then(r => r.json())));
    $('total').textContent = s.total_events;
    $('failed').textContent = s.failed_logins;
    $('success').textContent = s.successful_logins;
    $('alerts').textContent = s.open_alerts;
    $('ecount').textContent = e.length;
    $('acount').textContent = a.length;
    fill($('events'), e, eventRow, 'No events yet', 'POST an event to /api/events or use the Swagger UI.');
    fill($('alertlist'), a, alertRow, 'No alerts', 'An alert appears after 5 failed logins from one IP in 10 minutes.');
    $('dot').style.background = '#5cdda5';
    $('livetext').textContent = 'Live · refreshes every 5s';
  }catch(err){
    $('dot').style.background = '#ff657a';
    $('livetext').textContent = 'API unavailable';
    $('events').textContent = '';
    $('events').appendChild(emptyBox('API unavailable', 'The dashboard cannot reach the API right now.'));
  }
}
refresh();
setInterval(refresh, 5000);
</script>
</body></html>'''

@app.get('/', response_class=HTMLResponse)
def home():
    return HTMLResponse(HOME_HTML)

@app.post('/api/events')
def ingest(event: Event):
    now=datetime.now(timezone.utc).isoformat()
    with db() as c:
        cur=c.execute('INSERT INTO events(username,source_ip,event_type,created_at) VALUES(?,?,?,?)',(event.username,event.source_ip,event.event_type,now)); event_id=cur.lastrowid
    if event.event_type=='login_failed': detect(event.source_ip)
    return {'accepted':True,'event_id':event_id,'created_at':now}

@app.get('/api/events')
def events(limit:int=50):
    if not 1<=limit<=200: raise HTTPException(400,'limit must be 1..200')
    with db() as c: rows=c.execute('SELECT * FROM events ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
    return [dict(r) for r in rows]

@app.get('/api/alerts')
def alerts():
    with db() as c: rows=c.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT 100').fetchall()
    return [dict(r) for r in rows]

@app.get('/api/stats')
def stats():
    with db() as c:
        total=c.execute('SELECT COUNT(*) n FROM events').fetchone()['n']
        failed=c.execute("SELECT COUNT(*) n FROM events WHERE event_type='login_failed'").fetchone()['n']
        success=c.execute("SELECT COUNT(*) n FROM events WHERE event_type='login_success'").fetchone()['n']
        open_alerts=c.execute("SELECT COUNT(*) n FROM alerts WHERE status='open'").fetchone()['n']
    return {'total_events':total,'failed_logins':failed,'successful_logins':success,'open_alerts':open_alerts}

@app.post('/api/alerts/{alert_id}/resolve')
def resolve(alert_id:int):
    with db() as c: cur=c.execute("UPDATE alerts SET status='resolved' WHERE id=?",(alert_id,))
    if cur.rowcount==0: raise HTTPException(404,'Alert not found')
    return {'resolved':True,'alert_id':alert_id}
