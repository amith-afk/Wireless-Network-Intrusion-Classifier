#!/usr/bin/env python3
"""Evidence logger for the ESP32-S3 wireless intrusion classifier - with a local web UI.

TWO WAYS TO RUN
  1) Web UI (default - also what VS Code's Run button gives you):
        python logger.py
     then open http://127.0.0.1:8000  (it opens automatically).
     Pick the port, scenario or Simulation mode, press Start. Watch the live status,
     chart and table. Verify integrity / run the tamper demo from the same page.
  2) Command line (no browser):
        python logger.py --cli --sim --duration 800 --out data/sim_01          (uses COM5)
        python logger.py --port COM5 --scenario normal --duration 300 --out data/normal_01

OUTPUT (identical in both modes), inside the chosen output folder:
  evidence.jsonl         tamper-evident log: host UTC time + untouched device line + host hash chain
  dataset.csv            parsed features + ground-truth 'scenario' (used by train.py)
  evidence.jsonl.sha256  SHA-256 of the whole evidence file (custody record), written when logging stops

The web server listens on 127.0.0.1 only, so it is reachable from this computer only.
"""
import argparse
import collections
import contextlib
import csv
import hashlib
import io
import json
import os
import sys
import threading
import time
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from common import CLASSES, CSV_COLS

ZERO = "0" * 64
DEFAULT_PORT = "COM5"          # change here if your board moves to another port
WARNING_LABELS = {"Deauth rate high", "Probe rate high", "SIM_WARNING"}


# ----------------------------------------------------------------- helpers
def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def make_entry(prev_chain: str, host_utc: str, device_line: str) -> dict:
    return {"host_utc": host_utc, "device": device_line,
            "chain": sha(prev_chain + host_utc + "|" + device_line)}


def last_chain(path: str) -> str:
    """Continue the host chain if the evidence file already exists."""
    last = ZERO
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line)["chain"]
                    except (ValueError, KeyError):
                        pass
    return last


def file_digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def level_of(label: str) -> str:
    if label == "NORMAL":
        return "normal"
    return "warning" if label in WARNING_LABELS else "anomaly"


def next_free(base: str) -> str:
    n = 1
    while os.path.exists(os.path.join("data", f"{base}_{n:02d}")):
        n += 1
    return f"data/{base}_{n:02d}"


def list_ports():
    try:
        from serial.tools import list_ports as lp
        return [{"device": p.device, "description": p.description or ""} for p in lp.comports()]
    except Exception:
        return []


# ----------------------------------------------------------------- logging session
class Session:
    """One logging run. Runs in a background thread for the UI, or in the main thread for the CLI."""

    def __init__(self):
        self.lock = threading.Lock()
        self.stop_evt = threading.Event()
        self.thread = None
        self._reset()

    def _reset(self):
        self.running = False
        self.error = ""
        self.cfg = {}
        self.records = 0
        self.garbled = 0
        self.started = None
        self.ended = None
        self.recent = collections.deque(maxlen=150)
        self.label_counts = collections.Counter()
        self.truth_counts = collections.Counter()
        self.messages = collections.deque(maxlen=12)
        self.digest = ""
        self.note = ""

    # ---- control
    def start(self, cfg: dict):
        cfg = self._validate(cfg)
        with self.lock:
            if self.running:
                raise ValueError("A session is already running.")
            self._reset()
            self.cfg = cfg
            self.running = True
            self.stop_evt.clear()
        self.thread = threading.Thread(target=self.run, args=(cfg,), daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_evt.set()

    @staticmethod
    def _validate(cfg):
        out = {
            "port": str(cfg.get("port", "")).strip(),
            "baud": int(cfg.get("baud") or 115200),
            "out": str(cfg.get("out", "")).strip() or "data/session_01",
            "scenario": str(cfg.get("scenario", "") or ""),
            "sim": bool(cfg.get("sim", False)),
            "duration": int(cfg.get("duration") or 0),
        }
        if not out["port"]:
            raise ValueError("Choose or type a serial port (for example COM5).")
        if out["scenario"] and out["scenario"] not in CLASSES:
            raise ValueError("Scenario must be one of: " + ", ".join(CLASSES))
        if out["duration"] < 0:
            raise ValueError("Duration cannot be negative.")
        return out

    # ---- the logging loop
    def run(self, cfg, echo=None):
        ser = None
        try:
            import serial
            ser = serial.Serial(cfg["port"], cfg["baud"], timeout=1)    # open first: a bad port leaves no empty folder
            os.makedirs(cfg["out"], exist_ok=True)
            ev_path = os.path.join(cfg["out"], "evidence.jsonl")
            csv_path = os.path.join(cfg["out"], "dataset.csv")
            new_csv = (not os.path.exists(csv_path)) or os.path.getsize(csv_path) == 0
            if os.path.exists(ev_path) and os.path.getsize(ev_path) > 0:
                with self.lock:
                    self.note = ("This folder already has evidence: new records are appended. "
                                 "The verifier will report a capture gap. Use a new folder for a clean session.")
            prev_chain = last_chain(ev_path)

            if cfg["sim"]:
                self._msg("waiting for the board, then switching it to SIMULATION mode...", echo)
                for _ in range(25):                      # ~2.5 s, interruptible
                    if self.stop_evt.is_set():
                        break
                    time.sleep(0.1)
                ser.write(b"S")
                self._msg("sent 'S' (simulation on). One plan loop = ~260 s.", echo)
            with self.lock:
                self.started = time.time()

            with open(ev_path, "a", encoding="utf-8") as ev, \
                 open(csv_path, "a", newline="", encoding="utf-8") as cf:
                writer = csv.DictWriter(cf, fieldnames=CSV_COLS)
                if new_csv:
                    writer.writeheader()
                while not self.stop_evt.is_set():
                    if cfg["duration"] and time.time() - self.started >= cfg["duration"]:
                        break
                    try:
                        raw = ser.readline()
                    except Exception as e:               # cable pulled, port lost...
                        with self.lock:
                            self.error = f"Serial connection lost: {e}"
                        break
                    if not raw:
                        continue
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line.startswith("{"):
                        if line:
                            self._msg(line, echo)
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        with self.lock:
                            self.garbled += 1
                        continue

                    entry = make_entry(prev_chain, utc_now(), line)
                    prev_chain = entry["chain"]
                    ev.write(json.dumps(entry) + "\n")
                    ev.flush()
                    row = {"host_utc": entry["host_utc"], "device_label": rec.get("label", ""),
                           "src": rec.get("src", ""),
                           "scenario": rec.get("truth") or cfg["scenario"]}
                    for k in ["seq", "ms", "ch"] + CSV_COLS[4:14]:
                        row[k] = rec.get(k, "")
                    writer.writerow(row)
                    cf.flush()
                    self._add(rec, entry, row["scenario"], echo)

            if cfg["sim"]:
                try:
                    ser.write(b"R")                      # back to real scanning
                except Exception:
                    pass
            ser.close()
            ser = None
            digest = file_digest(ev_path)
            with open(ev_path + ".sha256", "w") as f:
                f.write(f"{digest}  evidence.jsonl\n")
            with self.lock:
                self.digest = digest
        except Exception as e:
            msg = str(e)
            hint = ""
            low = msg.lower()
            if "filenotfounderror" in low or "cannot find the file" in low or "no such file" in low:
                hint = (f" - {cfg['port']} does not exist right now. Unplug and re-plug the ESP32 (or press its RESET button), "
                        "then check the number in Arduino IDE > Tools > Port or Windows Device Manager > Ports. "
                        "ESP32-S3 boards can change COM number after an upload.")
            elif "permissionerror" in low or "access is denied" in low or "busy" in low:
                hint = (f" - {cfg['port']} is in use. Close the Arduino Serial Monitor/Plotter and any other program "
                        "using the board (only one can hold the port), then press Start again.")
            elif "could not open port" in low:
                hint = " - check the port name and that the board is plugged in with a DATA USB cable."
            with self.lock:
                self.error = f"{type(e).__name__}: {msg}{hint}"
            if ser:
                try:
                    ser.close()
                except Exception:
                    pass
        finally:
            with self.lock:
                self.running = False
                self.ended = time.time()

    def _msg(self, text, echo):
        with self.lock:
            self.messages.append(text)
        if echo:
            echo("[device] " + text)

    def _add(self, rec, entry, scenario, echo):
        label = rec.get("label", "")
        item = {
            "seq": rec.get("seq"), "utc": entry["host_utc"][11:19], "label": label,
            "level": level_of(label), "src": rec.get("src", ""), "truth": rec.get("truth", ""),
            "deauth": (rec.get("deauth") or 0) + (rec.get("disassoc") or 0),
            "beacon": rec.get("beacon", 0), "probe": rec.get("probe", 0), "auth": rec.get("auth", 0),
            "assoc": rec.get("assoc", 0), "uniq": rec.get("uniq_bssid", 0), "rogue": rec.get("rogue", 0),
            "rssi": rec.get("rssi", 0), "total": rec.get("total", 0),
        }
        with self.lock:
            self.records += 1
            self.recent.append(item)
            self.label_counts[label] += 1
            if scenario:
                self.truth_counts[scenario] += 1
        if echo:
            echo(f"{entry['host_utc']}  #{rec.get('seq')}  {label}  deauth={item['deauth']} "
                 f"probe={item['probe']} beacon={item['beacon']}")

    def state(self):
        with self.lock:
            elapsed = 0
            if self.started:
                elapsed = (self.ended or time.time()) - self.started
            return {
                "running": self.running, "error": self.error, "cfg": self.cfg, "note": self.note,
                "records": self.records, "garbled": self.garbled, "elapsed": round(elapsed, 1),
                "recent": list(self.recent), "label_counts": dict(self.label_counts),
                "truth_counts": dict(self.truth_counts), "messages": list(self.messages),
                "digest": self.digest, "out_abs": os.path.abspath(self.cfg["out"]) if self.cfg else "",
            }


SESSION = Session()


# ----------------------------------------------------------------- web server
INDEX_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wireless Intrusion Classifier - Evidence Logger</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--ink:#1c2430;--mute:#667085;--line:#e3e6eb;--ok:#1a7f37;--warn:#b7791f;--bad:#c62828;--acc:#2456d6}
@media (prefers-color-scheme: dark){:root{--bg:#12151a;--card:#1b2028;--ink:#e8ebf0;--mute:#9aa4b2;--line:#2c333d;--ok:#3fb950;--warn:#e3a008;--bad:#f0605d;--acc:#6b93ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,Segoe UI,Roboto,sans-serif}
header{padding:16px 24px;border-bottom:1px solid var(--line);background:var(--card)}
header h1{margin:0;font-size:18px} header p{margin:2px 0 0;color:var(--mute);font-size:13px}
main{max-width:1150px;margin:0 auto;padding:18px 16px 40px;display:grid;gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.card h2{margin:0 0 12px;font-size:13px;letter-spacing:.04em;text-transform:uppercase;color:var(--mute)}
.controls{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;align-items:end}
label{display:block;font-size:12px;color:var(--mute);margin-bottom:4px}
input,select{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit}
input[type=checkbox]{width:auto;margin-right:6px}
.chk{display:flex;align-items:center;padding-bottom:8px}
button{padding:9px 16px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--ink);font:inherit;cursor:pointer}
button.primary{background:var(--acc);border-color:var(--acc);color:#fff} button.stop{background:var(--bad);border-color:var(--bad);color:#fff}
button:disabled{opacity:.45;cursor:not-allowed}
.row{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px;align-items:center}
.status{display:grid;grid-template-columns:minmax(220px,1.2fr) repeat(4,minmax(110px,1fr));gap:12px}
.badge{border-radius:12px;padding:16px;color:#fff;display:flex;flex-direction:column;justify-content:center;min-height:96px}
.badge b{font-size:24px;letter-spacing:.02em} .badge span{opacity:.92;font-size:13px}
.b-idle{background:#6b7380}.b-normal{background:var(--ok)}.b-warning{background:var(--warn)}.b-anomaly{background:var(--bad)}
.stat{border:1px solid var(--line);border-radius:12px;padding:12px;display:flex;flex-direction:column;justify-content:center}
.stat b{font-size:22px}.stat span{color:var(--mute);font-size:12px}
canvas{width:100%;height:240px;display:block}
table{width:100%;border-collapse:collapse;font-size:13px;font-variant-numeric:tabular-nums}
th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}
th{color:var(--mute);font-weight:600} th:first-child,td:first-child,th.l,td.l{text-align:left}
.scroll{overflow-x:auto}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;color:#fff}
.p-normal{background:var(--ok)}.p-warning{background:var(--warn)}.p-anomaly{background:var(--bad)}
.msg{padding:10px 12px;border-radius:8px;font-size:13px;margin-top:10px}
.msg.err{background:rgba(198,40,40,.12);color:var(--bad);border:1px solid var(--bad)}
.msg.note{background:rgba(183,121,31,.12);color:var(--warn);border:1px solid var(--warn)}
pre{margin:10px 0 0;padding:12px;background:var(--bg);border:1px solid var(--line);border-radius:8px;overflow:auto;font-size:12.5px;max-height:260px;white-space:pre-wrap}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--mute);margin-top:6px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px} @media(max-width:800px){.two{grid-template-columns:1fr}.status{grid-template-columns:1fr 1fr}}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
a{color:var(--acc)}
</style></head>
<body>
<header><h1>Wireless Network Intrusion Behaviour Classifier - Evidence Logger</h1>
<p>Local dashboard (127.0.0.1). Logs the ESP32-S3 output as hash-chained, timestamped evidence.</p></header>
<main>

<section class="card"><h2>Capture settings</h2>
  <div class="controls">
    <div><label for="port">Serial port</label><input id="port" list="ports" value="COM5" placeholder="COM5"><datalist id="ports"></datalist></div>
    <div><label for="baud">Baud</label><input id="baud" type="number" value="115200"></div>
    <div><label for="scenario">Ground-truth scenario</label>
      <select id="scenario"><option value="">(none)</option></select></div>
    <div><label for="duration">Duration, seconds (0 = until Stop)</label><input id="duration" type="number" min="0" value="800"></div>
    <div><label for="out">Output folder</label><input id="out" value="data/sim_01"></div>
    <div class="chk"><input id="sim" type="checkbox" checked><label for="sim" style="margin:0;color:var(--ink)">Simulation mode (ESP32 generates labelled windows)</label></div>
  </div>
  <div class="row">
    <button id="start" class="primary">Start logging</button>
    <button id="stop" class="stop" disabled>Stop</button>
    <button id="refreshPorts">Refresh ports</button>
    <span id="hint" style="color:var(--mute);font-size:13px"></span>
  </div>
  <div id="msg"></div>
</section>

<section class="status">
  <div id="badge" class="badge b-idle"><b id="bLabel">IDLE</b><span id="bSub">Not logging</span></div>
  <div class="stat"><b id="sRec">0</b><span>records saved</span></div>
  <div class="stat"><b id="sTime">00:00</b><span>elapsed</span></div>
  <div class="stat"><b id="sAtk">0</b><span>alert windows</span></div>
  <div class="stat"><b id="sBad">0</b><span>garbled lines skipped</span></div>
</section>

<section class="card"><h2>Live window features (last 120 seconds)</h2>
  <canvas id="chart"></canvas>
  <div class="legend" id="legend"></div>
</section>

<section class="two">
  <div class="card"><h2>Recent windows</h2>
    <div class="scroll"><table id="tbl"><thead><tr>
      <th>#</th><th>UTC</th><th class="l">Rule label</th><th class="l">Truth</th><th>deauth</th><th>beacon</th><th>probe</th><th>auth</th><th>BSSID</th><th>rogue</th></tr></thead><tbody></tbody></table></div>
  </div>
  <div class="card"><h2>Counts</h2>
    <div class="scroll"><table id="cnt"><thead><tr><th class="l">Ground truth</th><th>windows</th></tr></thead><tbody></tbody></table></div>
    <div style="height:10px"></div>
    <div class="scroll"><table id="lab"><thead><tr><th class="l">Rule label</th><th>windows</th></tr></thead><tbody></tbody></table></div>
  </div>
</section>

<section class="card"><h2>Evidence and integrity</h2>
  <div>Folder: <span class="mono" id="outAbs">-</span></div>
  <div style="margin-top:6px">SHA-256 of evidence file: <span class="mono" id="digest">(written when logging stops)</span></div>
  <div class="row">
    <button id="vf">Verify integrity</button>
    <button id="tEdit">Tamper demo: edit a record</button>
    <button id="tDel">Tamper demo: delete a record</button>
    <a id="dl1" href="#" target="_blank">Download evidence.jsonl</a>
    <a id="dl2" href="#" target="_blank">Download dataset.csv</a>
  </div>
  <pre id="verifyOut" style="display:none"></pre>
</section>

<section class="card"><h2>Messages from the ESP32</h2><pre id="devMsg">(none yet)</pre></section>
</main>

<script>
const CLASSES = __CLASSES__;
const SERIES = [['beacon','Beacons','#2f6fed'],['probe','Probe requests','#8e44ad'],['deauth','Deauth+disassoc','#d93025'],
                ['auth','Auth','#e8710a'],['uniq','Unique BSSIDs','#0b8a7a']];
const $ = id => document.getElementById(id);
let outDirty = false, lastState = null;

async function api(path, opts){ const r = await fetch(path, opts); return r.json(); }
function post(path, body){ return api(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body||{})}); }
function fmt(s){ s=Math.floor(s); const m=Math.floor(s/60), r=s%60; return String(m).padStart(2,'0')+':'+String(r).padStart(2,'0'); }

async function loadPorts(){
  const d = await api('/api/ports'); const dl = $('ports'); dl.innerHTML='';
  d.ports.forEach(p=>{ const o=document.createElement('option'); o.value=p.device; o.label=p.description; dl.appendChild(o); });
  if(!$('port').value) $('port').value = d.default;
  const names = d.ports.map(p=>p.device).join(', ');
  const want = $('port').value.trim().toUpperCase();
  const present = d.ports.some(p=>p.device.toUpperCase()===want);
  let msg;
  if(present){ msg = $('port').value + ' detected - ready'; }
  else if(d.ports.length){ msg = $('port').value + ' not detected right now. Available: ' + names + ' (re-plug the board, or pick one of these)'; }
  else { msg = 'No serial ports detected - plug in the ESP32 with a data USB cable, then press Refresh ports'; }
  $('hint').textContent = msg;
}
async function suggest(){
  if(outDirty) return;
  const base = $('sim').checked ? 'sim' : ($('scenario').value || 'capture');
  const d = await api('/api/suggest?name='+encodeURIComponent(base)); $('out').value = d.out;
}
function showMsg(text, kind){ $('msg').innerHTML=''; if(!text) return; const d=document.createElement('div'); d.className='msg '+kind; d.textContent=text; $('msg').appendChild(d); }

async function start(){
  showMsg('', '');
  const r = await post('/api/start', {port:$('port').value, baud:$('baud').value, out:$('out').value,
    scenario:$('scenario').value, sim:$('sim').checked, duration:$('duration').value});
  if(r.error) showMsg(r.error, 'err');
}
async function verifyCall(path){
  const pre=$('verifyOut'); pre.style.display='block'; pre.textContent='Working...';
  const r = await post(path, {out: (lastState && lastState.cfg && lastState.cfg.out) || $('out').value});
  pre.textContent = r.error ? ('Error: '+r.error) : r.output;
}

function pill(level, text){ const s=document.createElement('span'); s.className='pill p-'+level; s.textContent=text; return s; }
function td(content, cls){ const c=document.createElement('td'); if(cls) c.className=cls; if(content instanceof Node) c.appendChild(content); else c.textContent=content; return c; }

function drawChart(rows){
  const cv=$('chart'), dpr=window.devicePixelRatio||1, W=cv.clientWidth, H=cv.clientHeight;
  cv.width=W*dpr; cv.height=H*dpr; const g=cv.getContext('2d'); g.scale(dpr,dpr); g.clearRect(0,0,W,H);
  const css=getComputedStyle(document.documentElement), ink=css.getPropertyValue('--mute').trim(), line=css.getPropertyValue('--line').trim();
  const data = rows.filter(r=>!String(r.src).startsWith('BTN')).slice(-120);
  const L=40,R=8,T=8,B=20, pw=W-L-R, ph=H-T-B;
  let mx = 10; data.forEach(r=>SERIES.forEach(s=>{ if(r[s[0]]>mx) mx=r[s[0]]; })); mx = Math.ceil(mx*1.1);
  g.font='11px system-ui'; g.fillStyle=ink; g.strokeStyle=line; g.lineWidth=1;
  for(let i=0;i<=4;i++){ const y=T+ph-ph*i/4; g.beginPath(); g.moveTo(L,y); g.lineTo(W-R,y); g.stroke(); g.fillText(Math.round(mx*i/4), 4, y+4); }
  if(!data.length){ g.fillText('Waiting for data...', L+10, T+30); return; }
  const step = pw/Math.max(data.length-1,1), bw=Math.max(step,2);
  data.forEach((r,i)=>{ if(r.level!=='normal'){ g.fillStyle = r.level==='anomaly' ? 'rgba(198,40,40,.16)' : 'rgba(183,121,31,.18)'; g.fillRect(L+i*step-bw/2, T, bw, ph); } });
  SERIES.forEach(s=>{ g.strokeStyle=s[2]; g.lineWidth=1.8; g.beginPath();
    data.forEach((r,i)=>{ const x=L+i*step, y=T+ph-ph*(r[s[0]]/mx); i?g.lineTo(x,y):g.moveTo(x,y); }); g.stroke(); });
  g.fillStyle=ink; g.fillText('older', L, H-5); g.fillText('now', W-R-22, H-5);
}

function render(s){
  lastState = s; const rows = s.recent || [];
  $('start').disabled = s.running; $('stop').disabled = !s.running;
  ['port','baud','scenario','duration','out','sim'].forEach(id=>$(id).disabled = s.running);
  $('sRec').textContent = s.records; $('sTime').textContent = fmt(s.elapsed); $('sBad').textContent = s.garbled;
  const alerts = Object.entries(s.label_counts).filter(([k])=>k!=='NORMAL').reduce((a,[,v])=>a+v,0); $('sAtk').textContent = alerts;
  const last = rows.length ? rows[rows.length-1] : null, b=$('badge');
  if(!s.running && !last){ b.className='badge b-idle'; $('bLabel').textContent='IDLE'; $('bSub').textContent='Not logging'; }
  else if(last){ b.className='badge b-'+last.level; $('bLabel').textContent = last.level==='normal' ? 'NORMAL' : last.label.toUpperCase();
    $('bSub').textContent = (s.running ? 'Logging' : 'Stopped') + ' - window #'+last.seq + (last.truth ? ' - simulated: '+last.truth : ''); }
  else { b.className='badge b-idle'; $('bLabel').textContent='STARTING'; $('bSub').textContent='Connecting to the board...'; }
  if(s.error) showMsg(s.error,'err'); else if(s.note) showMsg(s.note,'note');
  drawChart(rows);
  const tb=$('tbl').tBodies[0]; tb.innerHTML='';
  rows.slice(-14).reverse().forEach(r=>{ const tr=document.createElement('tr');
    tr.append(td(r.seq), td(r.utc), td(pill(r.level, r.label),'l'), td(r.truth||'-','l'), td(r.deauth), td(r.beacon), td(r.probe), td(r.auth), td(r.uniq), td(r.rogue)); tb.appendChild(tr); });
  const fill=(id,obj)=>{ const t=$(id).tBodies[0]; t.innerHTML=''; Object.entries(obj).sort((a,b)=>b[1]-a[1]).forEach(([k,v])=>{ const tr=document.createElement('tr'); tr.append(td(k,'l'), td(v)); t.appendChild(tr); }); };
  fill('cnt', s.truth_counts); fill('lab', s.label_counts);
  $('outAbs').textContent = s.out_abs || '-'; $('digest').textContent = s.digest || '(written when logging stops)';
  const o = encodeURIComponent((s.cfg && s.cfg.out) || ''); $('dl1').href='/download?file=evidence.jsonl&out='+o; $('dl2').href='/download?file=dataset.csv&out='+o;
  $('devMsg').textContent = s.messages.length ? s.messages.join('\n') : '(none yet)';
  $('vf').disabled = $('tEdit').disabled = $('tDel').disabled = s.running || !s.out_abs;
}
async function poll(){ try{ render(await api('/api/state')); }catch(e){} }

window.addEventListener('load', async ()=>{
  CLASSES.forEach(c=>{ const o=document.createElement('option'); o.value=c; o.textContent=c; $('scenario').appendChild(o); });
  SERIES.forEach(s=>{ const sp=document.createElement('span'); const i=document.createElement('i'); i.style.background=s[2]; sp.appendChild(i); sp.appendChild(document.createTextNode(s[1])); $('legend').appendChild(sp); });
  const shade=document.createElement('span'); const si=document.createElement('i'); si.style.background='rgba(198,40,40,.35)'; shade.appendChild(si); shade.appendChild(document.createTextNode('Shaded = rule raised an alert')); $('legend').appendChild(shade);
  $('start').onclick=start; $('stop').onclick=()=>post('/api/stop');
  $('refreshPorts').onclick=loadPorts;
  $('out').addEventListener('input',()=>{outDirty=true;});
  $('sim').addEventListener('change',()=>{ if($('sim').checked) $('scenario').value=''; suggest(); });
  $('scenario').addEventListener('change',()=>{ if($('scenario').value) $('sim').checked=false; suggest(); });
  $('vf').onclick=()=>verifyCall('/api/verify'); $('tEdit').onclick=()=>verifyCall('/api/tamper_edit'); $('tDel').onclick=()=>verifyCall('/api/tamper_delete');
  window.addEventListener('resize', ()=>{ if(lastState) drawChart(lastState.recent||[]); });
  await loadPorts(); await suggest(); poll(); setInterval(poll, 1000);
});
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "EvidenceLogger/1.0"

    def log_message(self, *a):          # keep the terminal quiet
        pass

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            html = INDEX_HTML.replace("__CLASSES__", json.dumps(CLASSES)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        elif u.path == "/api/state":
            self._json(SESSION.state())
        elif u.path == "/api/ports":
            ports = list_ports()
            found = any(p["device"].upper() == DEFAULT_PORT.upper() for p in ports)
            self._json({"ports": ports, "default": DEFAULT_PORT, "found": found})
        elif u.path == "/api/suggest":
            name = "".join(c for c in (q.get("name", ["capture"])[0]) if c.isalnum() or c in "_-") or "capture"
            self._json({"out": next_free(name)})
        elif u.path == "/download":
            name = q.get("file", [""])[0]
            out = q.get("out", [""])[0]
            if name not in ("evidence.jsonl", "dataset.csv", "evidence.jsonl.sha256") or not out:
                return self._json({"error": "bad request"}, 400)
            path = os.path.join(out, name)
            if not os.path.isfile(path):
                return self._json({"error": "file not found"}, 404)
            data = open(path, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._body()
        if path == "/api/start":
            try:
                SESSION.start(body)
                self._json({"ok": True})
            except (ValueError, TypeError) as e:
                self._json({"error": str(e)})
        elif path == "/api/stop":
            SESSION.stop()
            self._json({"ok": True})
        elif path in ("/api/verify", "/api/tamper_edit", "/api/tamper_delete"):
            self._json(self._verify(path, str(body.get("out", ""))))
        else:
            self._json({"error": "not found"}, 404)

    @staticmethod
    def _verify(path, out):
        import verify as V
        ev = os.path.join(out, "evidence.jsonl")
        if not out or not os.path.isfile(ev):
            return {"error": "No evidence.jsonl in that folder yet - run a capture first."}
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                if path == "/api/verify":
                    V.verify(ev)
                else:
                    try:
                        V.demo_tamper(ev, "edit" if path.endswith("edit") else "delete")
                    except SystemExit as e:        # demo_tamper ends with sys.exit
                        if isinstance(e.code, str):
                            print(e.code)
        except Exception as e:
            return {"error": f"{type(e).__name__}: {e}"}
        return {"output": buf.getvalue()}


def run_ui(host, port, open_browser):
    try:
        srv = ThreadingHTTPServer((host, port), Handler)
    except OSError:
        sys.exit(f"Port {port} is already in use. Try: python logger.py --web-port {port + 1}")
    url = f"http://{host}:{port}"
    print(f"Evidence logger UI running at {url}   (press Ctrl+C to quit)")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping...")
        SESSION.stop()
        time.sleep(0.5)
    finally:
        srv.server_close()


# ----------------------------------------------------------------- command line mode
def run_cli(args):
    cfg = Session._validate({"port": args.port, "baud": args.baud, "out": args.out,
                             "scenario": args.scenario, "sim": args.sim, "duration": args.duration})
    s = SESSION
    s.cfg = cfg
    print(f"[logger] port={cfg['port']} baud={cfg['baud']} out={cfg['out']} "
          f"scenario='{cfg['scenario']}' sim={cfg['sim']}  (Ctrl+C to stop)")
    try:
        s.run(cfg, echo=print)
    except KeyboardInterrupt:
        s.stop()
        print("\n[logger] stopped by user")
    st = s.state()
    if st["error"]:
        print("[logger] ERROR:", st["error"])
        sys.exit(1)
    print(f"[logger] {st['records']} records saved, {st['garbled']} garbled lines skipped")
    if st["digest"]:
        print(f"[logger] evidence SHA-256: {st['digest']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", help=f"serial port (default {DEFAULT_PORT}). If given, runs in command-line mode.")
    ap.add_argument("--cli", action="store_true", help=f"command-line mode using {DEFAULT_PORT} unless --port is given")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out", default="data/session_01", help="output folder (CLI mode)")
    ap.add_argument("--scenario", default="", help="ground-truth label: " + ", ".join(CLASSES))
    ap.add_argument("--duration", type=int, default=0, help="stop after N seconds (0 = until Ctrl+C)")
    ap.add_argument("--sim", action="store_true",
                    help="switch the ESP32 into SIMULATION mode (sends 'S'); ~260 s per plan loop")
    ap.add_argument("--ui", action="store_true", help="force the web UI even when --port is given")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--web-port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    a = ap.parse_args()

    if (a.port or a.cli) and not a.ui:
        a.port = a.port or DEFAULT_PORT
        run_cli(a)
    else:
        run_ui(a.host, a.web_port, not a.no_browser)


if __name__ == "__main__":
    main()