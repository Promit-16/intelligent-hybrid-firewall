"""Local dashboard: reads logs/alerts.jsonl, auto-refreshes every 3s."""
import json
import pathlib
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG = pathlib.Path("logs/alerts.jsonl")

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Intelligent Firewall</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--text:#1c2330;--muted:#6b7585;--line:#e3e6eb;
--red:#c62828;--amber:#b26a00;--green:#2e7d32;--blue:#1565c0}
@media (prefers-color-scheme: dark){:root{--bg:#12161c;--card:#1b212a;--text:#e6e9ee;
--muted:#8d97a6;--line:#2a323d;--red:#ef5350;--amber:#ffb74d;--green:#66bb6a;--blue:#64b5f6}}
*{box-sizing:border-box}
body{margin:0;padding:20px;background:var(--bg);color:var(--text);
font-family:system-ui,Segoe UI,Arial,sans-serif}
h1{font-size:20px;margin:0 0 4px}
.sub{color:var(--muted);font-size:13px;margin-bottom:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.card,.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .n{font-size:28px;font-weight:600}
.card .l{font-size:12px;color:var(--muted)}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:12px}
@media (max-width:800px){.grid{grid-template-columns:1fr}}
h2{font-size:14px;margin:0 0 10px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--muted);font-weight:500}
.tag{padding:2px 8px;border-radius:10px;font-size:12px;border:1px solid currentColor}
.ml_alert,.slow_scan{color:var(--red)}
.would_block_dry_run{color:var(--amber)}
.blocked{color:var(--red)}
.auto_unblocked{color:var(--green)}
.block_skipped_protected{color:var(--blue)}
.ip{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--line);font-size:13px}
.empty{color:var(--muted);font-size:13px;padding:8px 0}
</style></head><body>
<h1>Intelligent Firewall</h1>
<div class="sub">Auto-refresh every 3s &middot; <span id="upd">loading...</span></div>
<div class="cards" id="cards"></div>
<div class="grid">
  <div class="panel"><h2>Recent events</h2><div class="scroll"><table>
    <thead><tr><th>Time</th><th>Event</th><th>IP</th><th>Prob</th><th>Packets</th><th>SYN ports</th></tr></thead>
    <tbody id="rows"></tbody></table></div></div>
  <div class="panel"><h2>Top source IPs (alerts only)</h2><div id="ips"></div></div>
</div>
<script>
const CARDS=[["ml_alert","ML alerts"],["slow_scan","Slow scans"],
["would_block_dry_run","Would block (dry-run)"],["blocked","Blocked"],
["block_skipped_protected","Skipped (protected)"],["auto_unblocked","Auto-unblocked"]];
function el(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;
if(txt!==undefined)e.textContent=txt;return e;}
async function refresh(){
  try{
    const ev=await (await fetch("/api/events")).json();
    const counts={};ev.forEach(e=>counts[e.event]=(counts[e.event]||0)+1);
    const cards=document.getElementById("cards");cards.replaceChildren();
    CARDS.forEach(([k,l])=>{const c=el("div","card");
      c.append(el("div","n",counts[k]||0),el("div","l",l));cards.append(c);});
    const rows=document.getElementById("rows");rows.replaceChildren();
    if(!ev.length){const tr=el("tr");const td=el("td","empty","No events yet");td.colSpan=6;tr.append(td);rows.append(tr);}
    ev.slice().reverse().slice(0,100).forEach(e=>{
      const tr=el("tr");
      tr.append(el("td","",e.time||""));
      const t=el("td");t.append(el("span","tag "+e.event,e.event));tr.append(t);
      tr.append(el("td","",e.remote_ip||""),el("td","",e.prob??""),
                el("td","",e.pkts??""),el("td","",e.syn_unique_ports??e.unique_ports??""));
      rows.append(tr);});
    const ipc={};ev.filter(e=>e.event==="ml_alert"||e.event==="slow_scan"||e.event==="would_block_dry_run")
      .forEach(e=>ipc[e.remote_ip]=(ipc[e.remote_ip]||0)+1);
    const ips=document.getElementById("ips");ips.replaceChildren();
    const top=Object.entries(ipc).sort((a,b)=>b[1]-a[1]).slice(0,10);
    if(!top.length)ips.append(el("div","empty","None"));
    top.forEach(([ip,n])=>{const r=el("div","ip");r.append(el("span","",ip),el("b","",n));ips.append(r);});
    document.getElementById("upd").textContent="updated "+new Date().toLocaleTimeString();
  }catch(err){document.getElementById("upd").textContent="cannot reach server";}
}
refresh();setInterval(refresh,3000);
</script></body></html>"""


def read_events(n=500):
    if not LOG.exists():
        return []
    out = []
    for line in LOG.read_text(encoding="utf-8").splitlines()[-n:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "text/html; charset=utf-8", PAGE.encode("utf-8"))
        elif self.path == "/api/events":
            self._send(200, "application/json", json.dumps(read_events()).encode("utf-8"))
        else:
            self._send(404, "text/plain", b"not found")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print("Dashboard: http://127.0.0.1:8765  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()

