<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ATL4SVULN · Findings</title>
<style>
  :root{
    --bg:#0b0f14; --panel:#121820; --panel2:#0f141b; --line:#1e2733;
    --fg:#e6edf3; --muted:#8b98a5; --accent:#e23b43;
    --crit:#e5484d; --high:#f76808; --med:#e2a800; --low:#2bb3a3; --info:#5b6673;
    --confirmed:#38bdf8; --suspected:#a78bfa;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);
    font:13px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  .wrap{max-width:1280px;margin:0 auto;padding:22px 18px 70px}
  header{display:flex;gap:16px;align-items:baseline;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:14px}
  h1{font-size:19px;margin:0;letter-spacing:.5px}
  h1 b{color:var(--accent)}
  .sub{color:var(--muted);font-size:12px}
  .kpis{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}
  .kpi{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:8px 13px}
  .kpi .n{font-size:20px;font-weight:700}.kpi .l{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.5px}
  .controls{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:12px 0}
  input[type=search],select{background:var(--panel2);color:var(--fg);border:1px solid var(--line);border-radius:7px;padding:7px 10px;font-size:13px}
  input[type=search]{min-width:240px;flex:1}
  label.chk{display:inline-flex;gap:5px;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:7px;padding:5px 9px;font-size:12px;cursor:pointer;user-select:none}
  table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-top:8px}
  th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-variant-numeric:tabular-nums}
  th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.5px;cursor:pointer;white-space:nowrap;position:sticky;top:0;background:var(--panel2)}
  th.sorted::after{content:" ▾";color:var(--accent)}
  th.asc.sorted::after{content:" ▴"}
  tr:last-child td{border-bottom:0}
  tr:hover td{background:#0f1620}
  .pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
  .s-critical{background:color-mix(in srgb,var(--crit) 22%,transparent);color:var(--crit)}
  .s-high{background:color-mix(in srgb,var(--high) 22%,transparent);color:var(--high)}
  .s-medium{background:color-mix(in srgb,var(--med) 22%,transparent);color:var(--med)}
  .s-low{background:color-mix(in srgb,var(--low) 22%,transparent);color:var(--low)}
  .s-info{background:color-mix(in srgb,var(--info) 30%,transparent);color:#aeb8c2}
  .c-confirmed{background:color-mix(in srgb,var(--confirmed) 20%,transparent);color:var(--confirmed)}
  .c-suspected{background:color-mix(in srgb,var(--suspected) 20%,transparent);color:var(--suspected)}
  .kev{background:color-mix(in srgb,var(--crit) 30%,transparent);color:#ffd7d7;border:1px solid var(--crit);padding:0 6px;border-radius:5px;font-size:10px;font-weight:700}
  .prio{font-weight:700}
  .tgt{color:var(--muted);font-family:ui-monospace,Menlo,monospace;font-size:11px;word-break:break-all;max-width:360px}
  .title{max-width:320px}
  .tools{color:var(--muted);font-size:11px}
  .muted{color:var(--muted)}
  footer{margin-top:20px;color:var(--muted);font-size:11px;border-top:1px solid var(--line);padding-top:12px}
  .empty{padding:26px;text-align:center;color:var(--muted)}
</style></head>
<body><div class="wrap">
<header>
  <h1><b>ATL4SVULN</b> · Findings</h1>
  <span class="sub" id="meta"></span>
</header>
<div class="kpis" id="kpis"></div>
<div class="controls">
  <input type="search" id="q" placeholder="Search title, target, app, CVE…">
  <select id="fsev"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
  <select id="fconf"><option value="">All confidence</option><option>confirmed</option><option>suspected</option></select>
  <select id="fapp"><option value="">All apps</option></select>
  <label class="chk"><input type="checkbox" id="fkev"> KEV only</label>
</div>
<table id="tbl"><thead><tr>
  <th data-k="priority">Prio</th><th data-k="severity">Sev</th><th data-k="confidence">Conf</th>
  <th data-k="kev">KEV</th><th data-k="category">Category</th><th data-k="app">App</th>
  <th data-k="title">Title</th><th data-k="target">Target</th><th data-k="cve">CVE</th>
</tr></thead><tbody id="rows"></tbody></table>
<div class="empty" id="empty" style="display:none">No findings match the filters.</div>
<footer>CONFIRMED = objective evidence · SUSPECTED = hypothesis to verify · priority = severity + confidence + KEV + EPSS.</footer>
</div>
<script>
const DATA = __ATL4S_FINDINGS__;
const $=s=>document.querySelector(s);
const rank={critical:5,high:4,medium:3,low:2,info:1};
let sortK="priority", sortAsc=false;

const apps=[...new Set(DATA.map(f=>f.app).filter(Boolean))].sort();
apps.forEach(a=>{const o=document.createElement('option');o.textContent=a;$('#fapp').appendChild(o);});
$('#meta').textContent = DATA.length+" finding(s) · generated "+new Date().toISOString().slice(0,16).replace('T',' ');

function kpis(list){
  const c=list.filter(f=>f.confidence==='confirmed').length;
  const s=list.filter(f=>f.confidence==='suspected').length;
  const kev=list.filter(f=>f.kev).length;
  const crit=list.filter(f=>f.severity==='critical').length;
  const high=list.filter(f=>f.severity==='high').length;
  $('#kpis').innerHTML=[["Shown",list.length],["Confirmed",c],["Suspected",s],["Critical",crit],["High",high],["On KEV",kev]]
    .map(k=>`<div class="kpi"><div class="n">${k[1]}</div><div class="l">${k[0]}</div></div>`).join("");
}
function sev4(s){return s==='critical'?'critical':s;}
function esc(x){return (x==null?"":String(x)).replace(/[&<>]/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[m]));}
function render(){
  const q=$('#q').value.toLowerCase(), fs=$('#fsev').value, fc=$('#fconf').value, fa=$('#fapp').value, fk=$('#fkev').checked;
  let list=DATA.filter(f=>{
    if(fs&&f.severity!==fs)return false;
    if(fc&&f.confidence!==fc)return false;
    if(fa&&f.app!==fa)return false;
    if(fk&&!f.kev)return false;
    if(q){const hay=((f.title||"")+" "+(f.target||"")+" "+(f.app||"")+" "+((f.cve||[]).join(" "))+" "+(f.category||"")).toLowerCase();if(!hay.includes(q))return false;}
    return true;
  });
  list.sort((a,b)=>{
    let x,y;
    if(sortK==='severity'){x=rank[a.severity]||0;y=rank[b.severity]||0;}
    else if(sortK==='priority'){x=a.priority||0;y=b.priority||0;}
    else if(sortK==='kev'){x=a.kev?1:0;y=b.kev?1:0;}
    else{x=(a[sortK]||"").toString().toLowerCase();y=(b[sortK]||"").toString().toLowerCase();}
    if(x<y)return sortAsc?-1:1; if(x>y)return sortAsc?1:-1; return (b.priority||0)-(a.priority||0);
  });
  kpis(list);
  $('#rows').innerHTML=list.map(f=>`<tr>
    <td class="prio">${f.priority||0}</td>
    <td><span class="pill s-${sev4(f.severity)}">${esc(f.severity)}</span></td>
    <td><span class="pill c-${f.confidence}">${esc(f.confidence)}</span></td>
    <td>${f.kev?'<span class="kev">KEV</span>':''}</td>
    <td class="muted">${esc(f.category)}</td>
    <td>${esc(f.app)}</td>
    <td class="title">${esc(f.title)}</td>
    <td class="tgt">${esc(f.target)}</td>
    <td class="muted">${esc((f.cve||[]).join(", "))}</td>
  </tr>`).join("");
  $('#empty').style.display=list.length?'none':'block';
  document.querySelectorAll('th').forEach(th=>{th.classList.toggle('sorted',th.dataset.k===sortK);th.classList.toggle('asc',th.dataset.k===sortK&&sortAsc);});
}
document.querySelectorAll('th').forEach(th=>th.onclick=()=>{const k=th.dataset.k;if(k===sortK)sortAsc=!sortAsc;else{sortK=k;sortAsc=false;}render();});
['#q','#fsev','#fconf','#fapp','#fkev'].forEach(s=>$(s).addEventListener('input',render));
render();
</script>
</body></html>
