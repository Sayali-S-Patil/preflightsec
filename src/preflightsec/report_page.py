"""Style and script of the HTML report. The page is one file and loads nothing from the internet."""

CSS = """
:root{color-scheme:light dark;--bg:#f4f6f5;--panel:#fff;--ink:#14211d;--soft:#55645f;--line:#d9e0dd;--code:#edf1ef;
--accent:#0b6b57;--on-accent:#fff;--accent-soft:#e0efea;
--critical:#b3123c;--high:#b04408;--medium:#7a5a00;--low:#24617f;--info:#55645f;--ok:#0b6b57}
@media(prefers-color-scheme:dark){:root{--bg:#0f1513;--panel:#171f1c;--ink:#e6edea;--soft:#9fafa9;--line:#2b3733;--code:#101715;
--accent:#6fd3b8;--on-accent:#08201a;--accent-soft:#1b302a;
--critical:#ff8ca5;--high:#ffa877;--medium:#e4c063;--low:#8dc6e6;--info:#9fafa9;--ok:#6fd3b8}}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:16px}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-text-size-adjust:100%}
a{color:var(--accent)}h1,h2,h3,p{margin:0}h1{font-size:clamp(26px,4.6vw,40px);line-height:1.15;letter-spacing:-.02em;text-wrap:balance}
h2{font-size:22px;letter-spacing:-.01em;margin-bottom:6px}h3{font-size:15px;margin-bottom:2px}
code,pre,textarea{font:13px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace}
button{font:inherit;cursor:pointer}:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.wrap{max-width:1160px;margin:auto;padding:clamp(24px,5vw,56px) clamp(16px,4vw,40px) 72px}
.lead{color:var(--soft);margin-top:12px;max-width:65ch;overflow-wrap:anywhere}
.btn{min-height:44px;padding:10px 18px;border-radius:8px;border:1px solid var(--accent);background:var(--accent);color:var(--on-accent);font-weight:600}
.btn:hover{filter:brightness(1.08)}header .btn{margin-top:24px}.hint{color:var(--soft);font-size:14px;margin-top:8px;max-width:65ch}
.layout{display:grid;grid-template-columns:200px minmax(0,1fr);gap:48px;margin-top:48px}
nav{position:sticky;top:24px;align-self:start;display:grid;gap:2px}
nav a{color:var(--soft);text-decoration:none;padding:8px 0}nav a:hover{color:var(--ink);text-decoration:underline}
section+section{margin-top:56px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 16px}
.filters button{min-height:40px;padding:6px 14px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink);text-transform:capitalize}
.filters b{margin-right:5px;font-variant-numeric:tabular-nums}.filters button[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.filters button[aria-pressed=true] b{color:inherit!important}
.item{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:10px}
.item[hidden]{display:none}.item>summary{cursor:pointer;list-style:none;padding:16px 18px;display:grid;grid-template-columns:72px minmax(0,1fr) auto;gap:4px 14px;align-items:baseline}
summary::-webkit-details-marker{display:none}.sev{font-weight:700;font-size:14px;text-transform:capitalize}
.name{font-weight:600}.places{color:var(--soft);font-size:14px;white-space:nowrap}
.places::after{content:"+";display:inline-block;width:1em;margin-left:10px;text-align:center;font-size:18px;line-height:1}
.item[open] .places::after{content:"\\2212"}
.body{padding:4px 18px 20px}.conf{color:var(--soft);font-size:14px;margin-bottom:16px}
.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 32px}.facts p{max-width:60ch}
.facts code{overflow-wrap:anywhere}.where{margin-top:22px}.where ul{list-style:none;margin:6px 0 0;padding:0}.where li{padding:10px 0;border-top:1px solid var(--line)}
.where code{overflow-wrap:anywhere}.where .ev{color:var(--soft)}
pre{margin:8px 0 0;padding:12px;background:var(--code);border-radius:6px;overflow-x:auto;max-width:100%}
pre .hit{font-weight:700;color:var(--ink)}pre{color:var(--soft)}
.ask{margin-top:22px;padding:16px;background:var(--accent-soft);border-radius:8px}.ask .btn{margin-top:12px}
.ask details{margin-top:12px}.ask summary{cursor:pointer;color:var(--accent);font-weight:600;padding:6px 0}
textarea{display:block;width:100%;height:280px;margin-top:8px;padding:12px;resize:vertical;border:1px solid var(--line);border-radius:6px;background:var(--panel);color:var(--ink)}
.off{position:absolute;left:-9999px;top:0;width:10px;height:10px}
.topics{display:grid;margin:14px 0 0;padding:0;list-style:none;border-top:1px solid var(--line)}
.topics li{display:grid;grid-template-columns:minmax(0,220px) 150px minmax(0,1fr);gap:4px 16px;padding:12px 0;border-bottom:1px solid var(--line)}
.topics b{font-weight:600}.topics .st{font-weight:600;font-size:15px}.topics .note{color:var(--soft);font-size:15px;overflow-wrap:anywhere}
.scope{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px 40px}.scope ul{margin:6px 0 0;padding-left:20px;color:var(--soft)}
.scope li{margin:6px 0;overflow-wrap:anywhere}.end{margin-top:24px;color:var(--soft);max-width:65ch}
@media(max-width:900px){.layout{grid-template-columns:minmax(0,1fr);gap:28px;margin-top:32px}
nav{position:static;display:flex;flex-wrap:wrap;gap:0 24px;border-bottom:1px solid var(--line);padding-bottom:6px}
.topics li{grid-template-columns:minmax(0,1fr) auto}.topics .note{grid-column:1/-1}}
@media(max-width:640px){.facts,.scope{grid-template-columns:minmax(0,1fr)}.btn{width:100%}section+section{margin-top:44px}
.item>summary{grid-template-columns:minmax(0,1fr) auto;padding:14px}.name{grid-column:1/-1;grid-row:2}.body{padding:4px 14px 16px}textarea{font-size:16px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
@media print{nav,.filters,.ask,.btn,.hint{display:none}.layout{display:block}.item{break-inside:avoid}}
"""

JS = """
const all=s=>[...document.querySelectorAll(s)];
async function copy(box){
  try{await navigator.clipboard.writeText(box.value);return true}catch{}
  const d=box.closest('details.show');if(d)d.open=true;
  box.focus({preventScroll:true});box.select();
  try{return document.execCommand('copy')}catch{return false}
}
all('button[data-copy]').forEach(b=>{const label=b.textContent;b.addEventListener('click',async()=>{
  const ok=await copy(document.getElementById(b.dataset.copy));
  b.textContent=ok?'Copied. Paste it into your AI assistant':'Selected. Press Ctrl+C or Cmd+C to copy';
  setTimeout(()=>b.textContent=label,3500)})});
all('.filters button').forEach(b=>b.addEventListener('click',()=>{
  all('.filters button').forEach(x=>x.setAttribute('aria-pressed',x===b));
  all('.item').forEach(i=>i.hidden=b.dataset.level!=='all'&&i.dataset.level!==b.dataset.level)}));
"""
