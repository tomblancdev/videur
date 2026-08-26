package web

// The console is a panel, not a web page: an administrator opens it to answer
// "what is open, who opened it, and can I kill it" at a glance, usually while
// something else is going wrong. So: fixed-width type, a lamp that is green
// or is not, rows that read like a register, and one button per row that
// looks like it can be pressed.
//
// Everything is inline. The page fetches nothing at render time — no CDN, no
// webfont, no script — because a bouncer's console that needs the internet to
// draw itself is useless on exactly the day it is needed.

const consoleHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if .House}}{{.House}} — {{end}}le videur</title>
<style>
:root{
  --steel:#181b20; --steel-hi:#23272e; --steel-lo:#0e1013; --edge:#2f343d;
  --ink:#e9e6dc; --dim:#7d8390; --lime:#c8ff00; --amber:#ffb020; --red:#ff4d4d;
  --screen:#0a0b0e;
}
*{box-sizing:border-box}
body{margin:0;background:#0c0d10;color:var(--ink);
  font-family:"IBM Plex Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px;line-height:1.5}
.wrap{max-width:1100px;margin:0 auto;padding:20px 16px 64px}

/* the panel: brushed steel, bevelled edge, four screws */
.panel{position:relative;background:linear-gradient(180deg,var(--steel-hi),var(--steel));
  border:1px solid var(--edge);border-radius:8px;padding:18px 20px;margin:0 0 18px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.06),inset 0 -1px 0 rgba(0,0,0,.5),0 6px 18px rgba(0,0,0,.45)}
.panel::before,.panel::after,.screws span{content:"";position:absolute;width:9px;height:9px;border-radius:50%;
  background:radial-gradient(circle at 35% 35%,#4a505a,#20242a 60%,#12151a);
  box-shadow:inset 0 0 0 1px rgba(0,0,0,.6),0 1px 0 rgba(255,255,255,.05)}
.panel::before{top:9px;left:9px}.panel::after{top:9px;right:9px}
.screws span:first-child{bottom:9px;left:9px}.screws span:last-child{bottom:9px;right:9px}

h1{margin:0;font-size:15px;letter-spacing:.22em;text-transform:uppercase;color:var(--dim);font-weight:600}
h1 b{color:var(--ink);letter-spacing:.18em}
h2{margin:0 0 10px;font-size:11px;letter-spacing:.24em;text-transform:uppercase;color:var(--dim);font-weight:600}
.head{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.meta{color:var(--dim);font-size:12px}

/* the lamp */
.lamp{display:inline-flex;align-items:center;gap:8px;font-size:12px;letter-spacing:.12em;text-transform:uppercase}
.bulb{width:11px;height:11px;border-radius:50%;background:var(--lime);
  box-shadow:0 0 10px var(--lime),inset 0 0 3px rgba(0,0,0,.4)}
.bulb.bad{background:var(--red);box-shadow:0 0 10px var(--red),inset 0 0 3px rgba(0,0,0,.4)}

/* the screen: an inset CRT the register is printed on */
.screen{background:var(--screen);border-radius:5px;padding:2px 0;
  box-shadow:inset 0 2px 10px rgba(0,0,0,.9),inset 0 0 0 1px #000, 0 1px 0 rgba(255,255,255,.05)}
table{width:100%;border-collapse:collapse}
th{font-size:10px;letter-spacing:.18em;text-transform:uppercase;color:#5d636e;text-align:left;
  padding:9px 12px;border-bottom:1px solid #16181d;font-weight:600}
td{padding:9px 12px;border-bottom:1px solid #131519;vertical-align:middle}
tr:last-child td{border-bottom:0}
.mono{color:var(--lime)}
.sub{color:var(--dim);font-size:12px}
.empty{padding:16px 12px;color:var(--dim)}
.tag{display:inline-block;padding:1px 7px;border-radius:3px;font-size:11px;letter-spacing:.1em;
  text-transform:uppercase;border:1px solid var(--edge);color:var(--dim)}
.tag.active{color:var(--lime);border-color:#3d4a12}
.tag.expired{color:var(--dim)}
.tag.revoked{color:var(--red);border-color:#4a1212}

/* buttons that look pressable */
button,.btn{font:inherit;font-size:12px;letter-spacing:.14em;text-transform:uppercase;cursor:pointer;
  color:var(--ink);background:linear-gradient(180deg,#333942,#232830);border:1px solid #454c57;border-radius:4px;
  padding:7px 14px;box-shadow:0 2px 0 #14171c,0 3px 6px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.08)}
button:hover{background:linear-gradient(180deg,#3a414b,#272d36)}
button:active{transform:translateY(2px);box-shadow:0 0 0 #14171c,inset 0 2px 5px rgba(0,0,0,.6)}
button.kill{color:#ffd7d7;border-color:#6a2b2b;background:linear-gradient(180deg,#5a2626,#3a1919);box-shadow:0 2px 0 #1c0d0d,0 3px 6px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.08)}
button.kill:hover{background:linear-gradient(180deg,#6b2d2d,#431d1d)}

/* the form */
form.new{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;align-items:end}
label{display:block;font-size:10px;letter-spacing:.18em;text-transform:uppercase;color:var(--dim);margin-bottom:5px}
input,select{width:100%;font:inherit;font-size:13px;color:var(--ink);background:var(--screen);
  border:1px solid #2a2f38;border-radius:4px;padding:8px 10px;
  box-shadow:inset 0 2px 6px rgba(0,0,0,.7)}
input:focus,select:focus{outline:none;border-color:#4d5866;box-shadow:inset 0 2px 6px rgba(0,0,0,.7),0 0 0 2px rgba(200,255,0,.12)}
.flash{padding:9px 12px;border-radius:4px;margin:0 0 14px;font-size:13px}
.flash.ok{background:#17200a;border:1px solid #3d4a12;color:var(--lime)}
.flash.err{background:#22100f;border:1px solid #4a1212;color:#ff9b9b}
.mark{display:block;max-width:420px;height:auto;margin:0 0 6px}
footer{color:#4c525c;font-size:11px;letter-spacing:.06em;text-align:center;margin-top:22px}
a{color:var(--dim)}
@media(max-width:640px){.hide-s{display:none}}
</style></head>
<body><div class="wrap">

<div class="panel"><span class="screws"><span></span><span></span></span>
  <div class="head">
    <div>
      <img class="mark" src="/static/logo-animated.svg" alt="{{if .House}}{{.House}} — {{end}}le videur">
      <h1>{{if .House}}{{.House}} — {{end}}<b>le videur</b></h1>
      <div class="meta">the list, and who is on it &middot; {{.Now}}</div>
    </div>
    <div style="text-align:right">
      <div class="lamp"><span class="bulb{{if .Healthy}} bad{{end}}"></span>
        {{if .Healthy}}degraded{{else}}on duty{{end}}</div>
      <div class="meta" style="margin-top:6px">
        {{len .Open}} open &middot; {{len .Gates}} gates &middot; {{.Version}}<br>
        <span class="sub">last pass {{.Pass.Took}}{{if .Pass.Errs}} — {{len .Pass.Errs}} error(s){{end}}</span>
      </div>
    </div>
  </div>
  {{if .Healthy}}<div class="flash err" style="margin-top:14px">{{.Healthy}}</div>{{end}}
</div>

{{if .Flash}}<div class="flash ok">{{.Flash}}</div>{{end}}
{{if .Err}}<div class="flash err">{{.Err}}</div>{{end}}

<div class="panel"><span class="screws"><span></span><span></span></span>
  <h2>Open gates</h2>
  <div class="screen">
  {{if .Open}}
  <table>
    <tr><th>Gate</th><th>For</th><th>From</th><th class="hide-s">Opened by</th><th>Left</th><th class="hide-s">Why</th><th></th></tr>
    {{range .Open}}
    <tr>
      <td>{{.Gate}}</td>
      <td>{{.Subject}}</td>
      <td class="mono">{{.Source}}{{if .MAC}}<div class="sub">{{.MAC}}</div>{{end}}</td>
      <td class="hide-s">{{.OpenedBy}}<div class="sub">{{.Via}}</div></td>
      <td>{{.Remaining}}<div class="sub">until {{.Expires}}</div></td>
      <td class="hide-s sub">{{.Why}}</td>
      <td style="text-align:right"><form method="post" action="/close/{{.ID}}"><button class="kill" type="submit">kill</button></form></td>
    </tr>
    {{end}}
  </table>
  {{else}}<div class="empty">Nothing is open. Every set is empty and stays that way.</div>{{end}}
  </div>
</div>

<div class="panel"><span class="screws"><span></span><span></span></span>
  <h2>Register a gate opening</h2>
  <form class="new" method="post" action="/open">
    <div><label for="gate">Gate</label>
      <select id="gate" name="gate">{{range .Gates}}<option value="{{.Name}}">{{.Name}}</option>{{end}}</select></div>
    <div><label for="source">Source address</label><input id="source" name="source" placeholder="192.0.2.42" required></div>
    <div><label for="mac">Hardware address</label><input id="mac" name="mac" placeholder="00:00:5E:00:53:AA"></div>
    <div><label for="subject">For</label><input id="subject" name="subject" placeholder="me"></div>
    <div><label for="duration">Duration</label><input id="duration" name="duration" placeholder="2h"></div>
    <div><label for="why">Why</label><input id="why" name="why" placeholder="a reason the log will keep"></div>
    <div><button type="submit">open</button></div>
  </form>
  <div class="meta" style="margin-top:12px">The gate carries the target, the ports and the ceiling — nothing here can widen them.</div>
</div>

<div class="panel"><span class="screws"><span></span><span></span></span>
  <h2>Recently closed</h2>
  <div class="screen">
  {{if .Recent}}
  <table>
    <tr><th>Gate</th><th>For</th><th>From</th><th>State</th><th class="hide-s">Ended</th><th class="hide-s">Reason</th></tr>
    {{range .Recent}}
    <tr>
      <td>{{.Gate}}</td><td>{{.Subject}}</td><td class="mono">{{.Source}}</td>
      <td><span class="tag {{.State}}">{{.State}}</span></td>
      <td class="hide-s sub">{{.Opened}} &rarr; {{.Expires}}</td>
      <td class="hide-s sub">{{.Reason}}</td>
    </tr>
    {{end}}
  </table>
  {{else}}<div class="empty">Nothing has closed yet.</div>{{end}}
  </div>
</div>

<footer>signed in as {{.Identity.User}} ({{.Identity.Via}}) &middot;
  <a href="/api/sets">what the firewalls actually hold</a> &middot;
  <a href="/openapi.json">API</a></footer>
</div></body></html>
`
