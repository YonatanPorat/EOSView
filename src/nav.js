/* Shared page header (injected into every page by build.py): page tabs
   (Interface Config / Global Config / MSS / Capture / View) and a user menu that collects the header
   buttons marked data-menu (Help, Upgrade EOS, Reload switch) plus Sign out. The Theme button
   stays in the header as a small light / dark icon next to the menu. */
/* Contact for feedback and missing templates (owner's choice), and the EOSView page on GitHub */
window.PG_CONTACT="yoni@arista.com";
window.PG_REPO_URL="https://github.com/YonatanPorat/EOSView";
(function(){
  const hdr=document.querySelector("header");if(!hdr)return;
  let SESS=null;
  const st=document.createElement("style");
  st.textContent=`.pgid{display:flex;align-items:baseline;gap:14px;min-width:0}
.pghost{font-weight:650;font-size:16px;white-space:nowrap}
.pgmeta{color:var(--muted);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:420px}
@media (max-width:1440px){.pgmeta{max-width:340px}}
nav.pgtabs{display:flex;gap:2px;align-self:stretch;align-items:stretch;margin:-10px 0}
header{gap:14px!important}
nav.pgtabs a{display:flex;flex-direction:column;justify-content:center;align-items:center;padding:0 12px;font-size:13.5px;color:var(--muted);text-decoration:none;border-bottom:2px solid transparent}
nav.pgtabs a:hover{color:var(--text);background:var(--panel2)}
nav.pgtabs a[aria-current=page]{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
nav.pgtabs a::after{content:attr(data-t);font-weight:600;height:0;visibility:hidden;overflow:hidden}
.umenu{position:relative;display:flex;gap:8px;align-items:center}
.umpop{position:absolute;right:0;top:calc(100% + 6px);min-width:230px;background:var(--panel);border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,.18);padding:4px;z-index:60;display:flex;flex-direction:column}
.umpop .umi{display:block;width:100%;text-align:left;background:none;border:0;border-radius:5px;padding:7px 10px;font:inherit;font-size:13.5px;color:var(--text);cursor:pointer;text-decoration:none}
.umpop .umi:hover{background:var(--panel2)}
.umpop .umi.hidden{display:none}
.umpop .umi:disabled,.umpop .umi.dis{opacity:.45;cursor:not-allowed;background:none}
a.pgup{color:var(--accent);font-weight:600;white-space:nowrap}
#pgSave.unsaved{background:var(--warn);border-color:var(--warn);color:#fff;font-weight:600}
#pgSave:disabled{opacity:.5;cursor:default}
.pgtheme{min-width:34px;padding-left:8px!important;padding-right:8px!important;font-size:15px;line-height:1}
.umpop .umsep{border-top:1px solid var(--line);margin:4px 2px}
.pgfb{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:flex-start;justify-content:center;z-index:70;padding:40px 16px;overflow:auto}
.pgfb.hidden{display:none}
.pgfb .pgfc{width:min(640px,100%);background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:12px;padding:20px 22px;display:flex;flex-direction:column;gap:12px;font-size:13.5px;line-height:1.5}
.pgfb h2{margin:0;font-size:18px;display:flex;align-items:center;gap:10px}
.pgfb label{display:flex;flex-direction:column;gap:4px;font-size:12.5px;color:var(--muted)}
.pgfb select,.pgfb textarea{font:inherit;font-size:13.5px;color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:7px 9px}
.pgfb textarea{min-height:130px;resize:vertical}
.pgfb pre{margin:0;background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:8px 10px;font-size:12px;white-space:pre-wrap;max-height:120px;overflow:auto}
.pgfb .pgfrow{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.pgfb a.btn{text-decoration:none;display:inline-flex;align-items:center}
.pgfb .pgab{width:min(820px,100%)}
.pgab h3{margin:8px 0 0;font-size:14px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.pgab p,.pgab ol,.pgab ul{margin:0}
.pgab li{margin:3px 0}
.pgab code,.pgab pre{font-family:ui-monospace,Menlo,monospace;font-size:12px}
.pgab code{background:var(--panel2);border:1px solid var(--line);border-radius:4px;padding:0 4px}
.pgab .pgnote{border:2px solid var(--accent);border-radius:10px;padding:10px 14px}
@media (max-width:720px){nav.pgtabs{margin:0;flex-wrap:wrap}nav.pgtabs a{padding:6px 10px}}`;
  document.head.appendChild(st);
  /* one identity block on every page (host, model, EOS, EOSView version), so the tabs
     stay at the same place; the page's own title and meta line are hidden */
  hdr.querySelectorAll(":scope > h1, :scope > .host, :scope > .meta").forEach(e=>e.classList.add("hidden"));
  const idb=document.createElement("div");idb.className="pgid";
  idb.innerHTML=`<span class="pghost" id="pgHost"></span><span class="pgmeta" id="pgMeta"></span>`;
  hdr.prepend(idb);
  const here=location.pathname.replace(/\/+$/,"")||"/";
  const P=[["/","Interface Config",""],["/system","Global Config",""],["/mss","MSS",""],["/capture","Capture","cap"],["/view","View",""]];
  const nav=document.createElement("nav");nav.className="pgtabs";
  nav.innerHTML=P.map(([h,t,k])=>`<a href="${h}" data-t="${t}"${k?` data-nk="${k}" class="${h===here?"":"hidden"}"`:""}${h===here?' aria-current="page"':""}>${t}</a>`).join("");
  idb.after(nav);
  /* Save config in the header of every page (the Interface Config page has its own button
     with the same look): orange with a dot while running-config differs from startup-config;
     a click shows the differences first, like on the Interface Config page. */
  let SAVE=null;
  if(here!=="/"){SAVE=document.createElement("button");SAVE.type="button";SAVE.className="btn";SAVE.id="pgSave";SAVE.textContent="Save config";
    SAVE.title="copy running-config startup-config";SAVE.onclick=()=>pgSaveDialog();hdr.appendChild(SAVE)}
  window.pgSaveState=uns=>{if(!SAVE)return;const pr=SESS&&SESS.privilege!=null?SESS.privilege:15;
    SAVE.classList.toggle("unsaved",uns===true);SAVE.disabled=uns===false||pr<15;
    SAVE.textContent=uns===true?"Save config ●":"Save config";
    SAVE.title=pr<15?"Saving the configuration needs privilege 15":uns===true?"Running-config has unsaved changes: click to see them and save":uns===false?"Running-config matches startup-config":"copy running-config startup-config"};
  window.pgSaveDialog=async()=>{let m=document.getElementById("pgSv");
    if(!m){m=document.createElement("div");m.id="pgSv";m.className="pgfb hidden";m.setAttribute("role","dialog");
      m.innerHTML=`<div class="pgfc" style="width:min(820px,100%)"><h2>Save configuration<span style="flex:1"></span><button class="btn small" type="button" id="pgSvX">Close</button></h2>
        <div id="pgSvB"></div><div style="display:flex;gap:10px;justify-content:flex-end"><button class="btn" type="button" id="pgSvC">Cancel</button><button class="btn primary" type="button" id="pgSvS">Save config</button></div></div>`;
      document.body.appendChild(m);const X=()=>m.classList.add("hidden");
      m.querySelector("#pgSvX").onclick=m.querySelector("#pgSvC").onclick=X;m.addEventListener("click",e=>{if(e.target===m)X()});
      m.querySelector("#pgSvS").onclick=async()=>{const b=m.querySelector("#pgSvS");b.disabled=true;
        try{const r=await fetch("/api/save",{method:"POST",credentials:"same-origin",headers:{"X-CSRF-Token":csrf,"Content-Type":"application/json"},body:"{}"});
          const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||("HTTP "+r.status));
          X();pgSaveState(false);document.dispatchEvent(new Event("pgsaved"))}
        catch(e){m.querySelector("#pgSvB").insertAdjacentHTML("beforeend",`<div style="color:var(--danger);margin-top:8px">${e.message.replace(/</g,"&lt;")}</div>`)}
        b.disabled=false}}
    const B=m.querySelector("#pgSvB");B.innerHTML="<div style='color:var(--muted)'>Loading the differences…</div>";m.classList.remove("hidden");
    const E=t=>String(t).replace(/&/g,"&amp;").replace(/</g,"&lt;");
    try{const r=await fetch("/api/diff",{credentials:"same-origin"});const j=await r.json();if(!r.ok)throw new Error(j.error||("HTTP "+r.status));const t=j.text||"";
      B.innerHTML=t.trim()?`<div style="font-size:13px;margin-bottom:6px">Changes in <b>running-config</b> that are not yet in <b>startup-config</b> (<span style="color:var(--ok)">+ added</span> · <span style="color:var(--danger)">− removed</span>):</div>
        <pre style="max-height:50vh">${t.split("\n").map(l=>/^\+(?!\+\+)/.test(l)?`<span style="color:var(--ok)">${E(l)}</span>`:/^-(?!--)/.test(l)?`<span style="color:var(--danger)">${E(l)}</span>`:E(l)).join("\n")}</pre>`
        :`<div style="color:var(--muted)">running-config and startup-config are the same: nothing to save.</div>`}
    catch(e){B.innerHTML=`<div style="color:var(--danger)">Could not read the differences: ${E(e.message)}</div>`}};
  /* Theme: its own icon button in the header (just left of the user menu), not a menu item.
     The page's own click handler toggles data-theme; the icon follows it. */
  let THEME=null;
  {const th=hdr.querySelector("#theme,#themeBtn");
    if(th){th.removeAttribute("data-menu");th.classList.add("btn","pgtheme");THEME=th;
      const mq=matchMedia("(prefers-color-scheme: dark)");
      const ico=()=>{const dark=(document.documentElement.dataset.theme||(mq.matches?"dark":"light"))==="dark";
        th.textContent=dark?"\u2600":"\u263E";th.title=dark?"Switch to light colors":"Switch to dark colors";th.setAttribute("aria-label",th.title)};
      ico();new MutationObserver(ico).observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});
      try{mq.addEventListener("change",ico)}catch(e){}}}
  const wrap=document.createElement("div");wrap.className="umenu";
  wrap.innerHTML=`<button type="button" class="btn" id="umBtn" aria-haspopup="true" title="Help, switch actions, About, Feedback and sign out"><span id="umName">Menu</span> \u25BE</button><div class="umpop hidden" id="umPop"></div>`;
  /* the theme icon sits inside the menu group, so both wrap to a new line together */
  if(THEME)wrap.prepend(THEME);
  hdr.appendChild(wrap);
  const pop=wrap.querySelector("#umPop");
  const sepAdd=()=>{const d=document.createElement("div");d.className="umsep";pop.appendChild(d)};
  /* order: Help and the switch actions first, then About / Feedback, and Update EOSView
     (rarely used) last before Sign out */
  hdr.querySelectorAll("[data-menu]").forEach(b=>{b.classList.remove("btn","small");b.classList.add("umi");pop.appendChild(b)});
  if(here!=="/"){const u=document.createElement("a");u.href="/#upgrade";u.id="umUp";u.textContent="Upgrade EOS";u.className="umi";pop.appendChild(u);
    u.addEventListener("click",e=>{if(u.classList.contains("dis"))e.preventDefault()});
    const r=document.createElement("a");r.href="/#reload";r.id="umRl";r.textContent="Reload switch";r.className="umi";pop.appendChild(r);
    r.addEventListener("click",e=>{if(r.classList.contains("dis"))e.preventDefault()})}
  sepAdd();
  {const a=document.createElement("a");a.href="#about";a.id="umAbout";a.textContent="About EOSView";a.className="umi";
    a.addEventListener("click",e=>{e.preventDefault();pgAbout()});pop.appendChild(a)}
  {const f=document.createElement("a");f.href="#feedback";f.id="umFb";f.textContent="Feedback / report a problem";f.className="umi";
    f.addEventListener("click",e=>{e.preventDefault();pgFeedback()});pop.appendChild(f)}
  {const u=document.createElement("a");u.href="#eosview-update";u.id="umSelf";u.textContent="Update EOSView";u.className="umi";
    u.addEventListener("click",e=>{e.preventDefault();if(!u.classList.contains("dis"))pgSelfUpdate()});pop.appendChild(u)}
  sepAdd();
  let out=document.getElementById("logoutBtn"),csrf="";
  if(!out){out=document.createElement("button");out.type="button";out.id="logoutBtn";out.textContent="Sign out";
    out.onclick=async()=>{try{await fetch("/api/logout",{method:"POST",credentials:"same-origin",headers:{"X-CSRF-Token":csrf,"Content-Type":"application/json"},body:"{}"})}catch(e){}location.href="/"}}
  out.classList.remove("btn");out.classList.add("umi");pop.appendChild(out);
  out.addEventListener("click",()=>{try{sessionStorage.removeItem("pgnav")}catch(e){}});
  const btn=wrap.querySelector("#umBtn");
  btn.onclick=e=>{e.stopPropagation();pop.classList.toggle("hidden")};
  document.addEventListener("click",e=>{if(!wrap.contains(e.target)||e.target.closest(".umi"))pop.classList.add("hidden")});
  document.addEventListener("keydown",e=>{if(e.key==="Escape")pop.classList.add("hidden")});
  window.pgNavShow=(k,on)=>{const a=nav.querySelector(`[data-nk="${k}"]`);if(a&&a.getAttribute("aria-current")!=="page")a.classList.toggle("hidden",!on)};
  window.pgNavFill=s=>{if(!s)return;csrf=s.csrf||"";SESS=Object.assign({},SESS,s);
    try{const c={};for(const k of ["user","privilege","mss","hostname","model","eos","serial","version"])c[k]=s[k];sessionStorage.setItem("pgnav",JSON.stringify(c))}catch(e){}
    document.getElementById("pgHost").textContent=s.hostname||"";
    {const m=document.getElementById("pgMeta");m.textContent=[s.model,s.eos?"EOS "+s.eos:"",s.serial?"S/N "+s.serial:""].filter(Boolean).join("  \u00b7  ");
      /* the EOSView version is in the user menu (About EOSView) and on hover, not in the busy header */
      m.title=m.textContent+(s.version?"\nEOSView "+s.version:"")}
    document.getElementById("umName").textContent=s.user+(s.privilege<15?" (priv "+s.privilege+")":"");
    pgNavShow("cap",s.privilege>=15);if("unsaved" in s)pgSaveState(s.unsaved);
    const u=document.getElementById("umUp");
    const r=document.getElementById("umRl");
    if(r){r.classList.toggle("dis",s.privilege<15);r.title=s.privilege<15?"Reloading the switch needs privilege 15":"Restart the switch"}
    {const x=document.getElementById("umSelf");if(x){x.classList.toggle("dis",s.privilege<15);x.title=s.privilege<15?"Updating EOSView needs privilege 15":"Install a new EOSView version on this switch"}}
    if(u){u.classList.toggle("dis",s.privilege<15);u.title=s.privilege<15?"Upgrading EOS needs privilege 15":"Upload a new EOS image, set it as boot and reload"}};
  /* "Upgrade EOS" link for every notice that recommends a newer EOS: opens the Upgrade EOS
     window (on the ports page directly, from other pages through /#upgrade) */
  window.pgUpLink=(t)=>`<a href="/#upgrade" class="pgup">${t||"Upgrade EOS"} &rarr;</a>`;
  document.addEventListener("click",e=>{const a=e.target.closest&&e.target.closest("a.pgup,a#umUp");
    if(a&&here==="/"&&window.pgOpenUpgrade&&!a.classList.contains("dis")){e.preventDefault();window.pgOpenUpgrade()}});
  /* Feedback / problem report: nothing is sent from the switch (customer switches usually
     have no internet access and must not mail on their own). The form builds an email in the
     user's own mail program (mailto:) and offers the same text to copy. Switch details are
     added so the report can be reproduced; the hostname only if the user ticks it. */
  window.pgFeedback=(kind,extra)=>{let m=document.getElementById("pgFb");
    if(!m){m=document.createElement("div");m.id="pgFb";m.className="pgfb hidden";m.setAttribute("role","dialog");
      m.innerHTML=`<div class="pgfc">
  <h2>Feedback / report a problem<span style="flex:1"></span><button class="btn small" type="button" id="pgFbX">Close</button></h2>
  <div>Describe the problem or idea. EOSView opens an email to <b id="pgFbTo"></b> in your mail program; nothing is sent from the switch itself.</div>
  <label>Type<select id="pgFbK"><option>Problem / bug</option><option>Front panel looks wrong / missing template</option><option>Feature request</option><option>Question</option><option>Other</option></select></label>
  <label>What happened? (what you did, what you expected, what you saw)<textarea id="pgFbD" placeholder="Example: On the Interface Config page I changed Ethernet12 to VLAN 30 and pressed Apply. The port stayed in VLAN 1 and no error was shown."></textarea></label>
  <label style="flex-direction:row;align-items:center;gap:6px;color:var(--muted)"><input type="checkbox" id="pgFbH"> Include the switch hostname</label>
  <div><div style="font-size:12.5px;color:var(--muted);margin-bottom:4px">Added automatically:</div><pre id="pgFbI"></pre></div>
  <div class="pgfrow"><a class="btn primary" id="pgFbM" href="#">Open email</a><button class="btn" type="button" id="pgFbC">Copy text</button>
    <span style="flex:1"></span><a id="pgFbG" target="_blank" rel="noopener">EOSView on GitHub</a></div>
  <div style="font-size:12px;color:var(--muted)">No mail program on this computer? Use "Copy text" and send it from any mailbox. Add screenshots to the email if you can.</div></div>`;
      document.body.appendChild(m);
      const X=()=>m.classList.add("hidden");m.querySelector("#pgFbX").onclick=X;m.addEventListener("click",e=>{if(e.target===m)X()});
      document.addEventListener("keydown",e=>{if(e.key==="Escape")X()});
      m.querySelector("#pgFbG").href=window.PG_REPO_URL;m.querySelector("#pgFbTo").textContent=window.PG_CONTACT;
      const upd=()=>{const t=pgFbText();m.querySelector("#pgFbI").textContent=t.info;
        m.querySelector("#pgFbM").href="mailto:"+window.PG_CONTACT+"?subject="+encodeURIComponent(t.subject)+"&body="+encodeURIComponent(t.body.slice(0,1800))};
      m.querySelectorAll("select,textarea,input").forEach(x=>x.addEventListener("input",upd));
      m.querySelector("#pgFbC").onclick=async()=>{const t=pgFbText(),b=m.querySelector("#pgFbC"),txt="To: "+window.PG_CONTACT+"\nSubject: "+t.subject+"\n\n"+t.body;
        try{await navigator.clipboard.writeText(txt);b.textContent="Copied"}catch(e){const ta=document.createElement("textarea");ta.value=txt;document.body.appendChild(ta);ta.select();
          try{document.execCommand("copy");b.textContent="Copied"}catch(_){b.textContent="Copy failed"}ta.remove()}
        setTimeout(()=>b.textContent="Copy text",2000)};
      m._upd=upd}
    if(kind!==undefined){const k=m.querySelector("#pgFbK");k.selectedIndex=Math.max(0,[...k.options].findIndex(o=>o.text===kind))}
    m._extra=extra||"";m.classList.remove("hidden");m._upd();m.querySelector("#pgFbD").focus()};
  function pgFbText(){const m=document.getElementById("pgFb"),s=SESS||{};
    const k=m.querySelector("#pgFbK").value,d=m.querySelector("#pgFbD").value.trim();
    const info=["Switch model: "+(s.model||"?"),"EOS: "+(s.eos||"?"),"EOSView: "+(s.version||"?"),
      m.querySelector("#pgFbH").checked&&s.hostname?"Hostname: "+s.hostname:"",
      "Page: "+location.pathname,"User privilege: "+(s.privilege!=null?s.privilege:"?"),
      "Browser: "+navigator.userAgent.replace(/^Mozilla\/5\.0 /,"").slice(0,160),m._extra||""].filter(Boolean).join("\n");
    return {info,subject:"EOSView "+(k.split(" /")[0])+": "+(s.model||"switch")+" EOS "+(s.eos||"?"),
      body:"Type: "+k+"\n\n"+(d||"(please describe the problem)")+"\n\n---\n"+info}}
  /* About: what EOSView is (community open-source project, not an official Arista product),
     how to install it and how to use it. Static text, no server call. */
  window.pgAbout=()=>{let m=document.getElementById("pgAb");
    if(!m){m=document.createElement("div");m.id="pgAb";m.className="pgfb hidden";m.setAttribute("role","dialog");
      m.innerHTML=`<div class="pgfc pgab">
  <h2>About EOSView<span id="pgAbV" style="font-weight:400;color:var(--muted);font-size:14px"></span><span style="flex:1"></span><button class="btn small" type="button" id="pgAbX">Close</button></h2>
  <div class="pgnote"><b>EOSView is an open-source community project.</b> It is <b>not an official Arista Networks product</b>, it is not endorsed by Arista,
    and it is <b>not supported by Arista TAC</b>. It was written by a network engineer who works at Arista, in their own time, to make day-to-day work on campus switches easier.
    It is released under the MIT License and provided as is, without warranty. Arista and EOS are trademarks of Arista Networks, Inc.</div>

  <h3>What it is</h3>
  <p>A web page that runs <b>on the switch itself</b> (Arista 710 / 720XP / 720DP / 720DT / 750 series campus switches, plus generic support for other models).
    It shows the front panel with the live state of every port and lets you make common changes without the CLI. It is one Python file that uses only what EOS already has:
    no packages, no extensions, no cloud, no outbound connections.</p>
  <ul>
    <li><b>Your switch, your rules:</b> EOSView never changes the switch configuration by itself. Sign-in goes through the switch's own eAPI, so your users, TACACS+ / RADIUS, command authorization and accounting apply to every action, exactly as on the CLI.</li>
    <li><b>Safe for the switch:</b> low CPU priority, capped memory, bounded log and file sizes on flash.</li>
    <li><b>Every change is shown first</b> as the exact EOS commands, and recorded on the Changes page (who, what, when).</li>
  </ul>

  <h3>How to install</h3>
  <ol>
    <li>Copy the file to the switch: <code>scp eosview.py admin@&lt;switch&gt;:/mnt/flash/eosview.py</code></li>
    <li>Run the read-only check from the switch CLI: <code>bash sudo python3 /mnt/flash/eosview.py check</code>. It only runs <code>show</code> commands, reports what is OK or missing,
      picks a TCP port and prints the exact configuration the administrator needs. Nothing is applied for you.</li>
    <li>The administrator applies the printed configuration (eAPI with <code>protocol https</code> or <code>protocol http</code>, and the <code>daemon eosview</code> block).</li>
    <li>Open <code>https://&lt;switch-address&gt;:&lt;port&gt;</code> in a browser, accept the self-signed certificate and sign in with a switch account.</li>
  </ol>
  <p>To remove it: <code>no daemon eosview</code> and delete <code>/mnt/flash/eosview.py</code> and <code>/mnt/flash/eosview/</code>.</p>

  <h3>How to use it</h3>
  <ul>
    <li><b>Interface Config:</b> the front panel and a port table. Colors show link state, PoE and 802.1X. Hover a port for details, click it to open its settings
      (shutdown, description, access / trunk / phone / routed, VLANs, PoE, spanning tree, port security, 802.1X). Select several ports to change them together.</li>
    <li><b>Apply, then Save:</b> changes go to the running configuration after you confirm the preview. The <b>Save</b> button turns orange while the running configuration is not saved to startup.</li>
    <li><b>View</b> (the last tab): a page with a menu on the left for the MAC address table, the ARP table, the IP locking (address locking) table, the switch log, the changes made through EOSView, and the processes using the most CPU and memory.</li>
    <li><b>Tools on the Interface Config page:</b> VLANs, find a MAC or IP address, cable test, and a CLI box that runs commands as your user.</li>
    <li><b>Global Config:</b> VRFs and routing, 802.1X and RADIUS, SNMP, banner, MLAG, address locking.</li>
    <li><b>MSS:</b> Multi-Domain Segmentation rules, with a step-by-step wizard. Shown on every switch; it explains when the switch does not support it.</li>
    <li><b>Capture</b> (privilege 15): capture packets on a port and download them.</li>
    <li><b>Menu:</b> Help (hover any title or button for an explanation), Upgrade EOS and Reload switch (privilege 15), About, Feedback and Update EOSView. The sun / moon button next to it switches light and dark colors.</li>
  </ul>

  <h3>Help and feedback</h3>
  <p>Found a problem or have an idea? Use <a href="#" id="pgAbFb">Feedback / report a problem</a> or email <a id="pgAbM"></a>.
    Documentation and source code: <a id="pgAbG" target="_blank" rel="noopener">EOSView on GitHub</a>.</p></div>`;
      document.body.appendChild(m);
      const X=()=>m.classList.add("hidden");m.querySelector("#pgAbX").onclick=X;m.addEventListener("click",e=>{if(e.target===m)X()});
      document.addEventListener("keydown",e=>{if(e.key==="Escape")X()});
      m.querySelector("#pgAbG").href=window.PG_REPO_URL;
      const ml=m.querySelector("#pgAbM");ml.href="mailto:"+window.PG_CONTACT+"?subject="+encodeURIComponent("EOSView");ml.textContent=window.PG_CONTACT;
      m.querySelector("#pgAbFb").onclick=e=>{e.preventDefault();X();pgFeedback()}}
    m.querySelector("#pgAbV").textContent=SESS&&SESS.version?" "+SESS.version:"";
    m.classList.remove("hidden")};
  /* Update EOSView: upload a new eosview.py, the switch checks it, then Install runs the same
     'update' as the CLI (keeps .bak, restarts the daemon, rolls back by itself when the new
     version does not come up). The page follows the restart through /api/ping. */
  window.pgSelfUpdate=()=>{let m=document.getElementById("pgSu");
    const E=t=>String(t).replace(/&/g,"&amp;").replace(/</g,"&lt;");
    const post=async(url,body,raw)=>{const r=await fetch(url,{method:"POST",credentials:"same-origin",headers:Object.assign({"X-CSRF-Token":csrf},raw?{"Content-Type":"application/octet-stream"}:{"Content-Type":"application/json"}),body:raw?body:JSON.stringify(body||{})});
      const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j};
    if(!m){m=document.createElement("div");m.id="pgSu";m.className="pgfb hidden";m.setAttribute("role","dialog");
      m.innerHTML=`<div class="pgfc"><h2>Update EOSView<span style="flex:1"></span><button class="btn small" type="button" id="pgSuX">Close</button></h2>
        <div>Running version: <b id="pgSuCur"></b>. Choose the new <span style="font-family:ui-monospace,monospace">eosview.py</span> (the built file, <span style="font-family:ui-monospace,monospace">dist/eosview.py</span>).</div>
        <div class="pgfrow"><input type="file" id="pgSuF" accept=".py,text/x-python"><button class="btn" type="button" id="pgSuU" disabled>Upload and check</button></div>
        <div id="pgSuR"></div>
        <div id="pgSuP" class="hidden"><ol id="pgSuSteps" style="margin:0;padding-left:20px;line-height:1.9"></ol><div id="pgSuH" style="font-size:12.5px;color:var(--muted)"></div></div>
        <div style="font-size:12px;color:var(--muted)">Settings, certificate and change history are kept. Everyone signs in again after the restart (about 20-60 seconds). If the new version does not start, EOSView puts the previous one back by itself. <a href="#" id="pgSuL">Last update log</a></div>
        <pre id="pgSuLog" class="hidden" style="max-height:220px"></pre></div>`;
      document.body.appendChild(m);const X=()=>{if(!m._busy)m.classList.add("hidden")};
      m.querySelector("#pgSuX").onclick=X;m.addEventListener("click",e=>{if(e.target===m)X()});
      const F=m.querySelector("#pgSuF"),U=m.querySelector("#pgSuU"),R=m.querySelector("#pgSuR");
      F.onchange=()=>{U.disabled=!F.files[0];R.innerHTML=""};
      m.querySelector("#pgSuL").onclick=async e=>{e.preventDefault();const L=m.querySelector("#pgSuLog");
        try{const r=await fetch("/api/eosview/update-log",{credentials:"same-origin"});const j=await r.json();L.textContent=j.text||"(no update has run yet)"}catch(_){L.textContent="(could not read the log)"}
        L.classList.toggle("hidden")};
      U.onclick=async()=>{const f=F.files[0];if(!f)return;if(f.size>4<<20){R.innerHTML='<div style="color:var(--danger)">This file is too big for eosview.py.</div>';return}
        U.disabled=true;R.innerHTML='<div style="color:var(--muted)">Uploading and checking…</div>';
        try{const j=await post("/api/eosview/upload",f,true);
          const warn=j.downgrade?`<div style="color:var(--warn);margin-top:4px"><b>This is an older version</b> than the one running (${E(j.current)}). Install only if you want to go back.</div>`:j.same?`<div style="color:var(--muted);margin-top:4px">Same version as the running one: installing restarts EOSView only.</div>`:"";
          R.innerHTML=`<div style="border:1px solid var(--line);border-radius:8px;padding:10px 12px">File checked: EOSView <b>${E(j.new)}</b> (${Math.round(j.size/1024)} KB). Running now: ${E(j.current)}.${warn}
            <div class="pgfrow" style="margin-top:10px"><button class="btn primary" type="button" id="pgSuI">Install ${E(j.new)} and restart EOSView</button></div></div>`;
          m.querySelector("#pgSuI").onclick=()=>install(j)}
        catch(e){R.innerHTML=`<div style="color:var(--danger)">${E(e.message)}</div>`;U.disabled=false}};
      const steps=(cur,fail)=>{const S=["Installing the new file (previous kept as .bak)","EOSView restarting","EOSView answering again"];
        m.querySelector("#pgSuSteps").innerHTML=S.map((t,i)=>`<li style="color:${i<cur?"var(--ok)":i===cur?(fail?"var(--danger)":"var(--text)"):"var(--muted)"};font-weight:${i===cur?600:400}">${i<cur?"✓ ":""}${t}${i===cur&&!fail?" …":""}</li>`).join("")};
      const ping=async()=>{try{const c=new AbortController(),k=setTimeout(()=>c.abort(),4000);const r=await fetch("/api/ping",{cache:"no-store",credentials:"same-origin",signal:c.signal});clearTimeout(k);return r.ok?(await r.json()).id:null}catch(_){return null}};
      const install=async j=>{if(!confirm("Install EOSView "+j.new+" now?\nEOSView restarts and everyone signs in again."))return;
        const pre=await ping();m._busy=true;R.innerHTML="";m.querySelector("#pgSuP").classList.remove("hidden");steps(0);
        try{await post("/api/eosview/install",{})}catch(e){if(!(e instanceof TypeError)){steps(0,true);m.querySelector("#pgSuH").textContent=e.message;m._busy=false;return}}
        try{localStorage.setItem("pgSelfUpd",JSON.stringify({to:j.new,from:j.current,t0:Date.now()}))}catch(_){}
        const t0=Date.now();let down=false;
        const tick=async()=>{const id=await ping(),el=Math.round((Date.now()-t0)/1000);m.querySelector("#pgSuH").textContent=el+" s";
          if(!down&&(!id||id!==pre)){down=true;steps(1)}
          if(down&&id&&id!==pre){steps(3);m._busy=false;m.querySelector("#pgSuH").innerHTML=`Back after ${el} s. <a href="/">Sign in again</a> to use the new version.`;setTimeout(()=>{location.href="/"},2500);return}
          if(el>300){steps(down?1:0,true);m._busy=false;m.querySelector("#pgSuH").innerHTML='No answer after 5 minutes. Check <span style="font-family:ui-monospace,monospace">show daemon eosview</span> (<span style="font-family:ui-monospace,monospace">portgui</span> on a switch installed before the rename) and "Last update log" below.';return}
          setTimeout(tick,2000)};
        setTimeout(tick,1500)};
    }
    m.querySelector("#pgSuCur").textContent=(SESS&&SESS.version)||"?";m.querySelector("#pgSuR").innerHTML="";m.querySelector("#pgSuP").classList.add("hidden");
    m.querySelector("#pgSuF").value="";m.querySelector("#pgSuU").disabled=true;m.classList.remove("hidden")};
  if(location.hash==="#about"){try{history.replaceState(null,"",location.pathname)}catch(e){}setTimeout(()=>pgAbout(),300)}
  if(location.hash==="#feedback"){try{history.replaceState(null,"",location.pathname)}catch(e){}setTimeout(()=>pgFeedback(),300)}
  /* draw the header at once from the last values of this browser tab (no blink when
     changing page), then refresh them from the switch */
  try{const c=JSON.parse(sessionStorage.getItem("pgnav")||"null");if(c){const k=csrf;pgNavFill(c);csrf=k}}catch(e){}
  fetch("/api/session",{credentials:"same-origin"}).then(r=>r.ok?r.json():null).then(pgNavFill).catch(()=>{});
})();
