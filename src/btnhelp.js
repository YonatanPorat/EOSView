/* Button help, shared by all pages (build.py puts this file in place of the BTNHELP marker).
   With "Help: on", hovering any button or button-like link shows what it does.
   Order: first matching selector, then the button text, then its title attribute. */
const BH_PG=location.pathname.replace(/\/+$/,"")||"/";
const BH_SEL=[
  ["nav.pgtabs a[href='/']","The ports page: front panel, port table and port settings."],
  ["nav.pgtabs a[href='/system']","Global configuration: host name, routing, VLANs, users, DNS, NTP, logging, 802.1X, RADIUS, SNMP, ACLs and more."],
  ["nav.pgtabs a[href='/mss']","Multi-Domain Segmentation Services: traffic policies and their counters. Always shown; on a switch without MSS support the page says why."],
  ["nav.pgtabs a[href='/capture']","Packet capture (tcpdump): control plane or a port's traffic, live view, download for Wireshark (privilege 15)."],
  ["#umBtn","Help on / off, EOS upgrade and reload (privilege 15), About, Feedback, Update EOSView and sign out."],
  ["#logoutBtn","Ends your session on this switch."],
  ["#helpBtn","Help is on: hover over a button, a field title or a card title to see an explanation. Press to turn the explanations off or on (remembered in this browser)."],
  ["#theme,#themeBtn","Switches between light and dark colors (only in this browser)."],
  ["#ssave,#msave,#dgSave","Copies running-config to startup-config, so the changes survive a reload."],
  ["#cliClear","Clears the output below. Nothing changes on the switch."],
  ["#pendConfirm,#pconf","Keeps the change that is waiting. Without a confirmation EOS rolls it back automatically when the timer ends."],
  ["#swUp","Uploads the chosen image file to the switch flash. Free space is checked first."],
  ["#swAbort","Stops the upload that is running."],
  ["#swReload","Reloads the switch so it starts the boot image. All ports are down for several minutes."],
  ["[data-a=boot]","Sets this image as the boot image (boot system). It starts running at the next reload."],
  ["[data-a=checksum]","Computes the checksum of this file on flash, to compare with the value published by Arista."],
  ["[data-a=delete]","Deletes this image file from flash."],
  ["[data-act=create]","Creates the VLAN with the number and name you typed."],
  ["[data-act=rename]","Changes the name of this VLAN."],
  ["[data-act=delete]","Deletes this VLAN from the switch."],
  ["[data-mt=mac]","MAC address table: on which port and VLAN each address was learned."],
  ["[data-mt=arp]","ARP table: the IP address the switch knows for each MAC address."],
  ["[data-mt=lock]","Addresses that address locking allows on each port now (show address locking table ipv4)."],
  ["[data-v=front]","Shows the front panel with the ports."],
  ["[data-v=rear]","Shows the rear panel: power supplies and fans."],
  ["[data-v=exec]","Commands run in exec mode (show, clear...)."],
  ["[data-v=config]","Commands run in configuration mode; configure is entered for you."],
  ["#vadd,[data-vren]","Opens a small form. The VLAN is created or renamed on the switch as soon as you press the button in that form."],
  ["#vok","Creates or renames the VLAN on the switch right away."],
  ["[data-vdel]","Deletes this VLAN from the switch right away, after you confirm."],
  ["#fexp","Opens all cards."],
  ["#fcol","Closes all cards, so only the titles show."],
  ["#d1st","Live 802.1X state: authenticated hosts per port and details per MAC address. View only."],
  ["#alst","Live address locking state: summary, locked addresses and counters. View only."],
  ["[data-d1],[data-als]","Switches to this view of the status."],
  [".hb","Opens the full explanation of this subject."],
  ["[data-up]","Moves the rule one place up. Rules are checked from top to bottom."],
  ["[data-dn]","Moves the rule one place down. Rules are checked from top to bottom."],
  ["#acmt","Edit the access list as text lines in EOS syntax."],
  ["#acmg","Edit the access list with one row of fields for each rule."],
  ["#acrem","Adds a remark (comment) line to the access list."],
  ["#mlagrm","Removes the MLAG configuration block. You confirm, then review the commands before they are sent."],
  ["#sbnew","Creates a support bundle file for Arista TAC on the switch flash."],
  ["[data-sbup]","Sends this bundle from the switch to a server, by URL."],
  ["[data-sbdel]","Deletes this bundle file from the switch flash, after you confirm."],
  ["a[download],a[href*='/download']","Downloads the file to your computer."],
  ["#maedit,a[href$='#acls']","Opens the IP access lists card of Global Config, where access lists are created and edited."],
  ["a[href$='#addrlock']","Opens the Address locking card of Global Config."],
  ["a[href='/capture']","Opens the packet capture page (tcpdump on the switch)."],
  ["#drev","Shows the commands for all the changes you collected, then applies them with a rollback timer."],
  ["#ddis","Discards all the changes that were not sent to the switch."],
  ["#editText","Edit the whole traffic-policy configuration as text. For advanced users."],
  ["#tok","Uses this text as the list of changes. Nothing is sent until you press Apply to switch."],
  ["[data-av]","Attaches this policy to a VRF, so it applies to the traffic of that VRF."],
  ["#alog","Removes the log action, which this switch does not support, and shows the review again."],
  ["#afix","Keeps only the transforms line, so it can be applied alone before the reload."],
  ["#addT","Adds the line this platform needs for MSS. It takes effect only after a reload."],
  ["#fstart","Starts tcpdump on the switch with these settings. The capture is limited in size and time."],
  ["#cstop","Stops the capture now. The file stays on the switch for download."],
  ["#cdel","Deletes the capture file from the switch."],
  ["#cleanup","Removes the leftover mirror session EOSVIEW-CAPTURE from the configuration."],
  ["a.mode","Chooses what to capture."],
  ["#fAdmin [data-v='1']","Enabled: the port is administratively up (no shutdown). The link comes up when a device is connected."],
  ["#fAdmin [data-v='0']","Shutdown: the port is administratively down (shutdown). The link goes down and no traffic passes until the port is enabled again."],
  ["#fMode [data-v=access]","Access: the port carries one untagged VLAN (PCs, printers, cameras). switchport mode access."],
  ["#fMode [data-v=trunk]","Trunk: the port carries several tagged VLANs plus one untagged native VLAN (uplinks to switches, access points). switchport mode trunk."],
  ["#fMode [data-v=phone]","Phone: an IP phone with a PC behind it. The PC uses the untagged data VLAN and the phone uses the voice VLAN. switchport mode trunk phone."],
  ["#fMode [data-v=routed]","Routed: a Layer 3 port with its own IP address and no VLANs (no switchport)."],
  ["#wzGo,#wzGo2","Opens a guided wizard: a few simple questions, and EOSView builds the address list, the rule and the policy. Nothing is sent to the switch until you review and apply."],
];
const BH_MSS=" It is added to the list of changes on this page; nothing is sent until you press Apply to switch.";
function btnHelp(b){
  for(const [s,t] of BH_SEL){try{if(b.matches(s))return t}catch(e){}}
  const x=(b.textContent||"").trim(),inForm=!!b.closest(".modal"),mss=BH_PG==="/mss",ti=b.getAttribute("title")||"";
  if(/^Cancel/.test(x))return "Closes this window without changing anything.";
  if(/^Close$/.test(x))return "Closes this window.";
  if(/^Back/.test(x))return "Returns to the previous step. Nothing was sent to the switch.";
  if(/^Sign in$/.test(x))return "Signs in with your switch user. The switch checks the password; EOSView does not store it.";
  if(/^Review/.test(x))return "Shows the exact commands that will be sent. Nothing changes on the switch yet.";
  if(/^Apply (with|now)/.test(x))return "Sends the commands to the switch. With a rollback timer the change is undone automatically unless you confirm it in time, so a mistake cannot lock you out.";
  if(/^Confirm$/.test(x))return "Keeps the change that is waiting. Without a confirmation EOS rolls it back automatically when the timer ends.";
  if(/^(Add to changes|Update changes|Update draft)$/.test(x))return "Takes the values of this form."+BH_MSS;
  if(/^(Edit|Rename)$/.test(x))return (ti&&ti!=="Edit"?ti+". ":"")+"Opens a form with the current values."+(mss?BH_MSS:" Nothing is sent to the switch until you review the commands and apply.");
  if(/^Set up/.test(x))return "Opens a form to configure this feature. Nothing is sent to the switch until you review the commands and apply.";
  if(/^\+/.test(x))return inForm?"Adds an empty row to this form.":"Opens a form to add a new entry."+(mss?BH_MSS:" Nothing is sent to the switch until you review the commands and apply.");
  if(x==="\u2715")return inForm?"Removes this row from the form.":(ti?ti+". ":"Deletes this entry. ")+(mss?"The removal is added to the list of changes on this page; nothing is sent until you press Apply to switch.":"You confirm, then review the commands before they are sent.");
  if(/^(Add|Rename|Create|Upload)$/.test(x)&&inForm)return "Continues with the values of this form.";
  if(ti)return ti;
  // a button of a choice group (.seg) without its own text: use the help of that group only
  // (never the first help found in the surrounding form, which belongs to another field)
  const f=b.closest(".seg");
  return f&&f.dataset.seghelp||"";
}
document.addEventListener("mouseover",e=>{
  if(!document.body.classList.contains("helpon")||!e.target.closest)return;
  const b=e.target.closest("button,a.btn,nav.pgtabs a,a.umi,a.mode,a[href$='#acls'],a[href$='#addrlock'],#maedit");if(!b)return;
  if(b.matches(".wzi"))return;                  // MSS wizard: opens its own explanation
  if(window.placeTip&&b.dataset.help)return;   // ports page: this button has its own text
  const text=btnHelp(b),t=document.getElementById("tip");if(!text||!t)return;
  t.className=window.placeTip?"tip text":"tip";t.dataset.src="help";t.textContent=text;
  const r=b.getBoundingClientRect(),w=t.offsetWidth,h=t.offsetHeight;
  let y=r.bottom+6;if(y+h>innerHeight-8)y=Math.max(8,r.top-h-6);
  t.style.left=Math.max(8,Math.min(r.left,innerWidth-w-8))+"px";t.style.top=y+"px";
});
document.addEventListener("mouseout",e=>{if(e.target.closest&&e.target.closest("button,a")){const t=document.getElementById("tip");if(t&&t.dataset.src==="help")t.classList.add("hidden")}});
// a clicked button may be replaced (re-render): its tip would otherwise stay on screen
document.addEventListener("click",()=>{const t=document.getElementById("tip");if(t&&t.dataset.src==="help")t.classList.add("hidden")},true);
