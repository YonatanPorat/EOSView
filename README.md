# EOSView – on-box web GUI for Arista campus switches (710 / 720XP / 720DP / 720DT / 750 series)

A single Python file (`dist/eosview.py`) that runs on the switch, reads its state through eAPI and serves a web page with a front-panel view and a port table. From there you can configure ports (admin state, description, speed, access / trunk / phone / routed mode with VLANs or IP, spanning tree, storm-control, PoE, port security and 802.1X / MAB), run a cable test, find where a MAC or IP address is connected, manage VLANs, view the MAC table, logs, per-port traffic and a history of changes, change the management address safely, save the config and upgrade EOS. Every change is validated and shown as the exact EOS commands before it is applied.

No external dependencies (Python standard library only).

![720XP](docs/screenshot-720XP.png)

## Try it on a PC (no switch needed)
```
python3 dist/eosview.py --demo --demo-model 720XP-48ZC2 --no-tls --port 8443
```
Then open http://localhost:8443. In demo mode any username and password are accepted.
Demo models: 720XP-48ZC2, 720XP-24ZY4, 720XP-48Y6, 720DP-48S, 720DP-48ZS, 720DT-48S, 710P-16P, 710P-12P, 710XP-12TH-2S, 720XP-96ZC2 (no built-in template, exercises the generic panel).

## What installing EOSView does to the switch

EOSView is a single Python file. Nothing else is installed: no packages, no RPM or SWIX extension, no pip modules, no third-party libraries. It uses only the Python 3 standard library and the `openssl` tool that already ship with EOS.

- It runs as an ordinary EOS daemon (`daemon eosview`) that the switch administrator configures by hand. EOSView never changes the switch configuration on its own.
- It serves one HTTPS page, on port 8443 by default. Port 443 is the switch's own HTTPS / eAPI port and is recommended to stay that way. EOSView can use 443 only when the administrator chooses it and eAPI does not use 443 in the same VRF (eAPI moved with `protocol https port <N>`, which EOSView then finds by itself). `check` asks for a typed confirmation and warns that eAPI access from outside the switch and CloudVision (CVP) management are affected.
- It keeps no user accounts of its own. Sign-in is checked by the switch itself through eAPI, so your existing AAA setup (local users, TACACS+, RADIUS, command authorization and accounting) applies to every action, exactly as on the CLI.
- It makes no outbound connections: no cloud service, no telemetry, no update checks. The web page is fully contained in the file.
- It is bounded so it cannot burden the switch: low CPU priority, capped memory, connections, logs and files (see [Resource safety](#resource-safety)).

| What | Where | Notes |
| --- | --- | --- |
| Program (one readable file) | `/mnt/flash/eosview.py` | Plain Python source, can be reviewed in full |
| TLS certificate and key | `/mnt/flash/eosview/cert.pem`, `key.pem` | Self-signed, created on first start; can be replaced with your organisation's certificate |
| Settings | `/mnt/flash/eosview/settings.json` | Polling interval only |
| Change history | `/mnt/flash/eosview/history.jsonl` | User, action and commands, capped at 1000 entries; never passwords |
| Previous version (after `update`) | `/mnt/flash/eosview.py.bak` | Used for rollback |
| Switch configuration | `daemon eosview` with its `exec` line | Added by the administrator |

Removing it returns the switch to its previous state: `no daemon eosview`, then delete the files above.

## Install on the switch

EOSView never changes the switch configuration by itself. The switch administrator applies the prerequisites below; `check` verifies them read-only.

### 1. Copy the file
```
scp dist/eosview.py admin@<switch>:/mnt/flash/eosview.py
```

### 2. Check prerequisites (read-only)
From the switch CLI:
```
bash sudo python3 /mnt/flash/eosview.py check
```
It first asks how to install:

1. **I choose the port.** You type the port (default 8443). The control-plane ACL must allow it, so `check` prints an example ACL built from the ACL in use on the switch (for the read-only `default-control-plane-acl`: a copy of it with one more entry, `permit tcp <management subnet> any eq <port>`, and the `system control-plane` line that applies it). The management subnet is taken from the Management interface.
2. **Automatic** (default). `check` picks a port the ACL already allows for a service the switch does not run (NETCONF 830, gNMI 6030), so no ACL change is needed. If none is free it falls back to 8443 and prints the ACL example.

Without a terminal (scripts) it runs the automatic mode. It exits with status 0 even when prerequisites are missing (the result is printed); add `--exit-code` to get status 1 in that case. `--port N` (or `--mode manual`) skips the question with your own port; `--mode auto` skips it with the automatic choice.

It only runs `show` commands, then reports `[OK]` / `[!!]` per item and prints the exact configuration that is missing. Example:
```
  [OK] Management VRF - default
  [OK] eAPI unix socket (read-only polling)
       https://127.0.0.1:443    not reachable
       http://127.0.0.1:80      checks passwords - usable
  [OK] eAPI endpoint that checks passwords (sign-in + changes as the user) - http://127.0.0.1:80
  [!!] control-plane ACL default-control-plane-acl allows TCP 8443 - blocked
```

### 3. Prerequisites (applied by the administrator)
| # | Requirement | Configuration |
|---|---|---|
| 1 | eAPI unix socket (reading) and eAPI HTTPS or HTTP (sign-in and changes, checks the user's password) | `management api http-commands` / `protocol unix-socket` / `protocol https` (or `protocol http`) / `no shutdown` |
| 2 | GUI port reachable through the control-plane ACL of the management VRF | the built-in `default-control-plane-acl` does not allow 8443. Easiest: use a port that ACL already allows for a service the switch does not run: `--port 830` (NETCONF) or `--port 6030` (gNMI); `check` finds a free one and checks that the service is not configured, and warns if it is enabled later. Otherwise apply a copy of the ACL with `permit tcp <mgmt-subnet> any eq 8443`. Port 443 is never used: it stays with the switch's HTTPS / eAPI |
| 3 | EOSView daemon | `daemon eosview` / `exec /usr/bin/python3 /mnt/flash/eosview.py --port 8443` / `no shutdown` |
| 3b | Management in a non-default VRF (e.g. MGMT) | add `--listen-netns ns-MGMT` to the exec line; EOSView listens in that VRF and still talks to eAPI on localhost |

**Important:** `protocol http localhost` (127.0.0.1:8080) does not authenticate: it accepts any user name and password with privilege 15, so EOSView never uses it for sign-in. EOSView signs users in through `https://127.0.0.1:443` or `http://127.0.0.1:80` (the first one that rejects a random user and password; `--user-url` to force one), so the switch AAA checks every password. Those eAPI servers also listen on the network; restrict them with the control-plane ACL if needed. If eAPI is enabled only in other VRFs (`vrf X` under `management api http-commands`, shown as `VRFs:` in `show management api http-commands`), EOSView connects to it inside that VRF (`https://127.0.0.1:443#vrf=X`); this needs no configuration change. `check` lists every endpoint it tried.

If no endpoint checks passwords, the sign-in page says so as soon as it opens (before anyone types a password), with the reason and the exact `management api http-commands` block the administrator needs; EOSView never applies it. The same warning goes to the daemon log about 20 s after start and is printed after `update`. Detected cases: eAPI shut down, neither `protocol https` nor `protocol http` enabled, eAPI enabled in no VRF (`VRFs: None`: add `vrf default` / `no shutdown`), and EOSView itself listening on the port eAPI is set to use (for example both on 443: eAPI stays `starting`; move eAPI with `protocol https port 8444` and EOSView finds it there). The check costs at most one localhost probe per 15 s while it fails and is cached 5 minutes once it works.

### 4. Open the GUI
`https://<switch-address>:8443`, accept the self-signed certificate (created in `/mnt/flash/eosview/` on first start, or supply `--cert` / `--key`), sign in with a switch account.

### Upgrade
From a PC with this repository (one or more switches):
```
git pull && python3 build.py
tools/update-switch.sh admin 10.0.0.11 10.0.0.12
```
Or by hand, two commands:
```
scp dist/eosview.py admin@<switch>:/mnt/flash/eosview.py.new
ssh admin@<switch> "bash sudo python3 /mnt/flash/eosview.py.new update"
```
`update` prints the installed and the new version, keeps the current file as `/mnt/flash/eosview.py.bak`, replaces it atomically and restarts the already configured daemon (`shutdown` / `no shutdown`, no configuration change). It then waits until the daemon is running and answers on its port, and checks again 10 s later. If the new version does not come up it restores the `.bak` file and restarts the daemon again. It picks the configured daemon (`eosview`, or `portgui` on an install from before the rename) and the file that daemon runs. If no such daemon is configured it stops without changing anything.

**From the GUI** (privilege 15): Menu > **Update EOSView**. Choose the new `dist/eosview.py`; the switch checks that it is a built EOSView file that compiles (at most 4 MB) and shows the running and the new version (warns on an older one). **Install** keeps it as `eosview.py.new` and starts the same `update` in a detached process (own session, so the daemon restart does not stop it), with its output in `/mnt/flash/eosview/update.log` (one run, overwritten each time; "Last update log" in the dialog). The page follows the restart and, after the next sign-in, says whether the new version is running or was rolled back.

Settings, certificate and templates in `/mnt/flash/eosview/` are kept. Users sign in again after an update.
Manual rollback: `bash sudo mv /mnt/flash/eosview.py.bak /mnt/flash/eosview.py`, then `configure` / `daemon eosview` / `shutdown` / `no shutdown` / `end`.

### Switches installed under the old name (PortGUI)
EOSView was called PortGUI up to version 0.17.52. A switch installed then keeps its names, and nothing has to be changed on it:

- `update` (CLI, `tools/update-switch.sh` or Menu > Update EOSView) finds the configured daemon, `eosview` or `portgui`, and replaces the file that daemon runs (`/mnt/flash/portgui.py` on an old install), whatever name the new file was copied under.
- The data directory stays `/mnt/flash/portgui/` (certificate, settings, history) as long as `/mnt/flash/eosview/` does not exist.
- `check` accepts `daemon portgui` as installed.
- Configuration sessions (`portgui-*`) and a leftover capture mirror session (`PORTGUI-CAPTURE`) from the old version are still cleaned up.
- Updating from PortGUI 0.17.52 or older through the GUI works: the old version checks the uploaded file for the text "PortGUI for Arista EOS", which the new file keeps.

Moving an old install to the new names is optional: copy the file to `/mnt/flash/eosview.py`, rename `/mnt/flash/portgui/` to `/mnt/flash/eosview/`, configure `daemon eosview` with the same exec options, and remove `daemon portgui`.

### Troubleshooting
```
show daemon eosview                                   ! should say running
bash curl -sk https://127.0.0.1:8443/ | head -3       ! answers locally?
bash sudo ss -tlnp | grep 8443                        ! listening?
bash sudo tail -n 40 /var/log/agents/eosview-*        ! EOSView log (errors, refused connections)
```
If it answers locally but not from your PC, the control-plane ACL (prerequisite 2) is blocking it.

**"Cannot read switch state: Failed to fetch" right after sign-in** (DevTools shows the `state` request as `(canceled)` within a few ms and the EOSView log shows nothing): the browser dropped the request itself, typically stale site data after EOSView was restarted several times. It works in a private window or another browser; delete the site data (cookies and cached files) and restart the browser. Since 0.8.6 the GUI retries such a request once.

**"sign-in unavailable: no local eAPI endpoint that checks passwords"**: before signing anyone in (re-checked every 5 minutes) EOSView sends a random user name and password to each eAPI endpoint and only uses one that rejects them. If none does, every sign-in is refused instead of letting anyone in. Enable `protocol https` (or `protocol http`) under `management api http-commands`; `check` lists each endpoint and its result.

## MSS page (Multi-Domain Segmentation Services)

The **MSS** tab is always shown. On a switch that does not support MSS (model or EOS release) the page says why, with a link to **Upgrade EOS** when a newer release is needed. On a supported switch it opens a page with:

- the policies with their description and where they are applied;
- every rule in order: source, destination and services (static groups; click one to jump to its members), the rule description (`!!` comment) and a ↩ mark on CloudVision-style return rules (`NAME-reverse`), other match criteria, the action (forward, drop, redirect with its next-hop, "+ monitor" for log/mirror/sample), and the packet and byte counters with a packets-per-second rate since the previous refresh;
- the static groups (EOS `field-set`s) with their addresses or services and the rules that use them;
- where each policy is applied (VRF bindings and the interfaces EOS reports);
- the raw `show running-config section traffic-policies`.

**Create a rule step by step** (privilege 15) is a guided wizard for people without a networking background, next to the regular editor. It asks plain questions in four steps. The page stays clean: the explanations (what happens in each step, field rules, examples, TCAM-saving tips; the one-line example under each choice stays visible) open in small popovers from "What happens here?" and the "?" next to each question.

When the wizard uses a list that already exists and the needed address is not in it, **+ Add addresses to this list** adds it in the same change as the rule (duplicates skipped; every rule that already uses the list matches the new addresses too). It is disabled for lists filled by a controller (`source ...`). Address checks reject prefix lengths above 32 (IPv4) or 128 (IPv6) and octets above 255.

1. **Addresses**: which addresses to block or control (typed, or an existing list) and which of their traffic (to them, from them, or between them and other addresses). New addresses become a static group (`field-set`). While typing, it counts the hardware entries, shows how ranges are split, offers a shorter list that covers exactly the same addresses (neighbouring and duplicate entries joined), and suggests one subnet instead of many `/32`s to save TCAM space.
2. **Action**: block, allow or send to a firewall (redirect next-hop), all traffic or one TCP/UDP port, and the rule name (suggested from the answers). Every rule counts its matches.
3. **Network**: the VRF. When the VRF already has a policy the rule is added to it (first, or after the existing rules, before the default rules); otherwise a new policy is created and attached. On Strata platforms without an active transforms line the policy is created but not attached, with the transforms line and a save-and-reload reminder.
4. **Check**: the result in one sentence and the exact configuration. The wizard only builds the same draft as the editor: the switch then computes the diff, and the change is applied with the usual automatic rollback timer.

Data comes from `show running-config section traffic-policies` (text, parsed by indentation; unknown lines are shown, not dropped) and `show traffic-policy interface | json` (counters, applied interfaces). Both are read only while the page is open, at most once every 4 seconds for all viewers, and each answer is capped at 4 MB.

Available only on platforms that support MSS (720DP/DT except the 24S models, 720DF, 720XP, 720XPM, 722XPM, 750 series, 7010TX, 7050X3, 7280R3/R3A except 7280SR3-40YC6, 7280SR3E-40YC6 and 7280TR3-40C6, 7289R3A, 7500R3/7800R3) running EOS 4.33.2 or later (4.34.2F or later on multi-chip models such as 720XP-96ZC2, 720XP-48TXH-2C-S and 722XPM-48ZY8); otherwise the page says why. Tested on 4.35.3F to 4.37.0F. On Strata platforms (7050X3, 720D*, 720XP, 722XPM, 7010TX) MSS needs `ip routing` and `traffic-policies` / `transforms interface prefix common source-destination`, and the transforms line takes effect only after a reload. The page shows what is missing, can add the transforms line as its own change, refuses to combine a new transforms line with a new VRF binding, and reminds you to save and reload until the switch has restarted. **Interface overrides** (EOS 4.34.0F on Strata, 4.34.2F multi-chip, 4.35.2F on 755/758, 4.35.1F on 7280R3/7500R3/7800R3 with the TCAM profile support): the page lists interfaces with `traffic-policy input POLICY fallback traffic-policy none`, which use that policy instead of the VRF policy (for example uplinks or MLAG peer links), and adds or removes them with a diff from the switch and a rollback timer.

**Editing** (privilege 15): add policies; add, edit or remove rules (name, description, policy, source / destination / services as a static group or a custom value, forward / drop / redirect next-hop, count, log, position, and "bidirectional", which adds a `NAME-reverse` return rule with source and destination swapped and, for a service group, a `GROUP-reverse` service group with the ports swapped, the same way CloudVision does); add, edit or remove static groups (IPs, prefixes or ranges such as 10.1.1.10-10.1.1.40, turned into prefixes); or edit the whole section as text. Policies are attached to a VRF with "Apply to VRF…" (`vrf V / traffic-policy input P physical`, one policy per VRF) and detached with ✕ in "Where policies are applied". Changes appear in the tables immediately, marked new / changed / will be removed, and "Apply to switch" sends them all together, with an automatic rollback timer (confirm to keep) or, if chosen, "No rollback: apply at once". If the switch rejects the commit (for example "Ingress VRF traffic-policy not supported without 'transforms interface prefix common source-destination'" on multi-chip models), the error is shown and, for that case, a button adds the required line to the changes. A "Save config" button appears when the running configuration is not saved. The page uses CloudVision's terms (Policies, Rules, Static Groups). Match criteria and actions the form does not know (for example `packet type`) are kept as they are.

1. Every edit changes a **draft** of the `traffic-policies` section; nothing is sent to the switch yet.
2. **Review and apply** asks EOS for the diff: EOSView opens a configuration session, replaces the section with the draft (`no traffic-policies` + the draft), runs `show session-config diffs` and aborts the session. Syntax errors are shown here.
3. **Apply with rollback timer** commits the same session with `commit timer` (3, 5 or 10 minutes). EOS applies only the real differences, atomically.
4. **Confirm** keeps the change. Without it EOS restores the previous configuration by itself when the timer ends, so a policy that cuts you off undoes itself.

Only lines inside the `traffic-policies` section are accepted. Changes are recorded in the change history; save the configuration afterwards as usual.

## Support bundle for Arista TAC

Global Config page > "Support bundle for Arista TAC" (privilege 15). EOSView runs
`send support-bundle flash: case-number N` as the signed-in user, in the background, and
shows when the file is ready. Then either:

- **Download** it to your computer and attach it to the case on the Arista support portal, or
- **Upload to TAC**: the switch copies the file itself (`copy flash:BUNDLE URL`, in the chosen
  VRF via `cli vrf`) to the upload server / link TAC gave for the case (ftp, scp, sftp, https).
  The switch must reach that server. The password in the URL is masked in the GUI and history.

Safety: one job at a time, it needs 300 MB free on flash, and EOSView keeps only the newest
bundle it created (older ones it created are deleted).

## Rear view and saving

The rear view draws fan modules as fan guards whose blades turn at the reported fan speed (a failed fan stands still; no animation for users who ask for reduced motion), and hot-swap power supplies (720XP, 710, chassis) as modules with grille, AC inlet and handle, showing output / capacity, temperature and model. On the 720DP / 720DT the supplies and fans are built in: they are drawn as a power inlet and bare fan guards on the chassis (template `"rear": {"fixed": true}` can force this for other models). The 710XP / 710P are fanless with one built-in supply: the rear shows the inlet at the far left, the ground screw, the lock slot, the vent and the label (photo of a 710XP-12TH-2S, 2026-11-20).
- **Front / Rear** above the panel: the rear view shows power supplies (state, output power, input voltage) and fans (state, speed; ok fans spin, failed ones stop and turn grey) from `show environment power` and `show system environment cooling`. The layout is generic (PSU 1 left, fans centre, other supplies right), not a drawing of each model's rear.
- The airflow direction (front-to-rear or rear-to-front) is shown in the header of the rear view. A failed supply or fan has a red border and its state in red; a stopped fan is grey.
- **Save config** first shows `show running-config diffs` (running-config compared with startup-config), then saves on confirmation.

## EOS software upgrade
Shown as the **Upgrade EOS** button for users with privilege 15. Every step is an explicit action by the signed-in user; nothing happens automatically.

1. **Upload** a `.swi` from your PC. Before any data is sent the browser compares the file size with free flash space, and the server checks again from `Content-Length` and refuses the upload if fewer than 64 MB would stay free. The file is streamed to flash (not held in memory) under a temporary name and renamed only when complete, so an interrupted upload leaves nothing behind. Only one upload runs at a time. Before sending, the browser asks the server to pre-check the name, free space and whether another upload is running, so a refusal is shown as a clear message instead of a dropped connection. **Cancel upload** stops it at any time and the partial file is removed. An upload is dropped only after 180 s without any data (normal requests: 30 s); the reason and the amount received are written to the agent log.
2. **Checksum (optional):** paste the MD5 or SHA-512 from arista.com (detected by length). Leave it empty to skip; the computed MD5 is still shown. "Verify" re-checks any image already on flash.
**Reload switch** (user menu, privilege 15, grayed out below that) restarts the switch without going through the upgrade steps: optional save first, typed hostname, and the same boot-image check as the upgrade reload.

Every notice that recommends a newer EOS release (MSS, address locking, logging options) has an **Upgrade EOS** link that opens this window. Users below privilege 15 see the Upgrade EOS menu item grayed out.

3. **Image check**: for every `.swi` on flash EOSView reads only the small `version` file inside the image (an EOS `.swi` is a zip archive) and reads its `SWI_ARCH`. Which image type the switch takes is decided from the switch itself: a switch running ARM EOS (`aarch64`) takes only the ARM image; otherwise the RAM from `show version` (`memTotal`) decides, following Arista's rule from EOS 4.32.0F: 4 GB platforms take only the 32-bit image, CCS platforms with 8 GB only the 64-bit image, DCS platforms with 8 GB or more either (64-bit recommended). The dialog shows the reason (for example "This switch has 4 GB of RAM. The 64-bit EOS image needs 8 GB, so install the 32-bit image."). Only when the RAM cannot be read does EOSView fall back to its built-in Arista model table. An image of the wrong type cannot be set as boot, and a reload is refused while such an image is the boot image. If the architecture cannot be determined the user must confirm explicitly. An EOS release that does not support the platform at all is not detected, so check the release notes / compatibility on arista.com.
4. **Set as boot** runs `boot system flash:<image>` as the user (boot-config, used on the next reload). EOS verifies the whole image first, which can take minutes on 4 GB switches; meanwhile a highlighted banner at the top of the dialog shows a spinner and a running timer, and turns green (or red) with the result.
5. **Delete** removes an old image (`delete flash:<image>`); the current boot image cannot be deleted.
6. **Reload**: optionally saves the configuration first, and requires typing the hostname. If the boot image is the same EOS version as the one running, the dialog warns that the reload will not upgrade the switch and asks again before reloading. Ports go down and PoE devices lose power during the reload.
7. **Smart System Upgrade (SSU)**: when the switch answers `show reload fast-boot`, the dialog shows its readiness report and offers `reload fast-boot` as the reload type (selected by default; "Normal reload" is the alternative), so the data plane keeps forwarding during the upgrade (usually under a second of loss). SSU requires PortFast and BPDU guard on edge ports, BGP graceful-restart, no VRRP, and about 240 MB free flash besides the images. If the command is not available on the platform / release, only the normal reload is offered. Before an SSU reload EOSView reads the SSU members of the boot image (`AsuPatchDb.py`, `AsuPatchBase.py`, `AsuPatchPkgs.tar.gz`, tens of MB) and checks their CRC, so a damaged or SSU-less image is refused with a clear reason. A refusal that EOS prints as output (for example `% AsuPatch failed ...`) is shown as an error instead of "reload started".
8. **Reload / SSU progress**: after a reload or SSU starts, a progress screen follows the switch with real phases only (EOS reports no percentage, and EOSView restarts with the switch): configuration saved, reload command accepted, switch going down, restarting (with a running timer and the usual duration), back online. "Back online" is detected through the unauthenticated `/api/ping`, which returns only a random id of the EOSView process. After signing in again EOSView compares the running EOS version with the boot image and shows the total time.

If TerminAttr is running the dialog warns that the switch may be managed by CloudVision, where upgrades should normally be done. The image directory is `/mnt/flash` (`--flash` to change).

## Port-channels

Global Config has a **Port-channels** card with the state of each port-channel (up while at least one member is bundled, with "N/M bundled"; down; shutdown) (with an **MLAG id** field when MLAG is configured: `mlag N` on the port-channel; create the same port-channel with the same id on the peer switch): every port-channel with its description, member ports (green = bundled, red = not bundled, with the reason from `show port-channel` on hover), LACP mode and VLANs. Add, edit (members, LACP mode, description, access VLAN or trunk native / allowed VLANs) and delete, each applied through the usual review with a rollback timer. The MLAG peer link stays in the MLAG card. On the Interface Config page, selected ports offer **Create port-channel...**, which opens the same form with the ports filled in; member ports carry a small "PoN" tag on the front panel and a note in the port panel. The form warns when a chosen port has an LLDP neighbor (an uplink or the path to the switch) or when static mode (on) is chosen.

The **NTP and time zone** card also shows whether the clock is synchronised (first line of `show ntp status`) and, per server, the state, stratum, offset, delay and how many of the last polls were answered (`show ntp associations`).

## Layer-3 interfaces and VRFs

Global Config > **Layer-3 interfaces** lists the VLAN interfaces (SVIs), routed ports, loopbacks and the management port with their VRF, IP addresses and description. **+ Add VLAN interface** creates `interface VlanN` with a VRF, an IPv4 address (the VLAN's gateway), an optional description and `no shutdown`; it warns when the VLAN does not exist yet or IPv4 routing is off in that VRF. **Edit** changes the VRF, the primary IPv4 address and the description; VLAN interfaces can be deleted. The management port is shown but changed only from the CLI. All of it goes through the usual review with a rollback timer.

On the Interface Config page a **routed** port has a **VRF** field (one port at a time). EOS removes an interface's addresses when `vrf NAME` changes, so EOSView sends them again in the same change (primary and secondary IPv4, IPv6, virtual-router addresses). The port form has no rollback timer, so it refuses to move the interface EOSView itself is reached through and points to Global Config instead.

## Packet capture of ports on the 720XP

On the 720XP, mirror to the CPU (Capture page, "Traffic of ports") works only through a recirculation channel with the `cpu-mirror` feature (seen on 720XP-48ZC2 EOS 4.37.0F: without it the session is never programmed, even for rx). The channel takes one free front-panel port, which is looped back inside the switch. EOSView never sets it up by itself: the Capture page explains it and refuses port capture until it exists, and Global Config > Port mirroring shows the configuration and lets the administrator pick a free port from a list (by default only ports that are down; port-channel members and routed ports are left out) and set it up (or remove it) through the usual review with a rollback timer:

```
interface Recirc-Channel1
   switchport recirculation features cpu-mirror
interface EthernetN
   traffic-loopback source system device mac
   channel-group recirculation 1
```

## About and feedback

**Restart agent** (Processes view, privilege 15): only EOS agents (from `show agent uptime`) get a Restart button, which runs `agent <name> terminate` through eAPI as the user (AAA and accounting apply, logged in the change history) after a warning; EOS starts the agent again. Agents the switch or EOSView depend on (Sysdb, ProcMgr, Launcher, Fru, CapiApp, Aaa, SuperServer) are never restarted, and other processes cannot be stopped.

The **View** menu next to the page tabs opens the MAC address table, the ARP table, the IP locking (address locking) table, the logs, and the top processes by CPU or memory (read from /proc on the switch, cached 10 s), each on its own, (with the EOSView change history) from any page. Every page has the **Save config** button in its header: orange with a dot while the running-config differs from the startup-config, and a click shows the differences before saving (the Global Config and MSS pages used to show only a note). The user menu on every page has **About EOSView** (what EOSView is: a community open-source project, not an official Arista product and not supported by Arista TAC; how to install and use it) and **Feedback / report a problem** (type + description; switch model, EOS and EOSView version are added automatically, the hostname only if ticked). Nothing is sent from the switch: the form opens an email in the user's own mail program, or the text can be copied. `/#about` and `/#feedback` open them directly.

## Model detection and templates
On start-up the server reads the model from `show version` and picks a front-panel template automatically:
1. **Known model** (e.g. 720XP-48ZC2, 710XP-12TH-2S): drawn from its template, including the management port (MGMT) with its link status.
2. **Unknown model, or the switch reports ports the template does not cover:** a generic panel is built from the live interface list, and the UI shows "Template: generic" with the reason. A pop-up the first time a browser sees the model (and again whenever the badge is clicked) says there is no template, so a generic panel is shown, and offers a ready email to the EOSView contact with the model, EOS version and port list, plus a link here.
3. **Modular chassis** (linecards in `show inventory`, ports EthernetS/P such as Et3/17): one panel per linecard, like a Switch Aggregation Group, each built from that linecard's ports.
3. **Switch Aggregation Group (SWAG):** `show version` reports "Switch Aggregation Group" and interfaces are named EthernetM/P (member/port). Each member is drawn as its own panel, one under the other, using the member's model from `show inventory` (cardSlots SupervisorM / LinecardM). The rear view shows one row per member (power supplies and fans M/N). Port edits and the CLI box use the full EthernetM/P names.

Built-in templates: 720XP-48ZC2, 720XP-48Y6, 720XP-24ZY4, 720XP-24Y6, 720XP-48TXH-2C, 722XPM-48ZY8, 722XPM-48Y4, 720DP-48S, 720DP-24S, 720DP-48ZS, 720DP-24ZS, 720DT-48S, 720DT-24S, 720DF-48Y, 710P-16P, 710P-12P, 710XP-12TH-2S, 710HXP-28TXH-4S. Modular chassis (750 series) and the 2RU 720XP-96ZC2 use the generic panel. The DCS-/CCS- prefix and suffixes such as -F/-R/-2F are ignored when matching; a model ending in -S (e.g. 720XP-48TXH-2C-S) falls back to the template without it.

To add a model without changing code, create `/mnt/flash/eosview/templates.json` (see `examples/templates.json`):
```json
{
  "722XPM-48Y4": {
    "blocks": [
      {"type": "rj45", "ports": [1, 48], "rows": 2, "group": 12},
      {"type": "sfp",  "ports": [49, 52], "rows": 2}
    ],
    "extras": ["console", "mgmt", "usb"]
  }
}
```
`type` is rj45 / sfp / qsfp (or `vent` with `w` for a decorative grille), `rows: 2` means odd ports on top and even ports below, `group` adds a gap every N ports. Single-row blocks (`rows: 1`) take `align` (top / middle / bottom) and `ventAbove: true`; `"extrasPosition": "left"` puts MGMT before the ports. `"label": "25G"` with `"labelColor"` (grey / blue / teal / navy / orange) draws the capability strip printed under a port group on the real panel (a template-level `"caps": [{"ports": [1, 6], "label": "1G · 60W"}]` covers part of a block) (built-in templates show speed and PoE per port, e.g. "2.5G · 30W"). A template in the file overrides a built-in one with the same name.

## Resource safety

EOSView runs on the switch itself, so protecting the switch comes before any feature. Every part of it has a hard limit:

- **CPU / IO priority:** the process runs at `nice 19` and in the idle IO class, so EOS agents always win. Status polling is done in two tiers (fast/slow) through one shared cache, no matter how many browsers are open.
- **Memory:** threads use 512 KB stacks; eAPI responses are capped at 16 MB and CLI output at 512 KB per command; sessions are capped at 64. A watchdog thread checks every 30 s and exits (code 3) if RSS goes above `--max-rss` (default 200 MB) or the thread count runs away; the EOS daemon then restarts it. Typical RSS is about 30 MB.
- **Connections:** at most 24 concurrent connections; the TLS handshake runs in the worker with a 10 s timeout and idle sockets are closed after 30 s, so slow or half-open clients cannot pin the server.
- **Request rate:** 60 requests per 10 s per client IP, then HTTP 429. Heavy reads (MAC/ARP table, logs) are cached for 5 s, the SSU readiness check for 60 s, and only one cable test can run at a time with a 10 s gap.
- **Logs:** no access log. Only configuration changes, uploads and errors are written to stderr, and stderr itself is limited to 30 lines per minute and 200 per hour, so `/var/log` cannot fill up.
- **Error history:** the Errors column shows errors of the last 5 minutes, computed from a few in-memory samples per port (at most 40, never written to disk).
- **MAC/ARP table:** never written to disk. It is read only when the MAC table, a port's MAC list or Find MAC/IP is opened, held in memory for 5 s and then dropped. A port's MAC list asks EOS for that port only. The full table is refused above 8 MB of eAPI output (about 40,000 entries) and at most 5,000 rows are sent to the browser.
- **Flash:** the change history keeps at most 1000 entries (about 1 MB) and is compacted automatically; it is removed if it ever goes above 8 MB. EOS image uploads check free space first, and a leftover partial upload is deleted at startup. Checksums are computed one at a time.

## How it works
- **Reading (low load by design):**
  - Two tiers. Fast tier, every poll interval: `show interfaces status`, `show interfaces counters errors` and `show interfaces counters rates` only. Slow tier, every 60 s, after a change or on manual refresh: `show version`, `show hostname`, `show inventory`, `show interfaces switchport`, `show lldp neighbors`, `show vlan`, and when available `show interfaces transceiver` and `show poe`.
  - One shared server-side cache: any number of open browsers cost the same as one.
  - Polling interval is set in the UI (5 / 10 / 30 / 60 s or manual, default 10 s), shared by all users and saved to `/mnt/flash/eosview/settings.json`.
  - Browsers stop polling while the tab is hidden. The Refresh button forces a full refresh and is disabled for 5 seconds after use (the server also rate-limits forced refreshes).
  - CPU / memory come from `/proc`, not from eAPI.
- **Login and changes:** made with the user's own username and password through eAPI on localhost (HTTPS 443 or HTTP 80, never the unauthenticated 8080), so the switch AAA (local / TACACS+ / RADIUS) authorizes every change and accounts it under the real user name.
- **Security:** HTTPS, HttpOnly/SameSite session cookie, CSRF protection, login rate limiting, and the server only generates a fixed allow-list of interface commands (interface names, VLANs and descriptions are validated).

## Repository layout
- `src/server.py` – the server
- `src/index.html` – the web UI
- `build.py` – merges both into one file: `python3 build.py` produces `dist/eosview.py` (the file installed on the switch)
- `examples/templates.json` – example external template
- `docs/` – screenshots

The Global Config page has a **settings menu** on the left: the cards are grouped (General, Monitoring and logs, Switching, Routing, Security), each name shows a short state (for example "2 servers", "Synced", "1 down") with a dot (green = fine, orange = needs a look, gray = not set), and a click shows only that card. A search box filters the menu (it also knows other words, such as "lag" for port-channels or "time" for NTP); Enter opens the first match. `/system#ntp` (or any card name) opens a card directly. On a narrow screen the menu becomes a drop-down. In the NTP card, hovering the state of a server explains why it is not used (no answer, DNS-only address such as 8.8.8.8, not enough answers yet, the clock too far off, server not synchronised itself).

**Find MAC / IP** (Interface Config page) shows matches while you type, from the third character: up to 8 rows with MAC, IP, VLAN and port, the typed part highlighted. Click a row (or use the arrow keys and Enter) to select its port; Enter without a chosen row opens the full result table. The browser waits for a pause in typing and the server answers from its MAC/ARP cache, so typing costs at most one table read per 5 seconds on the switch. An IP prefix such as `10.1.1.1` also lists 10.1.1.10-19, with the exact address first.

A support bundle being created can be **cancelled** (Cancel in the progress banner, privilege 15). EOSView never kills EOS processes, so the switch finishes the bundle it started (2-5 minutes); EOSView then deletes it from flash right away instead of keeping it. A real stop half-way is not offered: it would mean killing EOS internals and could leave partial files.

## SWAG links between members

On a Switch Aggregation Group the front panel draws the links between the members:
purple = backplane link that works, red dashed = backplane problem (a port configured as
backplane with no SWAG neighbor, a port down, or a cable to the wrong member), a link between
two members that is not a backplane link (LLDP neighbor is this same switch, e.g. a ring) is
drawn like any other member link: a normal SWAG layout, the switch handles the loop. "Hide links" / "Show links" next to it toggles the lines (remembered in the browser). "SWAG links" above the
panel opens the details: every link, member roles, `show swag reachability`, and a warning when
one member is a single point of failure (a line instead of a ring).
Sources (read once a minute, read-only): `show lldp neighbors detail` (lldpSwagMemberDetail),
`show swag reachability`, `show swag summary`, `show swag onboarding configuration`
(only the local member; the root password hash in it is dropped on the server).

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Yonatan Porat.
