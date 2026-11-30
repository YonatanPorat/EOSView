#!/usr/bin/env python3
"""
EOSView - lightweight web GUI for Arista EOS campus switches (710 / 720XP / 720DP / 720DT / 750 series).
Copyright (c) 2026 Yonatan Porat. MIT License (see LICENSE in the repository).

Formerly named PortGUI. The text "PortGUI for Arista EOS" stays in this file on purpose:
PortGUI versions up to 0.17.52 look for it when they are updated from the GUI.
Switches installed under the old name (daemon portgui, /mnt/flash/portgui.py,
/mnt/flash/portgui/) keep working; see LEGACY_NAME.

Runs ON the switch. Reads interface state through eAPI and serves a web page
with a generated front-panel image, port status and basic port configuration
(shutdown, description, switchport mode, access/trunk VLANs).

Python 3.6+ standard library only.

Usage on the switch (see README):
    python3 /mnt/flash/eosview.py --port 8443
Demo on any PC (no switch needed):
    python3 eosview.py --demo --demo-model 720XP-48ZC2 --port 8443 --no-tls
"""

import argparse
import base64
import collections
import copy
import hashlib
import gc
import gzip
import hmac
import http.client
import ipaddress
import json
import math
import os
import random
import re
import secrets
import shutil
import socket
import struct
import ssl
import subprocess
import sys
import threading
import zipfile
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.18.11"

# --------------------------------------------------------------------------
# eAPI transport
# --------------------------------------------------------------------------


class EapiError(Exception):
    def __init__(self, msg, data=None):
        Exception.__init__(self, msg)
        self.data = data or []


class AuthUnavailable(EapiError):
    """No local eAPI endpoint checks passwords: nobody can sign in (a switch config issue,
    not a wrong password, so it does not count as a failed login)."""


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=15):
        http.client.HTTPConnection.__init__(self, "localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


EAPI_MAX_BYTES = 16 << 20      # never hold more than this from one eAPI answer
MAC_MAX_BYTES = 8 << 20        # MAC + ARP tables: about 40,000 entries; larger tables are refused
MAC_SEND_MAX = 5000            # rows sent to the browser for the full MAC table


def _eapi_call(conn, cmds, fmt="json", auth=None, max_bytes=EAPI_MAX_BYTES):
    body = json.dumps({
        "jsonrpc": "2.0",
        "method": "runCmds",
        "params": {"version": 1, "cmds": cmds, "format": fmt},
        "id": "eosview-%d" % random.randint(1, 1 << 30),
    })
    headers = {"Content-Type": "application/json"}
    if auth:
        token = base64.b64encode(("%s:%s" % auth).encode()).decode()
        headers["Authorization"] = "Basic " + token
    try:
        conn.request("POST", "/command-api", body, headers)
        resp = conn.getresponse()
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise EapiError("eAPI response larger than %d MB, not processed" % (max_bytes >> 20))
    except (OSError, http.client.HTTPException) as e:
        raise EapiError("eAPI connection failed: %s" % e)
    finally:
        conn.close()
    if resp.getheader("X-EOSView") or resp.getheader("X-PortGUI"):
        # this port is EOSView itself (e.g. EOSView was started on 443 in the same VRF),
        # not eAPI: its 401 must never be taken as "eAPI checks passwords"
        raise EapiError("this endpoint is EOSView itself, not eAPI")
    if resp.status == 401:
        raise EapiError("authentication failed")
    if resp.status != 200:
        raise EapiError("eAPI HTTP %d" % resp.status)
    try:
        doc = json.loads(data)
    except ValueError:
        raise EapiError("invalid eAPI response")
    if "error" in doc:
        err = doc["error"]
        msg = err.get("message", "error")
        # Pull the per-command error text if present
        for item in (err.get("data") or []):
            if isinstance(item, dict) and item.get("errors"):
                msg = "; ".join(item["errors"])
        raise EapiError(msg, err.get("data"))
    return doc["result"]


def eapi_vrfs(api_text):
    """VRFs listed by 'show management api http-commands' (text), e.g. 'VRFs: MGMT, campus-dmz'."""
    m = re.search(r"^\s*VRFs?:\s*(.+)$", api_text or "", re.M)
    if not m:
        return []
    return [v.strip() for v in re.split(r"[,\s]+", m.group(1)) if v.strip() and v.strip().lower() != "none"]


def eapi_ports(api_text):
    """(https_port, http_port) from 'show management api http-commands' (text), e.g.
    'HTTPS server: running, set to use port 8444'. None when that server is not shown.
    Lets EOSView find eAPI after the administrator moved it off 443 (protocol https port N)."""
    def port(kind):
        m = re.search(r"^\s*%s server:[^\n]*?port (\d+)" % kind, api_text or "", re.M)
        return int(m.group(1)) if m else None
    return port("HTTPS"), port("HTTP")


def eapi_fix(api_text, unix_ok=True, port_suffix="", gui_port=None, gui_vrf="default"):
    """Why sign-in cannot work and the exact config block that fixes it, read from
    'show management api http-commands' (text). Only ever shown to the administrator:
    EOSView never applies it. gui_port / gui_vrf: where EOSView itself listens, to catch
    EOSView holding the port eAPI needs (e.g. both on 443). Returns (reasons, config_lines)."""
    t = api_text or ""
    hp, p = eapi_ports(t)
    vrfs = eapi_vrfs(t)
    if gui_port and (not vrfs or gui_vrf in vrfs):
        for kind, port in (("HTTPS", hp), ("HTTP", p)):
            m = re.search(r"^\s*%s server:\s*(\S+)" % kind, t, re.M)
            if port == gui_port and m and m.group(1).rstrip(",").lower() != "shutdown":
                # EOSView took the port first, so the eAPI server cannot open it and stays
                # 'starting'. EOSView finds eAPI on its new port by itself (eapi_ports).
                new = 8444 if gui_port != 8444 else 8445
                return (["EOSView itself listens on TCP %d, the port eAPI %s is set to use, so the eAPI "
                         "server cannot start ('%s server: %s'). Keep EOSView on %d and move eAPI %s to "
                         "another port; EOSView finds it there by itself. Outside access to eAPI on %d "
                         "(scripts, CloudVision) then has to use the new port"
                         % (gui_port, kind, kind, m.group(1).rstrip(","), gui_port, kind, gui_port)],
                        ["management api http-commands",
                         "   protocol %s port %d" % (kind.lower(), new)])

    def state(label):
        m = re.search(r"^\s*%s:\s*(\S+)" % label, t, re.M)
        return m.group(1).rstrip(",").lower() if m else ""

    enabled = state("Enabled")
    https, http = state("HTTPS server"), state("HTTP server")
    vrfs_line = re.search(r"^\s*VRFs?:", t, re.M)
    reasons, sub = [], []
    if not unix_ok:
        reasons.append("the eAPI unix socket is off")
        sub.append("   protocol unix-socket")
    if enabled == "no":
        reasons.append("eAPI is shut down")
        sub.append("   no shutdown")
    if t and https in ("", "shutdown") and http in ("", "shutdown"):
        reasons.append("neither the eAPI HTTPS nor the HTTP server is enabled")
        sub.append("   protocol https" + port_suffix)
    if vrfs_line and not eapi_vrfs(t):
        # seen on EOS 4.3x: 'Enabled: Yes', 'HTTPS server: starting', 'VRFs: None'. The
        # server never starts because it is not enabled in any VRF.
        reasons.append("eAPI is not enabled in any VRF, so its HTTPS server never starts "
                       "(show management api http-commands: 'VRFs: None')")
        sub += ["   vrf default", "      no shutdown"]
    if not sub:
        # enabled in some VRF but nothing on localhost checks passwords (or the state
        # could not be read): the general fix
        reasons.append("no local eAPI HTTPS/HTTP server answers and checks passwords")
        sub = ["   protocol https" + port_suffix, "   no shutdown", "   vrf default", "      no shutdown"]
    return reasons, ["management api http-commands"] + sub


def in_netns(netns, fn, *a, **k):
    """Run fn inside another network namespace in this thread only, then switch back."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    CLONE_NEWNET = 0x40000000
    tid = threading.get_native_id() if hasattr(threading, "get_native_id") else os.getpid()
    with open("/proc/self/task/%d/ns/net" % tid) as orig, open("/var/run/netns/" + netns) as target:
        if libc.setns(target.fileno(), CLONE_NEWNET) != 0:
            raise OSError(ctypes.get_errno(), "setns %s failed (needs root)" % netns)
        try:
            return fn(*a, **k)
        finally:
            if libc.setns(orig.fileno(), CLONE_NEWNET) != 0:   # never keep running in the wrong VRF
                sys.stderr.write("eosview: cannot return from network namespace %s, exiting\n" % netns)
                os._exit(4)


class EapiBackend:
    """Reads with the local unix socket, writes with the user's credentials
    through the localhost HTTP(S) endpoint so EOS AAA authorizes and accounts
    every change under the real user name."""

    # 'protocol http localhost' (127.0.0.1:8080) does NOT authenticate: any user name and
    # password is accepted with privilege 15. Only the regular HTTPS / HTTP servers check
    # credentials against AAA, so those are tried first and 8080 only ever fails the probe.
    AUTO_URLS = ("https://127.0.0.1:443", "http://127.0.0.1:80")

    def __init__(self, socket_path, user_url="auto"):
        self.socket_path = socket_path
        self.auto = user_url == "auto"
        self.candidates = list(self.AUTO_URLS) if self.auto else [user_url]
        self._use(self.candidates[0])
        self._auth_checked = 0
        self.gui_port, self.gui_vrf = None, "default"    # where EOSView listens (set by main)

    def endpoints(self, api_text=None):
        """Candidate endpoints. eAPI can be enabled only in other VRFs ('vrf X' under
        management api http-commands); then its localhost exists only inside that VRF,
        written here as https://127.0.0.1:443#vrf=X."""
        if not self.auto:
            return list(self.candidates)
        if api_text is None:
            try:
                api_text = self._read(["show management api http-commands"], "text")[0].get("output", "")
            except EapiError:
                api_text = ""
        vrfs = eapi_vrfs(api_text)
        hp, p = eapi_ports(api_text)
        urls = list(self.AUTO_URLS)
        if hp and hp != 443:        # eAPI HTTPS moved to another port (e.g. EOSView runs on 443)
            urls.insert(0, "https://127.0.0.1:%d" % hp)
        if p and p != 80:
            urls.append("http://127.0.0.1:%d" % p)
        out = []
        for v in ["default"] + [v for v in vrfs if v != "default"]:
            if v != "default" and not os.path.exists("/var/run/netns/ns-" + v):
                continue
            out += [u + ("" if v == "default" else "#vrf=" + v) for u in urls]
        self.candidates = out
        return out

    def _use(self, url):
        u = urllib.parse.urlparse(url)
        frag = dict(p.split("=", 1) for p in u.fragment.split("&") if "=" in p)
        self.user_netns = "ns-" + frag["vrf"] if frag.get("vrf") else None
        self.user_url = url
        self.user_scheme = u.scheme
        self.user_host = u.hostname or "127.0.0.1"
        self.user_port = u.port or (443 if u.scheme == "https" else 80)

    # -- low level ---------------------------------------------------------
    def _read(self, cmds, fmt="json", max_bytes=EAPI_MAX_BYTES):
        if os.path.exists(self.socket_path):
            return _eapi_call(UnixHTTPConnection(self.socket_path), cmds, fmt, max_bytes=max_bytes)
        raise EapiError("eAPI unix socket %s not found "
                        "(configure 'protocol unix-socket')" % self.socket_path)

    def _user_conn(self, timeout=20):
        if self.user_scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # localhost, self-signed
            c = http.client.HTTPSConnection(self.user_host, self.user_port, timeout=timeout, context=ctx)
        else:
            c = http.client.HTTPConnection(self.user_host, self.user_port, timeout=timeout)
        if self.user_netns:   # open the TCP connection inside the eAPI VRF
            ns = self.user_netns
            c._create_connection = lambda *a, **k: in_netns(ns, socket.create_connection, *a, **k)
        return c

    def _as_user(self, user, password, cmds, fmt="json", timeout=20):
        try:
            return _eapi_call(self._user_conn(timeout), cmds, fmt, auth=(user, password))
        except EapiError as e:
            m = re.search(r"Authorization denied for command '([^']*)'", str(e))
            if m:
                raise EapiError("The switch does not allow user '%s' to run '%s' (command authorization "
                                "by role). To make changes the user needs the network-admin role: "
                                "'username %s role network-admin' (applied by the switch administrator), "
                                "or sign in with another account." % (user, m.group(1), user))
            raise

    # -- API ---------------------------------------------------------------
    def probe(self, url):
        """'enforced' / 'open' (accepts any credentials) / 'down' for one endpoint."""
        saved = self.user_url
        self._use(url)
        try:
            self._as_user("eosview-probe-" + secrets.token_hex(4), secrets.token_urlsafe(24),
                          ["show privilege"])
            return "open"
        except EapiError as e:
            return "enforced" if "authentication failed" in str(e) else "down"
        finally:
            self._use(saved)

    def auth_enforced(self, api_text=None):
        """Fail closed: pick the first local eAPI endpoint that rejects a random user and
        password. Never sign anyone in through an endpoint that accepts anything."""
        if time.time() - self._auth_checked < 300:
            return True
        for url in self.endpoints(api_text):
            if self.probe(url) == "enforced":
                self._use(url)
                self._auth_checked = time.time()
                return True
        return False

    def auth_status(self):
        """For the sign-in page (before sign-in) and the start-up log: can anyone sign in?
        When not, why and the config block that fixes it. Callers cache the result."""
        if time.time() - self._auth_checked < 300:
            return {"ok": True}
        try:
            api = self._read(["show management api http-commands"], "text")[0].get("output", "")
        except EapiError:
            api = ""
        if self.auth_enforced(api):
            return {"ok": True}
        reasons, lines = eapi_fix(api, unix_ok=bool(api) or os.path.exists(self.socket_path),
                                  gui_port=self.gui_port, gui_vrf=self.gui_vrf)
        return {"ok": False, "reasons": reasons, "config": lines}

    def login(self, user, password):
        if not self.auth_enforced():
            sys.stderr.write("eosview: login refused, no authenticating eAPI endpoint on localhost\n")
            raise AuthUnavailable("sign-in unavailable: no local eAPI endpoint that checks passwords. "
                                  "The sign-in page shows the configuration the switch administrator "
                                  "needs to apply; 'eosview.py check' on the switch gives details.")
        res = self._as_user(user, password, ["show privilege"])
        return {"user": user, "privilege": res[0].get("privilegeLevel", 1)}

    def configure(self, user, password, cmds):
        self._as_user(user, password, ["enable", "configure"] + cmds + ["end"])

    def save(self, user, password):
        self._as_user(user, password, ["enable", "copy running-config startup-config"])

    def clear_counters(self, user, password, ifname):
        self._as_user(user, password, ["enable", "clear counters " + ifname])

    SWAG_CMDS = (("swlldp", "show lldp neighbors detail"), ("swreach", "show swag reachability"),
                 ("swsum", "show swag summary"), ("swonb", "show swag onboarding configuration"))

    def swag_read(self):
        """SWAG topology sources (read-only, each optional); only the small parts are kept."""
        r = self._optional(self.SWAG_CMDS)
        return {"lldp": {"lldpSwagMemberDetail": (r.get("swlldp") or {}).get("lldpSwagMemberDetail") or {}},
                "reach": r.get("swreach") or {}, "summary": _strip_secrets(r.get("swsum") or {}),
                "onboard": _strip_secrets(r.get("swonb") or {})}

    def mss_clear(self, user, password):
        # resets the hit counters of all traffic policies (exec command, no config change)
        self._as_user(user, password, ["enable", "clear traffic-policy counters"])

    def mgmt_ip_change(self, user, password, ip, session, minutes):
        self._session_cmds(user, password, session, [
            "enable", "configure session " + session, "interface Management1",
            "ip address " + ip, "exit", "commit timer 00:%02d:00" % minutes])

    def mgmt_confirm(self, user, password, session):
        self._as_user(user, password, ["enable", "configure session %s commit" % session])

    def boot_image(self):
        img = self._read(["show boot-config"])[0].get("softwareImage", "")
        return img.split(":", 1)[-1].lstrip("/")

    def set_boot(self, user, password, name):
        """'boot system' makes EOS check the whole image before it accepts it. On a small
        CPU with a 1.6 GB image this takes longer than a normal eAPI call, so wait up to
        SET_BOOT_TIMEOUT and, if the call still times out, ask boot-config what happened."""
        try:
            self._as_user(user, password, ["enable", "configure", "boot system flash:" + name, "end"],
                          timeout=SET_BOOT_TIMEOUT)
        except EapiError as e:
            if "timed out" not in str(e):
                raise
            for _ in range(6):             # EOS may still be finishing: look a few more times
                try:
                    if self.boot_image() == name:
                        return
                except EapiError:
                    pass
                time.sleep(5)
            raise EapiError("the switch did not confirm the new boot image within %d minutes "
                            "(it checks the whole image first). Open Upgrade EOS again in a minute: "
                            "if the boot image is still the old one, press Set as boot again"
                            % (SET_BOOT_TIMEOUT // 60))

    def delete_image(self, user, password, name):
        self._as_user(user, password, ["enable", "delete flash:" + name])

    def mac_arp(self, ifname=None):
        # Never stored on disk; held only in the 5 s cache. A per-port request asks EOS for that port only.
        cmd = "show mac address-table" + (" interface " + ifname if ifname else "")
        try:
            res = self._read([cmd, "show ip arp"], max_bytes=MAC_MAX_BYTES)
        except EapiError as e:
            if "larger than" in str(e):
                raise EapiError("the MAC/ARP table is too large to load safely on the switch; "
                                "use Find MAC/IP or the per-port MAC list instead")
            raise
        macs = [{"mac": e.get("macAddress", ""), "vlan": e.get("vlanId"), "port": e.get("interface", ""),
                 "type": e.get("entryType", "")}
                for e in (res[0].get("unicastTable") or {}).get("tableEntries", [])]
        arp = [{"ip": e.get("address", ""), "mac": e.get("hwAddress", ""),
                "intf": e.get("interface", "")} for e in res[1].get("ipV4Neighbors", [])]
        return macs, arp

    def arp_vrf(self, vrf):
        """ARP table of one VRF ('default', a VRF name) or of every VRF ('all'), each row with its VRF.
        Older EOS may answer 'vrf all' with one table only: both JSON shapes are read."""
        cmd = "show ip arp" + ("" if vrf == "default" else " vrf " + vrf)
        try:
            res = self._read([cmd], max_bytes=MAC_MAX_BYTES)[0]
        except EapiError as e:
            if "larger than" in str(e):
                raise EapiError("the ARP table is too large to load safely on the switch; choose one VRF")
            raise
        tables = res.get("vrfs") if isinstance(res.get("vrfs"), dict) else {vrf: res}
        out = []
        for name, t in sorted(tables.items()):
            for e in (t or {}).get("ipV4Neighbors", []) or []:
                out.append({"ip": e.get("address", ""), "mac": e.get("hwAddress", ""),
                            "intf": e.get("interface", ""), "vrf": name})
        return out

    def config_diff(self):
        """Unsaved changes: running-config compared with startup-config (unified diff)."""
        out = self._read(["show running-config diffs"], "text")[0].get("output", "")
        return out[:256 * 1024]

    def logs(self, lines):
        for cmd in ("show logging %d" % lines, "show logging"):
            try:
                return self._read([cmd], "text")[0].get("output", "")
            except EapiError:
                continue
        return ""

    # Cable diagnostics differ per platform / EOS release: try the known forms in order.
    CABLE_CMDS = ("show interfaces {0} phy diag cable", "show interfaces {0} cable-diagnostics")

    def cable_test(self, user, password, ifname):
        last = None
        for c in self.CABLE_CMDS:
            try:
                out = self._as_user(user, password, ["enable", c.format(ifname)], "text")
                return {"command": c.format(ifname), "output": out[-1].get("output", "")}
            except EapiError as e:
                last = e
        raise EapiError("cable test is not supported on this switch / EOS release (%s)" % last)

    def cleanup_sessions(self, user, password, keep=()):
        """Abort configuration sessions EOSView left pending (a command list that failed half
        way stops before 'abort'/'commit'). EOS allows only a few pending sessions, after
        which every 'configure session' fails. Only sessions named eosview-* (or portgui-*, the
        name before the rename) are touched,
        never the customer's own, and never one waiting for Confirm (keep)."""
        try:
            sess = (self._read(["show configuration sessions"])[0] or {}).get("sessions") or {}
        except (EapiError, IndexError, AttributeError):
            return 0
        n = 0
        for name, d in sess.items():
            if not name.startswith(("eosview-", "portgui-")) or name in keep:
                continue
            if str((d or {}).get("state", "")).lower() != "pending":
                continue
            try:
                self._abort_session(user, password, name)
                n += 1
            except EapiError:
                pass
        if n:
            sys.stderr.write("eosview: aborted %d stale EOSView configuration session(s)\n" % n)
        return n

    def _abort_session(self, user, password, session):
        """Drop a configuration session. The exec form 'configure session NAME abort' is used:
        on a real switch (lab SWAG, 4.36.2F) an 'abort' at the end of an eAPI command list left
        the session pending."""
        try:
            self._as_user(user, password, ["enable", "configure session %s abort" % session])
        except EapiError:      # releases without the exec form: enter the session and abort
            self._as_user(user, password, ["enable", "configure session " + session, "abort"])

    def _session_cmds(self, user, password, session, cmds, fmt="json"):
        """Run a configuration-session command list; if it fails half way, abort the session
        so it does not stay pending on the switch."""
        try:
            return self._as_user(user, password, cmds, fmt)
        except EapiError:
            try:
                self._abort_session(user, password, session)
            except EapiError:
                pass
            raise

    def mss_preview(self, user, password, cmds, text="", keep=()):
        """Diff of the change, computed by EOS in a throw-away configuration session."""
        self.cleanup_sessions(user, password, keep)
        session = "eosview-mss-preview-%d" % int(time.time() * 1000)
        res = self._session_cmds(user, password, session, ["enable", "configure session " + session] + cmds +
                                 ["show session-config diffs", "end"], "text")
        try:
            self._abort_session(user, password, session)
        except EapiError:
            pass
        return (res[-2] or {}).get("output", "")

    def mss_apply(self, user, password, cmds, session, minutes, text="", keep=()):
        # minutes == 0: plain commit, no rollback timer (the user chose it explicitly)
        self.cleanup_sessions(user, password, keep)
        # "No rollback" is done as a short commit timer confirmed at once: a plain 'commit' at the
        # end of an eAPI command list left the session pending on a real switch (0.14.0).
        res = self._session_cmds(user, password, session, ["enable", "configure session " + session] + cmds +
                                 ["commit timer 00:%02d:00" % (minutes or 2)])
        # A plain 'commit' whose status check fails is reverted by EOS but may come back as a
        # success with only a message (seen on lab SWAG, 4.36.2F): look at the messages and at the
        # session state, and report the failure instead of claiming success.
        last = (res or [{}])[-1] or {}
        msgs = []
        for k in ("errors", "warnings", "messages"):
            v = last.get(k) if isinstance(last, dict) else None
            msgs += [str(x) for x in v] if isinstance(v, list) else ([str(v)] if v else [])
        bad = [m for m in msgs if re.search(r"fail|revert|not supported|error", m, re.I)]
        state = ""
        try:
            state = str((((self._read(["show configuration sessions"])[0] or {}).get("sessions") or {})
                         .get(session) or {}).get("state", ""))
        except (EapiError, IndexError, AttributeError):
            pass
        if bad or state.lower() == "pending":
            try:
                self._abort_session(user, password, session)
            except EapiError:
                pass
            raise EapiError("; ".join(bad) or "the switch did not commit the change (session %s is still "
                            "pending%s); nothing was applied" % (session, (": " + "; ".join(msgs)) if msgs else ""))
        if not minutes:
            self.mss_confirm(user, password, session)

    def mss_confirm(self, user, password, session):
        self._as_user(user, password, ["enable", "configure session %s commit" % session])

    def vrf_names(self):
        """VRF names for the MSS 'apply to VRF' form (optional: [] when unavailable)."""
        try:
            return sorted((self._read(["show vrf"])[0].get("vrfs") or {}).keys())
        except (EapiError, AttributeError, IndexError):
            return []

    def support_bundle(self, user, password, case):
        """'send support-bundle flash: [case-number N]' as the signed-in user (it can take
        several minutes). Returns the command output."""
        res = self._as_user(user, password, ["enable", "send support-bundle flash:" +
                                             (" case-number %s" % case if case else "")], "text", timeout=1200)
        return (res[-1] or {}).get("output", "") if res else ""

    def support_upload(self, user, password, name, url, vrf):
        """'copy flash:BUNDLE URL' from the switch (in the given VRF), e.g. to the upload server
        TAC gave for the case. The switch itself must reach the server."""
        cmds = ["enable"] + (["cli vrf " + vrf] if vrf and vrf != "default" else []) + \
               ["copy flash:%s %s" % (name, url)]
        res = self._as_user(user, password, cmds, "text", timeout=1800)
        return (res[-1] or {}).get("output", "") if res else ""

    def mlag_status(self):
        return self._read(["show mlag"])[0]

    def ntp_status(self):
        """Clock sync state: the first line of 'show ntp status' (text, stable across releases)
        and one row per server from 'show ntp associations' (JSON; skipped when unreadable)."""
        out = {"line": "", "peers": []}
        try:
            t = self._read(["show ntp status"], "text")[0].get("output", "")
            out["line"] = next((l.strip() for l in t.splitlines() if l.strip()), "")
        except (EapiError, IndexError, AttributeError):
            pass
        try:
            r = self._read(["show ntp associations"])[0]
            for host, v in ((r or {}).get("peers") or {}).items():
                if not isinstance(v, dict):
                    continue
                reach = v.get("reachabilityHistory")
                out["peers"].append({
                    "host": host, "ip": v.get("peerIpAddr") or v.get("peerIp") or "",
                    "condition": v.get("condition") or "", "stratum": v.get("stratumLevel"),
                    "refid": v.get("refid") or "",
                    "offset": v.get("offset"), "delay": v.get("delay"),
                    "reach": (sum(1 for x in reach if x) if isinstance(reach, list) else None),
                    "reachOf": len(reach) if isinstance(reach, list) else None})
        except (EapiError, IndexError, AttributeError, TypeError):
            pass
        return out

    def pc_status(self):
        """'show port-channel' -> {Port-ChannelN: {"active": [...], "inactive": {port: reason}}}."""
        r = self._read(["show port-channel"])[0]
        out = {}
        for name, v in ((r or {}).get("portChannels") or {}).items():
            if not isinstance(v, dict):
                continue
            ina = {}
            for port, x in (v.get("inactivePorts") or {}).items():
                why = ""
                if isinstance(x, dict):
                    why = next((str(y) for k, y in x.items() if "reason" in k.lower() and y), "")
                ina[port] = why or "inactive"
            out[name] = {"active": sorted((v.get("activePorts") or {}).keys()), "inactive": ina}
        return out

    def show_text(self, cmd):
        """One whitelisted show command as text (802.1X status views)."""
        return self._read([cmd], "text", max_bytes=4 << 20)[0].get("output", "")

    def login_banner(self):
        try:
            r = self._read(["show banner login"])[0]
            if isinstance(r, dict) and "loginBanner" in r:
                return r.get("loginBanner") or ""
        except (EapiError, IndexError):
            pass
        out = self._read(["show running-config section banner"], "text")[0].get("output", "")
        return parse_sys(out)["banner"]

    def sys_read(self):
        return self._read(["show running-config"], "text", max_bytes=MSS_MAX_BYTES)[0].get("output", "")

    def sys_preview(self, user, password, cmds, new_text, keep=()):
        return self.mss_preview(user, password, cmds, "", keep)

    def sys_apply(self, user, password, cmds, session, minutes, new_text, keep=()):
        return self.mss_apply(user, password, cmds, session, minutes, "", keep)

    def sys_confirm(self, user, password, session):
        return self.mss_confirm(user, password, session)

    def mss_errors(self):
        try:
            return tp_errors(self._read(["show traffic-policy interface errors"], max_bytes=MSS_MAX_BYTES)[0])
        except EapiError:
            return []

    def mss_fieldsets_live(self):
        try:
            return tp_fieldset_entries(self._read(["show traffic-policy field-set ipv4 prefix"],
                                                  max_bytes=MSS_MAX_BYTES)[0])
        except EapiError:
            return {}

    def mss_overrides(self):
        out = self._read(["show running-config section traffic-policy input"], "text",
                         max_bytes=MSS_MAX_BYTES)[0].get("output", "")
        return parse_overrides(out)

    def ip_routing(self):
        """VRFs with IPv4 routing on ('ip routing [...] [vrf X]' in the running config)."""
        out = self._read(["show running-config section ip routing"], "text")[0].get("output", "")
        return sorted(k for k, v in parse_sys(out)["vrfs"].items() if v["ipv4"])

    def mss_read(self):
        """(running-config text of traffic-policies, 'show traffic-policy interface' JSON or None)."""
        text = self._read(["show running-config section traffic-policies"], "text",
                          max_bytes=MSS_MAX_BYTES)[0].get("output", "")
        st = None
        # 'detail' carries the per-rule counters and the redirect next-hop state (EOS 4.37);
        # older releases may not know it, then the plain form
        for cmd in ("show traffic-policy interface detail", "show traffic-policy interface"):
            try:
                st = self._read([cmd], max_bytes=MSS_MAX_BYTES)[0]
                break
            except EapiError:
                continue
        return text, st

    def ssu_check(self):
        """Read-only SSU readiness: the text of 'show reload fast-boot' (None = not supported)."""
        try:
            return self._read(["show reload fast-boot"], "text")[0].get("output", "")
        except EapiError:
            return None

    def agents(self):
        """EOS agent names (show agent uptime); [] when unreadable."""
        try:
            r = self._read(["show agent uptime"])[0]
            return sorted((r.get("agents") or {}).keys())
        except (EapiError, IndexError, AttributeError, TypeError):
            return []

    def agent_restart(self, user, password, name):
        """'agent <name> terminate' as the user (AAA + accounting); ProcMgr starts it again.
        Exec mode first, configure mode when the release only accepts it there."""
        try:
            self._as_user(user, password, ["enable", "agent %s terminate" % name], "text")
        except EapiError as e:
            if "invalid input" not in str(e).lower() and "incomplete" not in str(e).lower():
                raise
            self._as_user(user, password, ["enable", "configure", "agent %s terminate" % name, "end"], "text")

    def reload(self, user, password, ssu=False):
        try:
            res = self._as_user(user, password, ["enable", "reload fast-boot now" if ssu else "reload now"], "text")
            # EOS reports some refusals (e.g. "% AsuPatch failed ...") as plain output, not as an error
            out = (res[-1] or {}).get("output", "") if res else ""
            bad = [l.strip() for l in out.splitlines() if l.strip().startswith("%")]
            if bad:
                raise EapiError("the switch refused the reload: " + " ".join(bad))
        except EapiError as e:
            if "connection" not in str(e).lower():   # the switch going down mid-call is success
                raise

    def port_config(self, ifname):
        res = self._read(["show running-config interfaces " + ifname], "text")
        return res[0].get("output", "")

    def run_cli(self, user, password, lines, config, enable=True):
        # below privilege 15 no "enable": it would lift the user to 15 without an enable secret
        prefix = ["enable", "configure"] if config else (["enable"] if enable else [])
        cmds = prefix + lines + (["end"] if config else [])
        try:
            res = self._as_user(user, password, cmds, "text")
            err = None
        except EapiError as e:
            res, err = e.data, str(e)
        out = []
        for i, (cmd, r) in enumerate(zip(cmds, res or [])):
            if i < len(prefix) or (config and i == len(cmds) - 1):
                continue
            if isinstance(r, dict):
                text = r.get("output", "")
                if r.get("errors"):
                    text += "\n".join("% " + x for x in r["errors"])
                out.append({"cmd": cmd, "output": text})
        return {"results": out, "error": err}

    def health(self):
        if not hasattr(self, "_stats"):
            self._stats = HostStats()
        return self._stats.sample()

    # Polling is split in two tiers to keep the load on the switch low:
    #  fast: link state + error counters (the only things that change on their own)
    #  slow: everything else (model, inventory, VLANs, switchport, LLDP, optics, PoE),
    #        refreshed every SLOW_INTERVAL seconds, on manual refresh, or after a change.
    FAST_CMDS = (("status", "show interfaces status"),
                 ("errors", "show interfaces counters errors"))
    SLOW_CMDS = (("version", "show version"), ("hostname", "show hostname"),
                 ("inventory", "show inventory"), ("switchport", "show interfaces switchport"),
                 ("lldp", "show lldp neighbors"), ("vlan", "show vlan"))
    OPTIONAL_CMDS = (("xcvr", "show interfaces transceiver"), ("poe", "show poe"),
                     ("dot1xsum", "show dot1x all"), ("dot1xhosts", "show dot1x hosts"),
                     ("mgmtip", "show ip interface Management1"),
                     ("power", "show environment power"),
                     ("cooling", "show system environment cooling|show environment cooling"))
    _slow = None

    OPT_RETRY = 600          # an optional command that failed is tried again after this long

    def _optional(self, keys):
        """Optional commands in as few eAPI calls as possible: the ones that worked before go
        in one call; a command this switch does not have is remembered and only tried again
        every OPT_RETRY seconds (not on every poll). Returns {key: result or {}}."""
        ok = self.__dict__.setdefault("_opt_ok", {})        # key -> the alternative that works
        bad = self.__dict__.setdefault("_opt_bad", {})      # key -> time of the last failure
        out = {k: {} for k, _ in keys}
        known = [(k, ok[k]) for k, _ in keys if k in ok]
        if known:
            try:
                out.update(zip([k for k, _ in known], self._read([c for _, c in known])))
            except EapiError:
                for k, _ in known:                          # one of them stopped working:
                    ok.pop(k, None)                         # find out which, one by one
        now = time.time()
        for key, cmds in keys:
            if key in ok or now - bad.get(key, 0) < self.OPT_RETRY:
                continue
            for cmd in cmds.split("|"):                     # alternatives, first one that works
                try:
                    out[key] = self._read([cmd])[0]
                    ok[key] = cmd
                    bad.pop(key, None)
                    break
                except EapiError:
                    bad[key] = now
        return out

    def snapshot(self, full=False):
        raw = {}
        if full or self._slow is None:
            res = self._read([c for _, c in self.SLOW_CMDS])
            slow = dict(zip([k for k, _ in self.SLOW_CMDS], res))
            slow.update(self._optional(self.OPTIONAL_CMDS))  # not every model / release has these
            try:   # text diff; empty = running-config is saved
                out = self._read(["show running-config diffs"], fmt="text")[0].get("output", "")
                slow["unsaved"] = bool(out.strip())
            except EapiError:
                slow["unsaved"] = None
            self._slow = slow
        raw.update(self._slow)
        # fast tier in one call; load-interval rates (computed by EOS) ride along when the
        # switch has the command
        fast = [c for _, c in self.FAST_CMDS]
        rates_ok = self.__dict__.setdefault("_opt_ok", {}).get("rates")
        res = None
        if rates_ok:
            try:
                res = self._read(fast + [rates_ok])
                raw["rates"] = res[-1]
            except EapiError:
                self._opt_ok.pop("rates", None)
                res = None
        if res is None:
            res = self._read(fast)
            raw["rates"] = self._optional((("rates", "show interfaces counters rates"),))["rates"]
        raw.update(zip([k for k, _ in self.FAST_CMDS], res))
        return normalize(raw)


# --------------------------------------------------------------------------
# Per-interface settings parsed from `show running-config interfaces X`
# --------------------------------------------------------------------------

STORM_TYPES = ("broadcast", "multicast", "unknown-unicast", "all")
_STORM_RE = re.compile(r"^storm-control (broadcast|multicast|unknown-unicast|all) level ([0-9.]+)$")
POE_SHUTDOWN = ("maintain", "power-off")
DOT1X_CONTROL = ("auto", "force-authorized", "force-unauthorized")
DOT1X_HOSTMODES = ("single-host", "multi-host", "multi-host authenticated")
# More per-port 802.1X / MAB options: (key, command, kind, (min, max) or None).
# kind "bool": the command on / 'no' command; "num": command N [seconds]; "opt": special values.
DOT1X_PORT_OPTS = (
    ("d1xMabCommon", "dot1x mac based authentication host-mode common", "bool", None),
    ("d1xMabAlways", "dot1x mac based authentication always", "bool", None),
    ("d1xMabDelay", "mac based authentication delay", "sec", (0, 300)),
    ("d1xMabHold", "mac based authentication hold period", "sec", (1, 300)),
    ("d1xReauthPeriod", "dot1x timeout reauth-period", "reauth", (60, 4294967295)),
    ("d1xQuiet", "dot1x timeout quiet-period", "num", (1, 65535)),
    ("d1xTx", "dot1x timeout tx-period", "num", (1, 65535)),
    ("d1xIdle", "dot1x timeout idle-host", "sec", (10, 65535)),
    ("d1xReauthIgnore", "dot1x timeout reauth-timeout-ignore always", "bool", None),
    ("d1xAaaUnresp", "aaa unresponsive action apply cached-results else traffic allow", "vlanopt", (1, 4094)),
    ("d1xFallbackMba", "dot1x eapol authentication failure fallback mba", "timeoutopt", (0, 65535)),
    ("d1xFailVlan", "dot1x authentication failure action traffic allow vlan", "num", (1, 4094)),
    ("d1xFailAcl", "dot1x authentication failure action traffic allow access-list", "bool", None),
    ("d1xEapolUnrespVlan", "dot1x eapol unresponsive action traffic allow vlan", "num", (1, 4094)),
    ("d1xEapolUnrespOff", "dot1x eapol unresponsive action traffic disabled", "bool", None),
    ("d1xUnauthEgress", "dot1x unauthorized access vlan membership egress", "bool", None),
    ("d1xMacAcl", "dot1x mac based access-list", "bool", None),
    ("d1xEapolDisabled", "dot1x eapol disabled", "bool", None),
)


def _d1x_opt_parse(cfg, l):
    for key, cmd, kind, _ in DOT1X_PORT_OPTS:
        if kind == "bool":
            if l == cmd:
                cfg[key] = True
                return True
        elif l == cmd or l.startswith(cmd + " "):
            v = l[len(cmd):].split()
            v = [x for x in v if x not in ("seconds", "vlan", "timeout")]
            cfg[key] = v[0] if v else ("allow" if kind == "vlanopt" else "on")
            return True
    return False


def _d1x_opt_cmds(ch):
    cmds = []
    for key, cmd, kind, rng in DOT1X_PORT_OPTS:
        if key not in ch:
            continue
        v = ch[key]
        if kind == "bool":
            cmds.append(("" if v else "no ") + cmd)
            continue
        v = str(v if v is not None else "").strip().lower()
        if v in ("", "off"):
            cmds.append("no " + cmd)
            continue
        if kind == "reauth" and v == "server":
            cmds.append(cmd + " server")
            continue
        if kind == "vlanopt" and v == "allow":
            cmds.append(cmd)
            continue
        if kind == "timeoutopt" and v == "on":
            cmds.append(cmd)
            continue
        if not v.isdigit() or not rng[0] <= int(v) <= rng[1]:
            raise ValueError("%s: %d-%d" % (cmd, rng[0], rng[1]))
        cmds.append(cmd + {"sec": " %s seconds", "vlanopt": " vlan %s", "timeoutopt": " timeout %s"}.get(kind, " %s") % v)
    return cmds


def parse_intf_config(text):
    cfg = {"portfast": False, "bpduguard": False, "rootguard": False, "speed": "auto",
           "mtu": None, "l2mtu": None, "ip": "", "vrf": "", "routed": False, "storm": {}, "poeDisabled": False,
           "poeShutdown": "", "phone": False, "phoneVlan": None, "phoneTagged": None,
           "psec": False, "psecMax": None, "psecViolation": "shutdown",
           "dot1xControl": "", "dot1xHostMode": "", "dot1xMab": False, "dot1xReauth": False,
           "addrLock": ""}
    al4, al_enf_off = None, False
    for key, _, kind, _ in DOT1X_PORT_OPTS:
        cfg[key] = False if kind == "bool" else ""
    for line in text.splitlines():
        l = line.strip()
        if l == "no switchport":
            cfg["routed"] = True
        elif l == "address-family ipv4 disabled":
            al4 = "off"
        elif l == "address-family ipv4" or (l.startswith("address locking ") and "ipv4" in l.split()):
            al4 = "on"
        elif l == "locked-address ipv4 enforcement disabled":
            al_enf_off = True
        elif l in ("spanning-tree portfast", "spanning-tree portfast edge") or l.startswith("spanning-tree portfast "):
            cfg["portfast"] = not l.endswith("network")
        elif l == "spanning-tree bpduguard enable":
            cfg["bpduguard"] = True
        elif l == "spanning-tree guard root":
            cfg["rootguard"] = True
        elif l.startswith("speed "):
            cfg["speed"] = l.split(None, 1)[1].replace("forced ", "")
        elif l.startswith("mtu "):
            cfg["mtu"] = int(l.split()[1])
        elif l.startswith("l2 mtu "):
            cfg["l2mtu"] = int(l.split()[2])
        elif l.startswith("ip address ") and "secondary" not in l:
            cfg["ip"] = l.split()[2]
        elif re.match(r"^vrf (forwarding )?\S+$", l):
            cfg["vrf"] = l.split()[-1]
        elif _STORM_RE.match(l):
            m = _STORM_RE.match(l)
            cfg["storm"][m.group(1)] = m.group(2)
        elif l == "poe disabled":
            cfg["poeDisabled"] = True
        elif l.startswith("poe shutdown action "):
            cfg["poeShutdown"] = l.split()[-1]
        elif l == "switchport mode trunk phone":
            cfg["phone"] = True
        elif l == "switchport port-security":
            cfg["psec"] = True
        elif l.startswith("switchport port-security mac-address maximum "):
            cfg["psecMax"] = int(l.split()[-1])
        elif l.startswith("switchport port-security violation "):
            cfg["psecViolation"] = l.split()[3]
        elif l.startswith("dot1x port-control "):
            cfg["dot1xControl"] = l.split()[-1]
        elif l.startswith("dot1x host-mode "):
            cfg["dot1xHostMode"] = l[len("dot1x host-mode "):]
        elif l == "dot1x mac based authentication":
            cfg["dot1xMab"] = True
        elif l == "dot1x reauthentication":
            cfg["dot1xReauth"] = True
        elif l.startswith("dot1x host-mode ") or _d1x_opt_parse(cfg, l):
            pass
        elif l.startswith("switchport phone vlan "):
            cfg["phoneVlan"] = int(l.split()[-1])
        elif l in ("switchport phone trunk tagged", "switchport phone trunk untagged"):
            cfg["phoneTagged"] = l.endswith(" tagged")
    # address locking on this port: "" follows the VLAN, on, guard (no enforcement), off (excluded)
    cfg["addrLock"] = "off" if al4 == "off" else ("guard" if al_enf_off else "on") if al4 == "on" else ""
    return cfg


# --------------------------------------------------------------------------
# Normalisation of eAPI output -> UI model
# --------------------------------------------------------------------------

_ETH_RE = re.compile(r"^Ethernet(\d+)(?:/(\d+))?(?:/(\d+))?$")


def is_swag(model, names=()):
    """Switch Aggregation Group (several switches managed as one): interfaces are
    EthernetM/P (member/port) or EthernetM/P/L (member/port/breakout lane)."""
    if "aggregation" in str(model or "").lower():
        return True
    return any(n.count("/") == 2 for n in names if str(n).startswith("Ethernet"))


def _strip_secrets(o):
    """Drop password hashes / keys (show swag onboarding configuration has the root hash)."""
    if isinstance(o, dict):
        return {k: _strip_secrets(v) for k, v in o.items()
                if not re.search(r"passw|secret|key|hash", str(k), re.I)}
    if isinstance(o, list):
        return [_strip_secrets(v) for v in o]
    return o


def _swag_member(name):
    m = re.match(r"^Ethernet(\d+)/", str(name or ""))
    return int(m.group(1)) if m else None


def swag_topology(raw, ports, hostname, members):
    """Links between the members of a Switch Aggregation Group.
    raw: {"lldp": show lldp neighbors detail (only lldpSwagMemberDetail kept),
          "reach": show swag reachability, "summary": show swag summary,
          "onboard": show swag onboarding configuration (secrets stripped)}.
    Backplane links come from LLDP-SWAG; a backplane port configured in onboarding with no
    SWAG neighbor is reported as a missing link; a normal LLDP neighbor that is this same
    switch on another member port is a front-panel loop."""
    raw = raw or {}
    st = {p["name"]: p.get("status") for p in ports}
    links, roles = {}, {}
    det = (raw.get("lldp") or {}).get("lldpSwagMemberDetail") or {}
    for m, md in det.items():
        for intf, e in ((md or {}).get("lldpSwagNeighbors") or {}).items():
            for n in (e or {}).get("lldpSwagNeighborInfo") or []:
                peer = str(n.get("interfaceId_v2") or n.get("interfaceId") or "").strip('"')
                si = n.get("swagInfo") or {}
                if si.get("member") is not None and si.get("role"):
                    roles[str(si["member"])] = si["role"]
                a, b = sorted((intf, peer)) if peer else (intf, "")
                l = links.setdefault((a, b), {"a": a, "b": b or None, "kind": "backplane", "why": []})
                exp, got = si.get("expectedPeerMember"), si.get("receivedPeerMember")
                if exp is not None and got is not None and exp != got:
                    l["why"].append("%s expects member %s but member %s answers (cabled to the wrong member?)"
                                    % (intf, exp, got))
                if si.get("sysdbConnected") is False:
                    l["why"].append("member %s is not connected to the supervisor (sysdb)" % si.get("member"))
    seen = {x for k in links for x in k if x}
    for m, mc in ((raw.get("onboard") or {}).get("memberConfigs") or {}).items():
        for ch, c in ((mc or {}).get("backplaneChannels") or {}).items():
            for i in (c or {}).get("memberIntfs") or {}:
                # member-local name ("Ethernet50" on member 1) -> SWAG name "Ethernet1/50"
                name = re.sub(r"^Ethernet(\d+(?:/\d+)?)$", r"Ethernet%s/\1" % m, str(i)) \
                    if not re.match(r"^Ethernet\d+/\d+/", str(i)) and str(i).count("/") < 1 else str(i)
                if name not in seen:
                    seen.add(name)
                    links[(name, "")] = {"a": name, "b": None, "kind": "backplane", "channel": ch,
                                         "peerMember": c.get("peerMemberId"),
                                         "why": ["configured as backplane (%s) to member %s, but no SWAG "
                                                 "neighbor is seen on it" % (ch, c.get("peerMemberId"))]}
    me = str(hostname or "").split(".")[0].lower()
    for p in ports:
        for n in p.get("lldp") or []:
            dev, np_ = str(n.get("device") or ""), str(n.get("port") or "")
            if me and dev.split(".")[0].lower() == me and np_ in st and np_ != p["name"]:
                a, b = sorted((p["name"], np_))
                if (a, b) not in links:
                    # a ring cable between members: a normal SWAG layout, the switch handles the
                    # loop itself, so no warning
                    links[(a, b)] = {"a": a, "b": b, "kind": "member", "why": []}
    out = []
    for l in links.values():
        for x in (l["a"], l["b"]):
            if x and st.get(x) not in (None, "connected"):
                l["why"].append("%s is %s" % (x, {"notconnect": "down", "disabled": "shut down",
                                                    "errdisabled": "err-disabled"}.get(st.get(x), st.get(x))))
        l["ok"] = not l["why"]
        l["status"] = "ok" if l["ok"] else "down"
        out.append(l)
    out.sort(key=lambda l: (l["kind"] != "backplane", l["a"]))
    # roles: show swag summary (tolerant: any dict keyed by member id with a "role")
    act = None

    def walk(o):
        nonlocal act
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, dict) and "role" in v and str(k).isdigit():
                    roles[str(k)] = str(v["role"])
                elif re.search(r"active", str(k), re.I) and isinstance(v, (int, str)) and str(v).isdigit():
                    act = str(v)
                walk(v)
        elif isinstance(o, list):
            for v in o:
                if isinstance(v, dict) and "role" in v and str(v.get("memberId", v.get("member", ""))).isdigit():
                    roles[str(v.get("memberId", v.get("member")))] = str(v["role"])
                walk(v)
    walk(raw.get("summary") or {})
    # EOS lists each pair from both sides (1->2 and 2->1): count member pairs once
    pairs, bad = set(), []
    for m, r in ((raw.get("reach") or {}).get("reachabilityStatus") or {}).items():
        for n, e in ((r or {}).get("reachability") or {}).items():
            pairs.add(tuple(sorted((str(m), str(n)))))
            if str((e or {}).get("status", "")).lower() != "reachable":
                bad.append({"from": m, "to": n, "status": (e or {}).get("status", "?")})
    reach_t = len(pairs)
    badpairs = len({tuple(sorted((str(b["from"]), str(b["to"])))) for b in bad})
    # single point of failure: a member whose loss cuts the others apart (working backplane only)
    mem = [int(x) for x in members or []]
    adj = {x: set() for x in mem}
    for l in out:
        if l["ok"]:
            x, y = _swag_member(l["a"]), _swag_member(l["b"])
            if x in adj and y in adj and x != y:
                adj[x].add(y)
                adj[y].add(x)

    def connected(nodes):
        nodes = set(nodes)
        if len(nodes) < 2:
            return True
        start = next(iter(nodes))
        todo, got = [start], {start}
        while todo:
            for y in adj[todo.pop()] & nodes - got:
                got.add(y)
                todo.append(y)
        return got == nodes
    split = bool(det) and not connected(mem)
    spof = [x for x in mem if len(mem) > 2 and not split and not connected([y for y in mem if y != x])]
    return {"known": bool(det), "links": out, "roles": roles, "active": act,
            "reach": {"total": reach_t, "badPairs": badpairs, "members": len(mem), "bad": bad} if reach_t else None,
            "split": split, "spof": spof}


def is_modular(model, names=(), linecards=None):
    """Modular chassis: linecards in show inventory, or EthernetS/P names whose second number
    is too high for a breakout lane (lanes are 1-8)."""
    if linecards:
        return True
    for n in names:
        m = _ETH_RE.match(str(n))
        if m and m.group(2) and not m.group(3) and int(m.group(2)) > 8:
            return True
    return False


def eth_parts(name, swag=False):
    """-> (member, port, lane) or None. Non-SWAG: member is 0, EthernetN/L is a lane."""
    m = _ETH_RE.match(name)
    if not m:
        return None
    a, b, c = (int(g) if g else None for g in m.groups())
    if c is not None:
        return (a, b, c)
    if swag:
        return (a, b, None) if b is not None else (0, a, None)
    return (0, a, b)


def expand_ifrange(spec):
    """'Et9-12,14' / 'Ethernet1,Ethernet3' / 'Ethernet53/1' / 'Et3/54/4' -> full names
    (demo port config and MSS interface overrides)."""
    out = []
    for tok in spec.replace(" ", "").split(","):
        three = re.match(r"^(?:ethernet|et)?(\d+)/(\d+)/(\d+)$", tok, re.I)    # SWAG / chassis breakout lane
        if three:
            out.append("Ethernet%s/%s/%s" % three.groups())
            continue
        m = re.match(r"^(?:ethernet|et)?(\d+)(?:-(\d+))?(/\d+)?$", tok, re.I)
        sw = re.match(r"^(?:ethernet|et)?(\d+)/(\d+)-(\d+)$", tok, re.I)    # SWAG M/P-Q
        if sw:
            out += ["Ethernet%s/%d" % (sw.group(1), n) for n in range(int(sw.group(2)), int(sw.group(3)) + 1)]
            continue
        if not m:
            raise EapiError("Invalid interface %s" % tok)
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        out += ["Ethernet%d%s" % (n, m.group(3) or "") for n in range(lo, hi + 1)]
    return out


def short_if(name):
    return name.replace("Ethernet", "Et")


def port_sort_key(name):
    m = _ETH_RE.match(name)
    if not m:
        return (1 << 30, 0, 0)
    return tuple(int(g or 0) for g in m.groups())


_D1X_STATE_KEYS = ("authState", "supplicantState", "authorizationState", "portAuthorizationState",
                   "authStatus", "status", "state", "authStage", "portStatus", "portState")
_MAC_KEY_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:.-]){5}[0-9a-fA-F]{2}$|^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$")
_D1X_HOST_HINTS = ("supplicantMac", "macAddress", "mac", "identity", "userName", "username", "authMethod")


def dot1x_class(state):
    """Colour class of an 802.1X host / port state.
    ok   = the host passed authentication with the RADIUS server (green)
    fail = the RADIUS server rejected it / the port holds it after a failure (red)
    warn = every other state: server timeout or unreachable, still authenticating... (amber)
    ''   = not an authentication result (force-authorized, no host, unknown)."""
    st = (state or "").upper().replace("_", "-")
    if not st:
        return ""
    if re.search(r"FAIL|REJECT|DENIED|HELD|UNAUTH", st):
        return "fail"
    if re.search(r"TIMEOUT|UNREACH|UNRESPONSIVE|ERROR", st):
        return "warn"
    if re.search(r"SUCCESS|^AUTHORIZED$|^AUTHENTICATED$|^AUTHORIZED[- ]|^AUTHENTICATED[- ]", st):
        return "ok"
    return "warn"


def _dot1x_lookup(summary, hosts):
    """802.1X per port from 'show dot1x all' / 'show dot1x hosts'. The JSON layout
    differs between EOS releases, so look for any dict keyed by Ethernet interface names,
    then count the host records under each port (a record is a dict with a state or
    MAC/identity field, or the value of a MAC-keyed map). A port is never shown as
    authorized unless a host record says so: an empty host list or a record without a
    state is not a success.
    Verified on EOS 4.37.0F (710XP): {"intfSupplicantsDict": {"Ethernet9": {"supplicants":
    {"<mac>": {"supplicantMac", "authMethod": "MAC-BASED-AUTH", "authStage": "AUTH-SERVER-TIMEOUT",
    "fallback": "UNRESPONSIVE", ...}}}}}; a port without hosts has "supplicants": {}."""
    out = {}

    def intf_maps(o):
        if isinstance(o, dict):
            if any(isinstance(k, str) and k.startswith("Ethernet") for k in o):
                yield o
                return
            for v in o.values():
                for m in intf_maps(v):
                    yield m
        elif isinstance(o, list):
            for v in o:
                for m in intf_maps(v):
                    yield m

    def state_of(d):
        for k in _D1X_STATE_KEYS:
            if isinstance(d.get(k), str) and d[k]:
                return d[k]
        return ""

    def records(o, depth=0):
        if depth > 6:
            return
        if isinstance(o, dict):
            if any(k in o for k in _D1X_STATE_KEYS) or any(k in o for k in _D1X_HOST_HINTS):
                yield o
                return
            for k, v in o.items():
                if isinstance(k, str) and _MAC_KEY_RE.match(k) and isinstance(v, dict) \
                        and not any(isinstance(x, (dict, list)) for x in v.values()):
                    yield v
                else:
                    for r in records(v, depth + 1):
                        yield r
        elif isinstance(o, list):
            for v in o:
                for r in records(v, depth + 1):
                    yield r

    summary = summary or {}
    glob = summary.get("systemAuthControl")
    # 'show dot1x all': per-interface configuration (verified on EOS, 710XP)
    for name, d in (summary.get("interfaces") or {}).items():
        if name.startswith("Ethernet") and isinstance(d, dict):
            ctl = d.get("portControl", "")
            ctl = {"controlled": "auto"}.get(ctl, ctl)
            fa = "forceauth" in ctl.lower().replace("-", "").replace("_", "")
            fu = "forceunauth" in ctl.lower().replace("-", "").replace("_", "")
            out[name] = {"control": ctl, "hostMode": d.get("hostMode", ""), "mab": bool(d.get("mbaEnabled")),
                         "global": glob, "hosts": 0, "states": {},
                         "state": "global off" if glob is False else
                                  "force-authorized" if fa else "force-unauthorized" if fu else
                                  "no host" if ctl == "auto" else ctl,
                         "cls": "warn" if glob is False else ""}
    for m in intf_maps(hosts or {}):
        for name, d in m.items():
            if not name.startswith("Ethernet"):
                continue
            e = out.setdefault(name, {"state": "", "hosts": 0, "states": {}, "cls": ""})
            recs = list(records(d))
            if not recs:
                continue
            states = {}
            for r in recs:
                st = state_of(r) or "unknown"
                states[st] = states.get(st, 0) + 1
            e["hosts"] = len(recs)
            e["states"] = states
            if e.get("global") is False:
                continue
            classes = [dot1x_class(k) for k in states]
            e["cls"] = "fail" if "fail" in classes else "warn" if ("warn" in classes or "" in classes) else "ok"
            if len(states) == 1:
                e["state"] = next(iter(states))
            else:
                e["state"] = ", ".join("%s %d" % (k, v) for k, v in sorted(states.items(), key=lambda x: -x[1])[:2]) \
                    + ("…" if len(states) > 2 else "")
    return out


def _poe_lookup(poe):
    """`show poe` output differs between releases; accept a few shapes."""
    out = {}
    if not isinstance(poe, dict):
        return out
    for key in ("poePorts", "interfaces", "ports"):
        table = poe.get(key)
        if isinstance(table, dict):
            for ifname, d in table.items():
                if not isinstance(d, dict):
                    continue
                watts = d.get("power", d.get("outputPower", d.get("portPower")))
                state = d.get("portState", d.get("poeState", d.get("state", "")))
                try:
                    watts = round(float(watts), 1)
                except (TypeError, ValueError):
                    watts = None
                state = str(state)
                # 'delivering' on some releases, 'powered' on others (verified on 720DP, EOS 4.36)
                on = state.lower() in POE_ON_STATES or bool(watts and watts > 0)
                out[ifname] = {"state": state, "watts": watts, "on": on}
            break
    return out


POE_ON_STATES = ("delivering", "powered", "poweredon", "on")


def _rate(r):
    if not r:
        return None
    return {"in": r.get("inBpsRate", 0), "out": r.get("outBpsRate", 0),
            "inPps": r.get("inPpsRate", r.get("inPktsRate", 0)),
            "outPps": r.get("outPpsRate", r.get("outPktsRate", 0)),
            "interval": r.get("interval", 300)}


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def parse_env(power, cooling):
    """Power supplies and fans for the rear view, from 'show environment power' and
    'show environment cooling' (JSON). Tolerant: field names differ between releases."""
    power, cooling = power or {}, cooling or {}
    fan_of = {}
    for slot in cooling.get("powerSupplySlots") or []:
        if isinstance(slot, dict):
            fans = [f for f in slot.get("fans") or [] if isinstance(f, dict)]
            # "PowerSupply1" -> "1"; SWAG "PowerSupply2/1/2" -> "2/1" (member/slot)
            parts = re.sub(r"^\D*", "", str(slot.get("label", ""))).split("/")
            key = "/".join(parts[:2]) if len(parts) == 3 else parts[-1]
            if key and fans:
                fan_of[key] = {"status": fans[0].get("status", ""),
                                      "speed": _num(fans[0].get("actualSpeed"))}
    def psu_fan(d):
        fans = d.get("fans")
        if isinstance(fans, dict):
            for f in fans.values():
                if isinstance(f, dict):
                    return {"status": f.get("status", ""), "speed": _num(f.get("speed", f.get("actualSpeed")))}
        return None

    def max_temp(d):
        ts = [_num(t.get("temperature")) for t in (d.get("tempSensors") or {}).values() if isinstance(t, dict)]
        ts = [t for t in ts if t is not None]
        return max(ts) if ts else None

    psus = []
    for slot, d in sorted((power.get("powerSupplies") or {}).items(), key=lambda kv: str(kv[0]).zfill(4)):
        if not isinstance(d, dict):
            continue
        psus.append({"slot": str(slot), "state": str(d.get("state", "")), "model": d.get("modelName", ""),
                     "watts": _num(d.get("outputPower")), "capacity": _num(d.get("capacity")),
                     "inVolts": _num(d.get("inputVoltage")), "temp": max_temp(d),
                     "fan": fan_of.get(str(slot)) or psu_fan(d)})
    trays = []
    for t in cooling.get("fanTraySlots") or []:
        if not isinstance(t, dict):
            continue
        label = str(t.get("label", ""))
        f0 = next((f for f in t.get("fans") or [] if isinstance(f, dict)), {})
        fp = str(f0.get("label", "")).split("/")
        if len(fp) == 3 and "/" not in label:
            label = "%s/%s" % (fp[0], fp[1])    # SWAG: tray "1" of member 2 is fan "2/1/1"
        trays.append({"label": label, "status": t.get("status", ""),
                      "fans": [{"label": str(f.get("label", "")), "status": f.get("status", ""),
                                "speed": _num(f.get("actualSpeed"))}
                               for f in t.get("fans") or [] if isinstance(f, dict)]})
    if not psus and not trays:
        return None
    return {"psus": psus, "trays": trays, "coolingKnown": bool(cooling), "status": cooling.get("systemStatus", ""),
            "airflow": cooling.get("airflowDirection", ""),
            "ambient": _num(cooling.get("ambientTemperature"))}


def chassis_env(env, inv):
    """Modular chassis: 'show environment power' lists only the power supplies that are
    present, and fans may not be reported at all; show inventory lists every slot (CCS-755:
    6 power supplies, 6 fan modules). Add the empty / unreported slots so the rear view
    shows the whole chassis."""
    env = env or {"psus": [], "trays": [], "coolingKnown": False, "status": "", "airflow": "", "ambient": None}
    have = {p["slot"] for p in env["psus"]}
    for slot, d in sorted((inv.get("powerSupplySlots") or {}).items(), key=lambda kv: str(kv[0]).zfill(4)):
        if str(slot) not in have and isinstance(d, dict):
            name = str(d.get("name") or "")
            env["psus"].append({"slot": str(slot), "state": "notInserted" if not name or "not inserted" in name.lower()
                                else "unknown", "model": "" if "not inserted" in name.lower() else name,
                                "watts": None, "capacity": None, "inVolts": None, "temp": None, "fan": None})
    env["psus"].sort(key=lambda p: str(p["slot"]).zfill(4))
    if not env["trays"]:
        for slot, d in sorted((inv.get("fanTraySlots") or {}).items(), key=lambda kv: str(kv[0]).zfill(4)):
            if isinstance(d, dict):
                name = str(d.get("name") or "")
                missing = not name or "not inserted" in name.lower()
                env["trays"].append({"label": str(slot), "status": "notInserted" if missing else "",
                                     "model": "" if missing else name, "fans": []})
    return env if env["psus"] or env["trays"] else None


def normalize(raw):
    ver = raw["version"]
    inv = raw.get("inventory", {})
    statuses = raw["status"].get("interfaceStatuses", {})
    swp = raw["switchport"].get("switchports", {})
    errs = raw["errors"].get("interfaceErrorCounters", {})
    rates = (raw.get("rates") or {}).get("interfaces", {}) or {}
    xcvr = (raw.get("xcvr") or {}).get("interfaces", {})
    poe = _poe_lookup(raw.get("poe"))
    d1x = _dot1x_lookup(raw.get("dot1xsum"), raw.get("dot1xhosts"))
    lldp = {}
    for n in raw["lldp"].get("lldpNeighbors", []):
        lldp.setdefault(n.get("port"), []).append(
            {"device": n.get("neighborDevice", ""), "port": n.get("neighborPort", "")})

    # Pluggable cages from inventory: keys are front-panel port numbers.
    slots = inv.get("xcvrSlots", {}) or {}
    cages = {}
    model = ver.get("modelName", "")
    swag = is_swag(model, statuses)
    chassis = model_key(model)
    # SWAG: member M is "SupervisorM" or "LinecardM" in show inventory cardSlots
    members, member_sn, linecards = {}, {}, {}
    slots_all = []      # modular chassis: every supervisor / linecard slot, also the empty ones
    for cs, c in (inv.get("cardSlots") or {}).items():
        mm = re.match(r"^(Supervisor|Linecard)(\d+)$", str(cs))
        if mm and isinstance(c, dict):
            mn = str(c.get("modelName") or "")
            slots_all.append({"slot": int(mm.group(2)), "kind": "sup" if mm.group(1) == "Supervisor" else "lc",
                              "model": "" if not mn or "not inserted" in mn.lower() else mn,
                              "serial": str(c.get("serialNum") or "")})
        if mm and isinstance(c, dict) and c.get("modelName") and "not inserted" not in c["modelName"].lower():
            members[int(mm.group(2))] = c["modelName"]
            if mm.group(1) == "Linecard":
                linecards[int(mm.group(2))] = c["modelName"]
            if c.get("serialNum"):
                member_sn[int(mm.group(2))] = str(c["serialNum"])
    # Modular chassis (e.g. CCS-755, 7300/7500/7800): ports are EthernetS/P (linecard / port),
    # not EthernetN/L (port / lane). Same layout as a SWAG: one panel per linecard.
    modular = not swag and is_modular(model, statuses, linecards)
    if modular:
        swag = True
        # a panel for every linecard and for each supervisor that has front ports (uplinks)
        sup_with_ports = {pp[0] for pp in (eth_parts(n, True) for n in statuses) if pp}
        members = {k: v for k, v in members.items() if k in linecards or k in sup_with_ports}
        member_sn = {}
    for num, s in slots.items():
        # Fixed copper ports are listed as slots too, "manufactured" as the switch
        # itself (e.g. "Arista Networks CCS-710XP-12TH-2S"): not a transceiver.
        mk = model_key(s.get("modelName", ""))
        own = chassis
        if swag and "/" in str(num):
            try:
                own = model_key(members.get(int(str(num).split("/")[0]), ""))
            except ValueError:
                own = ""
        if own and mk and (mk == own or mk.startswith(own) or own.startswith(mk)):
            continue                     # e.g. CCS-720DP-48ZS-2 inside a CCS-720DP-48ZS-2F
        try:
            k = str(num).split("/")
            k = (int(k[0]), int(k[1])) if len(k) == 2 else (0, int(k[0]))
            cages[k] = {
                "media": s.get("mfgName", "") and "%s %s" % (s.get("mfgName", ""), s.get("modelName", "")) or "",
                "serial": s.get("serialNum", ""),
            }
        except ValueError:
            pass

    ports = []
    for name, st in statuses.items():
        pp = eth_parts(name, swag)
        if not pp:
            continue
        member, num, lane = pp
        sp = (swp.get(name) or {}).get("switchportInfo", {})
        vinfo = st.get("vlanInformation", {}) or {}
        e = errs.get(name, {})
        x = xcvr.get(name, {})
        p = {
            "name": name,
            "num": num,
            "lane": lane,
            "status": st.get("linkStatus", "unknown"),
            "description": st.get("description", ""),
            "bandwidth": st.get("bandwidth", 0),
            "duplex": st.get("duplex", ""),
            "type": st.get("interfaceType", ""),
            "autoneg": st.get("autoNegotiateActive", False),
            "member": member,
            "pluggable": (member, num) in cages,
            "media": cages.get((member, num), {}).get("media", ""),
            "mode": ("phone" if "phone" in str(sp.get("mode", "")).lower() else sp.get("mode"))
                    or ("routed" if vinfo.get("interfaceMode") == "routed" else ""),
            "phoneVlan": sp.get("phoneVlan") or sp.get("phoneVlanId"),
            "accessVlan": sp.get("accessVlanId", vinfo.get("vlanId")),
            "nativeVlan": sp.get("trunkingNativeVlanId"),
            "trunkVlans": sp.get("trunkAllowedVlans", ""),
            "lldp": lldp.get(name, []),
            "lag": (re.search(r"\bin (Po\d+)", str(vinfo.get("vlanExplanation") or "")) or [None, None])[1],
            "errors": {k: e.get(k, 0) for k in ("inErrors", "outErrors", "fcsErrors",
                                                   "alignmentErrors", "symbolErrors")},
            "rate": _rate(rates.get(name)),
            "optics": {k: x[k] for k in ("rxPower", "txPower", "temperature", "txBias")
                       if k in x} if x else {},
            "poe": poe.get(name),
            "dot1x": d1x.get(name),
        }
        ports.append(p)
    ports.sort(key=lambda p: port_sort_key(p["name"]))

    vlans = []
    for vid, v in (raw.get("vlan", {}).get("vlans", {}) or {}).items():
        try:
            vlans.append({"id": int(vid), "name": v.get("name", ""),
                          "ports": sorted((n for n in (v.get("interfaces") or {}) if n.startswith("Ethernet")),
                                          key=port_sort_key)})
        except ValueError:
            pass
    vlans.sort(key=lambda v: v["id"])

    # SWAG names management ports per member (e.g. Management1/1): show the one that is up
    mname = "Management1"
    if mname not in statuses:
        ms = sorted((n for n in statuses if n.startswith("Management")),
                    key=lambda n: [int(x) for x in re.findall(r"\d+", n)])
        ms.sort(key=lambda n: (statuses[n] or {}).get("linkStatus") != "connected")
        mname = ms[0] if ms else mname
    mg = statuses.get(mname) or {}
    mip = ((raw.get("mgmtip") or {}).get("interfaces") or {}).get(mname) or {}
    pip = (mip.get("interfaceAddress") or {}).get("primaryIp") or {}
    return {
        "mgmt": mg.get("linkStatus"),
        "env": chassis_env(parse_env(raw.get("power"), raw.get("cooling")), inv) if modular else
               parse_env(raw.get("power"), raw.get("cooling")),
        "mgmtInfo": {
            "name": mname, "status": mg.get("linkStatus"),
            "description": mg.get("description", ""),
            "bandwidth": mg.get("bandwidth", 0), "duplex": mg.get("duplex", ""),
            "ip": "%s/%s" % (pip["address"], pip.get("maskLen")) if pip.get("address") not in (None, "0.0.0.0") else "",
            "vrf": mip.get("vrf", ""),
            "lldp": lldp.get(mname, []),
        },
        "system": {
            "hostname": raw["hostname"].get("hostname", ""),
            "model": model,
            "eos": ver.get("version", ""),
            "arch": ver.get("architecture", ""),
            "memTotalKB": mem_kb(ver.get("memTotal")),
            "hwRev": ver.get("hardwareRevision", ""),
            "serial": ver.get("serialNumber", ""),
            "mac": ver.get("systemMacAddress", ""),
            "uptime": int(ver.get("uptime", 0)),
            "unsaved": raw.get("unsaved"),
        },
        "ports": ports,
        "modular": modular,
        "chassisSlots": sorted(slots_all, key=lambda x: x["slot"]) if modular else [],
        "members": sorted({p["member"] for p in ports}) if swag else [],
        "memberModels": {str(k): v for k, v in members.items()} if swag else {},
        # SWAG: show version reports a group id as serial number; each member has its own
        "memberSerials": {str(k): v for k, v in member_sn.items()} if swag else {},
        "vlans": vlans,
        "ts": time.time(),
    }



# --------------------------------------------------------------------------
# CPU / memory (read from /proc: the server runs on the switch itself)
# --------------------------------------------------------------------------

class HostStats:
    def __init__(self):
        self._prev = None
        self._lock = threading.Lock()

    def _cpu_times(self):
        with open("/proc/stat") as f:
            vals = [int(x) for x in f.readline().split()[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals), idle

    def sample(self):
        out = {}
        try:
            with self._lock:
                total, idle = self._cpu_times()
                if self._prev and total > self._prev[0]:
                    dt, di = total - self._prev[0], idle - self._prev[1]
                    out["cpu"] = round(100.0 * (dt - di) / dt, 1)
                self._prev = (total, idle)
            mem = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    k, _, v = line.partition(":")
                    mem[k] = int(v.split()[0])
            tot = mem.get("MemTotal", 0)
            avail = mem.get("MemAvailable", mem.get("MemFree", 0) + mem.get("Cached", 0))
            if tot:
                out["memTotalMB"] = tot // 1024
                out["memUsedMB"] = (tot - avail) // 1024
                out["mem"] = round(100.0 * (tot - avail) / tot, 1)
            with open("/proc/loadavg") as f:
                out["load"] = [float(x) for x in f.read().split()[:3]]
        except (OSError, ValueError, IndexError):
            pass
        return out


# EOS agents EOSView never restarts: the switch database / process manager (restarting them
# reloads the switch), the hardware inventory, and the agents EOSView itself depends on
# (eAPI, AAA for sign-in).
AGENT_NO_RESTART = frozenset(("Sysdb", "ProcMgr", "Launcher", "Fru", "CapiApp", "Aaa",
                              "SuperServer", "ProcMgr-master", "ProcMgr-worker"))


class ProcTop:
    """Top processes by CPU and memory, read from /proc on the switch (no eAPI, no 'top').
    CPU % is the share of one CPU core between two samples (like top); the first call
    takes two samples 0.5 s apart, later calls compare with the previous call. Bounded:
    at most PROC_MAX processes are read, only the top TOP_N are returned, and callers
    cache the result (Throttled), so many viewers cost one /proc scan per 10 s."""
    PROC_MAX, TOP_N = 3000, 25

    def __init__(self):
        self._prev, self._t = {}, 0.0
        self._lock = threading.Lock()
        self._tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        self._page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
        try:
            self._ncpu = os.cpu_count() or 1
        except Exception:
            self._ncpu = 1

    def _scan(self):
        out = {}
        try:
            pids = [d for d in os.listdir("/proc") if d.isdigit()][:self.PROC_MAX]
        except OSError:
            return out
        for pid in pids:
            try:
                with open("/proc/%s/stat" % pid) as f:
                    st = f.read()
                # comm is in parentheses and may contain spaces
                name = st[st.index("(") + 1:st.rindex(")")]
                rest = st[st.rindex(")") + 2:].split()
                cpu = int(rest[11]) + int(rest[12])        # utime + stime (ticks)
                rss = int(rest[21]) * self._page            # resident pages -> bytes
                out[pid] = (name, cpu, rss)
            except (OSError, ValueError, IndexError):
                continue
        return out

    def _cmd(self, pid, name):
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                c = f.read(400).replace(b"\0", b" ").decode("utf-8", "replace").strip()
            return c[:200] or "[%s]" % name
        except OSError:
            return "[%s]" % name

    def sample(self):
        with self._lock:
            now = time.time()
            if not self._prev or now - self._t > 60:
                self._prev, self._t = self._scan(), now
                time.sleep(0.5)
                now = time.time()
            cur = self._scan()
            dt = max(0.1, now - self._t)
            rows = []
            for pid, (name, cpu, rss) in cur.items():
                p = self._prev.get(pid)
                d = cpu - p[1] if p and p[0] == name and cpu >= p[1] else 0
                rows.append((pid, name, round(100.0 * d / self._tck / dt, 1), rss))
            self._prev, self._t = cur, now
        tot = 0
        try:
            with open("/proc/meminfo") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        tot = int(line.split()[1]) * 1024
                        break
        except (OSError, ValueError):
            pass

        def pack(r):
            return {"pid": int(r[0]), "name": r[1], "cpu": r[2], "rssMB": round(r[3] / 1048576.0, 1),
                    "mem": round(100.0 * r[3] / tot, 1) if tot else None, "cmd": self._cmd(r[0], r[1])}
        by_cpu = sorted(rows, key=lambda r: (-r[2], -r[3]))[:self.TOP_N]
        by_mem = sorted(rows, key=lambda r: -r[3])[:self.TOP_N]
        return {"cpu": [pack(r) for r in by_cpu], "mem": [pack(r) for r in by_mem],
                "count": len(rows), "cores": self._ncpu, "interval": round(dt, 1),
                "memTotalMB": tot // 1048576 if tot else None, "at": int(now), "self": os.getpid()}


# --------------------------------------------------------------------------
# Front-panel templates
# --------------------------------------------------------------------------
# A template describes how the front panel looks for one model. It is chosen
# automatically from `show version` modelName. If the model is unknown, or the
# switch reports front-panel ports the template does not cover, the UI falls
# back to the generic layout built from the live interface list.
#
# block types: rj45 | sfp | qsfp.  "ports": [first, last].
# "vent": decorative grille, {"type": "vent", "w": <width>} (no ports).
# rows: 1 blocks take "align": "top" | "middle" | "bottom" and "ventAbove": true.
# "extrasPosition": "left" draws MGMT before the ports (default: after).
# "rear": optional rear-panel layout: {"psus": "right"} draws the fan modules and then all
#   power supplies side by side at the right (default: PSU 1 left, fans centered, other PSUs
#   right); "psuOrder": "reverse" puts the highest-numbered supply first (left).
# "rows": 2 = odd ports on top / even below (Arista standard), 1 = single row.
# "group": draw a small gap every N ports.
# "flex": true puts the free space of the full-width panel before that block;
# "compact": true keeps the natural (half-width) size, like the 710 models.
# Extra templates can be added without touching this file in
# /mnt/flash/eosview/templates.json (same format, same keys win).

def _t(*blocks, **kw):
    d = {"blocks": [dict(zip(("type", "ports", "rows", "group"), b)) for b in blocks]}
    d.update(kw)
    return d


# 720DP / 720DT (same chassis, DT without PoE) 24-port models (front photos, 2026-11): MGMT / console / USB at the left, a
# grille, then two blocks of 12 copper ports and the 4 SFP ports at the right
def _dp24(poe=True):
    return {"blocks": [{"type": "vent", "w": 300},
                       {"type": "rj45", "ports": [1, 12], "rows": 2, "group": 0, "flex": True},
                       {"type": "rj45", "ports": [13, 24], "rows": 2, "group": 0},
                       {"type": "sfp", "ports": [25, 28], "rows": 2, "group": 0}],
            "poe": poe, "extras": ["console", "mgmt", "usb"], "extrasPosition": "left"}

# 720XP 1RU rear (photo of a 720XP-48ZC2, 2026-11-15; the 720XP 1RU quick start guide says all
# 1RU models share one rear panel with 3 fan modules and 2 hot-swap supplies): grounding, MGMT,
# USB and console at the left, fan modules 1-3, then PSU 1 and PSU 2 at the right, PSU 2 outermost
# (verified on a 720XP-48ZC2: the only connected supply, in the rightmost slot,
# is reported as PSU 2; the quick start guide's callout order PSU 2 / PSU 1 is not the slot order).
# The rear MGMT / console stay on the front view in the GUI (easier to reach).
_REAR_720XP = {"psus": "right"}

BUILTIN_TEMPLATES = {
    # 720XP
    # port counts and groups from Arista 720/722/710 product slides (2026-11)
    "720XP-48ZC2": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 24], 2, 0), ("rj45", [25, 40], 2, 0),
                      ("rj45", [41, 48], 2, 0), ("sfp", [49, 52], 2, 0), ("qsfp", [53, 54], 2, 0),
                      poe=True, extras=["console", "mgmt", "usb"],
                      rear=_REAR_720XP),
    "720XP-48Y6": _t(("rj45", [1, 48], 2, 12), ("sfp", [49, 54], 2, 0),
                     poe=True, extras=["console", "mgmt", "usb"], rear=_REAR_720XP),
    # real panel: 16 RJ45 on the left, a wide gap, then 8 RJ45 + 4 SFP on the right
    "720XP-24ZY4": {"blocks": [{"type": "rj45", "ports": [1, 16], "rows": 2},
                               {"type": "rj45", "ports": [17, 24], "rows": 2, "flex": True},
                               {"type": "sfp", "ports": [25, 28], "rows": 2}],
                    "poe": True, "extras": ["console", "mgmt", "usb"], "rear": _REAR_720XP},
    "720XP-24Y6": _t(("rj45", [1, 24], 2, 12), ("sfp", [25, 30], 2, 0),
                     poe=True, extras=["console", "mgmt", "usb"], rear=_REAR_720XP),
    "720XP-48TXH-2C": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0),
                         ("sfp", [49, 52], 2, 0), ("qsfp", [53, 54], 2, 0),
                         poe=True, extras=["console", "mgmt", "usb"]),
    # 722XPM (MACsec)
    "722XPM-48ZY8": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0),
                       ("sfp", [49, 56], 2, 0), poe=True, extras=["console", "mgmt", "usb"]),
    "722XPM-48Y4": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0),
                      ("sfp", [49, 56], 2, 0), poe=True, extras=["console", "mgmt", "usb"]),
    # 710HXP
    "710HXP-28TXH-4S": _t(("rj45", [1, 24], 2, 8), ("rj45", [25, 28], 2, 0), ("sfp", [29, 32], 2, 0),
                          poe=True, extras=["console", "mgmt", "usb"]),
    # 720DP / 720DT / 720DF (port counts from the Arista 720 series datasheet)
    # 720DP-48ZS front photo (2026-11): MGMT / console / USB at the left, then four
    # blocks of 12 copper ports (6 wide, 2 rows) and the 4 SFP ports at the right
    "720DP-48ZS": _t(("rj45", [1, 12], 2, 0), ("rj45", [13, 24], 2, 0), ("rj45", [25, 36], 2, 0),
                     ("rj45", [37, 48], 2, 0), ("sfp", [49, 52], 2, 0),
                     poe=True, extras=["console", "mgmt", "usb"], extrasPosition="left"),
    "720DP-24ZS": _dp24(),
    "720DP-48S": _t(("rj45", [1, 12], 2, 0), ("rj45", [13, 24], 2, 0), ("rj45", [25, 36], 2, 0),
                    ("rj45", [37, 48], 2, 0), ("sfp", [49, 52], 2, 0),
                    poe=True, extras=["console", "mgmt", "usb"], extrasPosition="left"),
    "720DP-24S": _dp24(),
    "720DF-48Y": _t(("sfp", [1, 48], 2, 12), ("sfp", [49, 52], 2, 0),
                    extras=["console", "mgmt", "usb"]),
    "720DT-48S": _t(("rj45", [1, 12], 2, 0), ("rj45", [13, 24], 2, 0), ("rj45", [25, 36], 2, 0),
                    ("rj45", [37, 48], 2, 0), ("sfp", [49, 52], 2, 0),
                    extras=["console", "mgmt", "usb"], extrasPosition="left"),
    "720DT-24S": _dp24(poe=False),
    # 710
    "710P-16P": _t(("rj45", [1, 16], 2, 8), ("sfp", [17, 18], 2, 0),
                   poe=True, extras=["console", "usb"]),
    "710P-12P": _t(("rj45", [1, 12], 2, 6), ("sfp", [13, 14], 2, 0),
                   poe=True, extras=["console", "usb"]),
    # Matches the real front panel (photo of a lab 710XP): MGMT on the left, a vent,
    # 12 x 1G PoE RJ45 in one block (odd top / even bottom), then SFP 13 and 14 side by
    # side in the bottom row with a vent above them.
    "710XP-12TH-2S": {"blocks": [
        {"type": "vent", "w": 120},
        {"type": "rj45", "ports": [1, 12], "rows": 2, "group": 12},
        {"type": "sfp", "ports": [13, 14], "rows": 1, "align": "bottom", "ventAbove": True,
         "label": "10G", "labelColor": "blue"}],
        # printed on the panel (photo, 2026-11): ports 1-6 "1G 60W", 7-12 "1G 30W"
        "caps": [{"ports": [1, 6], "label": "1G · 60W", "labelColor": "grey"},
                 {"ports": [7, 12], "label": "1G · 30W", "labelColor": "grey"}],
        "poe": True, "extras": ["mgmt"], "extrasPosition": "left",
        # rear (photo 2026-11-20): fanless, one built-in supply (inlet PS1 at the far left)
        "rear": {"fixed": True}},
    # 750 series modular chassis (CCS-755 / CCS-758): one panel per card. Linecards have
    # 48 ports in three groups of 16 (8 wide, 2 rows); from the CCS 750 Series datasheet and
    # Arista linecard photos (2026-11). Supervisor uplinks: Sup100 2 x 100G QSFP, Sup25 4 x
    # 25G SFP; their port numbers on EOS are not verified yet.
    "750X-48TP-LC": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0), poe=True),
    "750X-48THP-LC": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0), poe=True),
    "750X-48ZP-LC": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0), poe=True),
    "750X-48ZXP-LC": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0), poe=True),
    "750XPM-48TXH-LC": _t(("rj45", [1, 16], 2, 0), ("rj45", [17, 32], 2, 0), ("rj45", [33, 48], 2, 0), poe=True),
    "750X-48SX-LC": _t(("sfp", [1, 16], 2, 0), ("sfp", [17, 32], 2, 0), ("sfp", [33, 48], 2, 0)),
    "750-SUP100": _t(("qsfp", [1, 2], 1, 0), extras=["mgmt"]),
    "750-SUP25": _t(("sfp", [1, 4], 1, 0), extras=["mgmt"]),
}

# Capability strip under each block, as printed on the real front panel (speed, PoE
# budget per port). From the Arista 720/722/710 product slides (2026-11), in block order;
# None = no strip. Colours: copper grey, 10G blue, 25G teal, 100G navy.
_C1, _C25, _C5, _C10 = "1G · 30W", "2.5G · 30W", "5G · 60W", "10G · 90W"
TEMPLATE_CAPS = {
    "720XP-48ZC2": [_C25, _C25, _C25, _C5, "25G", "100G"],
    "720XP-48Y6": [_C1, "25G"],
    "720XP-24ZY4": [_C25, _C5, "25G"],
    "720XP-24Y6": [_C1, "25G"],
    "720XP-48TXH-2C": [_C10, _C10, _C10, "25G", "100G"],
    "722XPM-48ZY8": ["2.5G · 60W"] * 3 + ["25G"],
    "722XPM-48Y4": [_C1] * 3 + ["25G · 10G"],
    "710HXP-28TXH-4S": ["1G · 60W", "10G · 90W", "10G"],
    "720DP-48ZS": ["2.5G · 60W"] * 4 + ["10G"],
    "720DP-24ZS": ["2.5G · 60W"] * 2 + ["10G"],
    "720DP-48S": [_C1] * 4 + ["10G"],
    "720DP-24S": [_C1] * 2 + ["10G"],
    "720DF-48Y": ["1G", "25G"],
    "720DT-48S": ["1G"] * 4 + ["10G"],
    "720DT-24S": ["1G"] * 2 + ["10G"],
    "750X-48TP-LC": ["1G · 30W"] * 3,
    "750X-48THP-LC": ["1G · 90W"] * 3,
    "750X-48ZP-LC": ["2.5G · 60W"] * 3,
    "750X-48ZXP-LC": ["10G · 60W"] * 3,
    "750XPM-48TXH-LC": ["10G · 90W"] * 3,
    "750X-48SX-LC": ["10G"] * 3,
    "750-SUP100": ["100G"],
    "750-SUP25": ["25G"],
}


def _cap_color(text):
    t = text.split()[0]
    return {"100G": "navy", "25G": "teal", "10G": "blue"}.get(t, "grey") if "W" not in text else "grey"


for _k, _caps in TEMPLATE_CAPS.items():
    _blocks = [b for b in BUILTIN_TEMPLATES[_k]["blocks"] if "ports" in b]
    for _b, _c in zip(_blocks, _caps):
        if _c:
            _b.update(label=_c, labelColor=_cap_color(_c))

_MODEL_PREFIX_RE = re.compile(r"^(DCS|CCS)-", re.I)
_MODEL_SUFFIX_RE = re.compile(r"(-(F|R|M|D|SSD|EE|DC|\d?F|\d?R))+$", re.I)


def model_key(model):
    """'CCS-720XP-48ZC2-F' -> '720XP-48ZC2'"""
    m = _MODEL_PREFIX_RE.sub("", (model or "").strip().upper())
    return _MODEL_SUFFIX_RE.sub("", m)


class TemplateLibrary:
    def __init__(self, extra_path=None):
        self.templates = dict(BUILTIN_TEMPLATES)
        self.source = "built-in"
        if extra_path and os.path.exists(extra_path):
            try:
                with open(extra_path) as f:
                    extra = json.load(f)
                for k, v in extra.items():
                    if isinstance(v, dict) and isinstance(v.get("blocks"), list):
                        self.templates[model_key(k)] = v
                self.source = "built-in + " + extra_path
                sys.stderr.write("eosview: loaded %d template(s) from %s\n" % (len(extra), extra_path))
            except (OSError, ValueError) as e:
                sys.stderr.write("eosview: ignoring %s: %s\n" % (extra_path, e))
        self._cache = {}

    def select(self, model, ports):
        """Return {"name", "match", "reason", "blocks", ...}."""
        key = model_key(model)
        if any(p.get("member") for p in ports):
            return {"name": "generic", "match": "generic",
                    "reason": "Switch Aggregation Group or modular chassis: one panel per member switch / linecard"}
        nums = sorted({p["num"] for p in ports})
        sig = (key, tuple(nums))
        if sig in self._cache:
            return self._cache[sig]
        t = self.templates.get(key)
        if t is None and key.endswith("-S") and key[:-2] in self.templates:
            key = key[:-2]               # e.g. 720XP-48TXH-2C-S (SWAG-capable variant)
            t = self.templates[key]
        if t is None:
            res = {"name": "generic", "match": "generic",
                   "reason": "model %s has no template" % (key or "?")}
        else:
            covered = set()
            for b in t["blocks"]:
                if "ports" not in b:      # decorative block (vent)
                    continue
                covered.update(range(b["ports"][0], b["ports"][1] + 1))
            missing = [n for n in nums if n not in covered]
            if missing:
                res = {"name": "generic", "match": "generic",
                       "reason": "template %s does not cover port(s) %s" % (
                           key, ",".join(map(str, missing[:8])))}
            else:
                res = dict(t, name=key, match="exact", reason="")
        if res["match"] == "generic":
            sys.stderr.write("eosview: using generic panel (%s)\n" % res["reason"])
        self._cache[sig] = res
        return res

# --------------------------------------------------------------------------
# Demo backend (no switch needed)
# --------------------------------------------------------------------------

DEMO_MODELS = {
    # model: (copper ports, sfp cages, qsfp cages (4 lanes each), poe)
    "720XP-48ZC2": (48, 4, 2, True),
    "720XP-24ZY4": (24, 4, 0, True),
    "720XP-48Y6": (48, 6, 0, True),
    "720DP-48S": (48, 4, 0, True),
    "720DP-48ZS": (48, 4, 0, True),
    "720DT-48S": (48, 4, 0, False),
    "720DP-24ZS": (24, 4, 0, True),
    "710P-16P": (16, 2, 0, True),
    "710P-12P": (12, 2, 0, True),
    "710XP-12TH-2S": (12, 2, 0, True),
    "720XP-96ZC2": (96, 4, 2, True),   # not in the template library: tests generic fallback
    "SWAG": (48, 4, 2, True),           # Switch Aggregation Group: 3 members, EthernetM/P
}
DEMO_SWAG_MEMBERS = 3


DEMO_FLASH = "/tmp/eosview-demo-flash"

DEMO_MSS_CONFIG = """traffic-policies
   vrf default
      traffic-policy input POL1 physical
   !
   field-set ipv4 prefix IoT-Group
      source controller
   !
   field-set ipv4 prefix IoT-Server
      10.175.20.0/24 10.175.24.0/24
   !
   field-set ipv4 prefix CAMERAS
      10.30.0.0/22
   !
   field-set ipv4 prefix NVR
      10.40.1.10/32
   !
   field-set ipv4 prefix GUEST
      172.16.50.0/24
   !
   field-set ipv4 prefix CORP
      10.0.0.0/8 172.16.10.0/24
   !
   field-set ipv4 prefix VLAN10
      172.16.10.0/24
   !
   field-set ipv4 prefix VLAN20
      172.16.20.0/24
   !
   field-set service IoT-App
      protocol tcp source port all destination port 3306
   !
   field-set service IoT-App-reverse
      protocol tcp source port 3306 destination port all
   !
   field-set service RTSP
      protocol tcp source port all destination port 554
   !
   traffic-policy POL1
      description #policy-id=256
      counter ipv4-all-default
      !
      match IOT-Devices ipv4
         source prefix field-set IoT-Group
         destination prefix field-set IoT-Server
         protocol service field-set IoT-App
         !
         actions
            count
      !
      match IOT-Devices-reverse ipv4
         source prefix field-set IoT-Server
         destination prefix field-set IoT-Group
         protocol service field-set IoT-App-reverse
         !
         actions
            count
      !
      match CAM-TO-NVR ipv4
         source prefix field-set CAMERAS
         destination prefix field-set NVR
         protocol service field-set RTSP
         !
         actions
            count
            log
      !
      match GUEST-BLOCK-CORP ipv4
         source prefix field-set GUEST
         destination prefix field-set CORP
         !
         actions
            count
            drop
      !
      match REDIRECT-VLAN10-20-FW ipv4
         source prefix field-set VLAN10
         destination prefix field-set VLAN20
         !
         packet type
            vxlan decap exclude
         !
         actions
            count
            redirect next-hop 123.123.123.123 vrf MSS
      !
      match ipv4-all-default ipv4
         actions
            count ipv4-all-default
      !
      match ipv6-all-default ipv6
!
"""
_EXTRA_KEYS = tuple(sorted(("switchport port-security mac-address maximum", "switchport port-security violation",
               "switchport port-security", "dot1x pae", "dot1x port-control", "dot1x host-mode",
               "dot1x mac based authentication", "dot1x reauthentication") + \
    tuple(o[1] for o in DOT1X_PORT_OPTS), key=len, reverse=True))


def _demo_extra(cfg, c):
    """Demo: keep port-security / dot1x lines like the running-config would."""
    lines = cfg.setdefault("extra", [])
    neg = c.startswith("no ")
    body = c[3:] if neg else c
    key = next((k for k in _EXTRA_KEYS if body == k or body.startswith(k + " ")), body)
    lines[:] = [l for l in lines if next((k for k in _EXTRA_KEYS if l == k or l.startswith(k + " ")), l) != key]
    if not neg:
        lines.append(c)


def _demo_flash():
    if not os.path.isdir(DEMO_FLASH):
        os.makedirs(DEMO_FLASH)
    import io
    for n, size, arch in (("EOS-4.32.2F.swi", 1003 << 20, "i386"), ("EOS-4.30.1F.swi", 958 << 20, "i386"),
                          ("EOS64-4.33.1F.swi", 1180 << 20, "x86_64")):
        p = os.path.join(DEMO_FLASH, n)
        if not os.path.exists(p):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("version", "SWI_VERSION=%s\nSWI_ARCH=%s\nSWI_FLAVOR=DEFAULT\n"
                           % (n.split("-", 1)[1][:-4], arch))
                if n != "EOS-4.30.1F.swi":          # demo: one image without SSU data
                    for m in SSU_MEMBERS:
                        z.writestr(m, "demo")
            with open(p, "wb") as f:      # sparse prefix: takes no real disk space
                f.seek(size)
                f.write(buf.getvalue())


class DemoBackend:
    def __init__(self, model):
        if model not in DEMO_MODELS:
            raise SystemExit("unknown demo model, choose: " + ", ".join(DEMO_MODELS))
        self.model = model
        self.lock = threading.Lock()
        self.started = time.time() - 86400 * 12 - 3600 * 5
        rnd = random.Random(7)
        copper, sfp, qsfp, has_poe = DEMO_MODELS[model]
        self.has_poe = has_poe
        self.vlans = {1: "default", 10: "USERS", 20: "VOICE", 30: "PRINTERS",
                      40: "CAMERAS", 99: "MGMT"}
        self.ports = {}
        swag = model == "SWAG"
        pre = ["%d/" % m for m in range(1, DEMO_SWAG_MEMBERS + 1)] if swag else [""]
        names = []
        for pf in pre:
            names += ["Ethernet%s%d" % (pf, i) for i in range(1, copper + sfp + 1)]
            for q in range(qsfp):     # the last QSFP cage is split by a 4x25G breakout cable
                names += ["Ethernet%s%d/%d" % (pf, copper + sfp + 1 + q, ln)
                          for ln in (range(1, 5) if q == qsfp - 1 else (1,))]
        hosts = ["PC", "PHONE", "AP", "PRN", "CAM"]
        for name in names:
            member, num, lane = eth_parts(name, swag)
            uplink = num > copper
            r = rnd.random()
            st = "connected" if r < 0.62 else ("notconnect" if r < 0.9 else "disabled")
            if num == 7:
                st = "errdisabled"
            if uplink:
                st = "connected" if num in (copper + 1, copper + 2) else "notconnect"
                if lane and lane > 1 or (lane == 1 and qsfp and num == copper + sfp + qsfp):
                    st = ("connected", "notconnect", "connected", "disabled")[lane - 1]
            mode = "trunk" if uplink or num in (1, 2) else "access"
            kind = rnd.choice(hosts)
            vlan = {"PC": 10, "PHONE": 10, "AP": 99, "PRN": 30, "CAM": 40}[kind]
            self.ports[name] = {
                "name": name, "num": num, "lane": lane, "member": member,
                "status": st,
                "admin": st != "disabled",
                "description": ("UPLINK-CORE-%d" % (num - copper) if uplink and st == "connected"
                                else ("%s-%03d" % (kind, num) if st == "connected" else "")),
                "bandwidth": ((25000000000 if num == copper + sfp + qsfp and qsfp else 100000000000)
                              if "/" in name else 10000000000) if uplink else
                             (2500000000 if model.startswith("720XP") and rnd.random() < .3 else 1000000000),
                "duplex": "duplexFull",
                "type": (("25GBASE-SR" if num == copper + sfp + qsfp and qsfp else "100GBASE-SR4")
                         if "/" in name else "10GBASE-SR") if uplink else "1000BASE-T",
                "autoneg": not uplink,
                "pluggable": uplink,
                "media": ("Arista QSFP-100G-SR4" if "/" in name else "Arista SFP-10G-SR") if uplink and st == "connected" else "",
                "mode": mode,
                "accessVlan": vlan if mode == "access" else 1,
                "phoneVlan": None,
                "nativeVlan": 1 if mode == "trunk" else None,
                "trunkVlans": "ALL" if mode == "trunk" else "",
                "lldp": ([{"device": "core-sw-0%d.lab" % (num - copper), "port": "Ethernet%d" % (num + 10)}]
                         if uplink and st == "connected" else
                         ([{"device": "%s-%03d" % (kind, num), "port": "eth0"}]
                          if st == "connected" and kind in ("AP", "PHONE") else [])),
                "rate": None,
                "errors": {"inErrors": 0, "outErrors": 0, "fcsErrors": 0,
                           "alignmentErrors": 0, "symbolErrors": 0},
                "optics": ({"rxPower": -2.1 - rnd.random(), "txPower": -1.4, "temperature": 34.5,
                            "txBias": 6.8} if uplink and st == "connected" else {}),
                "poe": ({"state": "powered", "watts": round(3 + rnd.random() * 12, 1), "on": True}
                        if has_poe and not uplink and st == "connected" and kind in ("PHONE", "AP", "CAM")
                        else ({"state": "searching", "watts": 0.0, "on": False} if has_poe and not uplink else None)),
            }
        for p in self.ports.values():
            edge = p["mode"] == "access"
            p["cfg"] = {"portfast": edge, "bpduguard": edge, "rootguard": False, "speed": "auto",
                        "mtu": None, "l2mtu": None, "ip": "", "storm": {"broadcast": "1"} if edge else {},
                        "poeDisabled": False, "poeShutdown": ""}
        e1, e5 = ("Ethernet1/1", "Ethernet1/5") if swag else ("Ethernet1", "Ethernet5")
        self.ports[e1]["lldp"] = [{"device": "very-long-hostname-access-point-building-c-floor-3-east-wing.campus.example.org",
                                            "port": "GigabitEthernet0/1"}]
        self.ports[e5]["errors"]["fcsErrors"] = 142
        self.ports[e5]["errors"]["inErrors"] = 142
        if swag:   # backplane: 1/49-2/50 and 2/49-3/50 up, 1/50 (to member 3) down; 2/52-3/52 a loop
            for n in ("Ethernet1/49", "Ethernet2/50", "Ethernet2/49", "Ethernet3/50", "Ethernet2/52", "Ethernet3/52"):
                if n in self.ports:
                    self.ports[n]["status"] = "connected"
            for n in ("Ethernet1/50", "Ethernet3/49"):
                if n in self.ports:
                    self.ports[n]["status"] = "notconnect"
            for a, b in (("Ethernet2/52", "Ethernet3/52"), ("Ethernet3/52", "Ethernet2/52")):
                if a in self.ports:
                    self.ports[a]["lldp"] = [{"device": "campus-sw-swag.example.org", "port": b}]

    # EOSVIEW_DEMO_NO_EAPI=1: simulate a switch where eAPI is on but in no VRF (seen on a
    # fresh switch): the sign-in page must say so before anyone types a password
    DEMO_NO_EAPI_TEXT = ("Enabled:            Yes\nHTTPS server:       starting, set to use port 443\n"
                         "HTTP server:        shutdown, set to use port 80\n"
                         "Local HTTP server:  shutdown, no authentication, set to use port 8080\n"
                         "Unix Socket server: starting, no authentication\nVRFs:               None\n")

    def auth_status(self):
        if os.environ.get("EOSVIEW_DEMO_NO_EAPI"):
            reasons, lines = eapi_fix(self.DEMO_NO_EAPI_TEXT,
                                      gui_port=443 if os.environ.get("EOSVIEW_DEMO_NO_EAPI") == "443" else None)
            return {"ok": False, "reasons": reasons, "config": lines}
        return {"ok": True}

    def login(self, user, password):
        if os.environ.get("EOSVIEW_DEMO_NO_EAPI"):
            raise AuthUnavailable("sign-in unavailable: no local eAPI endpoint that checks passwords (demo)")
        if not user or not password:
            raise EapiError("authentication failed")
        return {"user": user, "privilege": 1 if user == "viewer" else 15}    # demo: "viewer" = read-only

    def snapshot(self, full=False):
        with self.lock:
            ports = copy.deepcopy(sorted(self.ports.values(), key=lambda p: port_sort_key(p["name"])))
            lag = {m["name"]: "Po%d" % pc["num"] for pc in parse_portchannels(self._demo_sys()) for m in pc["members"]}
            for p in ports:
                p.pop("admin", None)
                if p["name"] in lag:
                    p["lag"] = lag[p["name"]]
                ex = p["cfg"].get("extra", [])
                p.pop("cfg", None)
                ctl = next((l.split()[-1] for l in ex if l.startswith("dot1x port-control ")), "")
                if ctl:
                    up = p["status"] == "connected"
                    # demo: a mix of results, so every colour can be seen
                    st = ("force-authorized" if ctl == "force-authorized" else "force-unauthorized"
                          if ctl == "force-unauthorized" else "no host" if not up else
                          ("SUCCESS", "SUCCESS", "AUTH-SERVER-TIMEOUT", "FAILED")[port_sort_key(p["name"])[0] % 4])
                    p["dot1x"] = {"state": st, "cls": dot1x_class(st) if up and ctl == "auto" else "",
                                  "states": {st: 1} if up and ctl == "auto" else {},
                                  "hosts": 1 if up and ctl == "auto" else 0, "control": ctl,
                                  "hostMode": "singleHost", "mab": any(l.startswith("dot1x mac based") for l in ex),
                                  "global": True}
                if p["status"] == "connected":
                    r = random.Random(p["name"])
                    bw = p["bandwidth"] or 1e9
                    base = bw * (0.05 if "UPLINK" in p["description"] else 0.004) * r.uniform(0.2, 1.5)
                    if p["name"] == "Ethernet14":      # demo: a busy uplink (yellow / red)
                        base = bw * 0.8
                    wob = 1 + 0.15 * math.sin(time.time() / 60 + r.random() * 6)
                    p["rate"] = {"in": base * wob, "out": (bw * 0.93 if p["name"] == "Ethernet14" else base * r.uniform(0.3, 1.2) * wob),
                                 "inPps": base * wob / 6000, "outPps": base / 9000, "interval": 300}
            return {
                "system": {"hostname": "campus-sw-%s" % self.model.split("-")[0].lower(),
                           "model": "Switch Aggregation Group" if self.model == "SWAG" else
                                    ("CCS-" if self.model.startswith("710") else "DCS-") + self.model,
                           "eos": getattr(self, "demo_eos", os.environ.get("EOSVIEW_DEMO_EOS", "4.32.2F") + " (demo)"), "arch": "i686", "serial": "JPE00DEMO01",
                           "memTotalKB": demo_mem_kb(self.model),
                           "mac": "00:1c:73:aa:bb:cc", "uptime": int(time.time() - self.started),
                           "unsaved": self.unsaved},
                "mgmt": "connected",
                "env": self._demo_env(),
                "mgmtInfo": {"name": "Management1", "status": "connected", "description": "",
                             "bandwidth": 1000000000, "duplex": "duplexFull",
                             "ip": self.demo_mgmt_ip, "vrf": "default",
                             "lldp": [{"device": "oob-mgmt-sw1", "port": "Ethernet12"}]},
                "ports": ports,
                "members": list(range(1, DEMO_SWAG_MEMBERS + 1)) if self.model == "SWAG" else [],
                "memberModels": {str(m): "CCS-720XP-48TXH-2C-S" for m in range(1, DEMO_SWAG_MEMBERS + 1)}
                                if self.model == "SWAG" else {},
                "memberSerials": {str(m): "HBG2548%05d" % m for m in range(1, DEMO_SWAG_MEMBERS + 1)}
                                if self.model == "SWAG" else {},
                "vlans": [{"id": k, "name": v, "ports": [p["name"] for p in ports if k in (
                    p["accessVlan"] if p["mode"] == "access" else None,
                    p["nativeVlan"] if p["mode"] in ("trunk", "phone") else None,
                    p.get("phoneVlan"))]} for k, v in sorted(self.vlans.items())],
                "ts": time.time(),
            }

    def config_diff(self):
        lines, cur = [], None
        for c in getattr(self, "demo_pending", [])[-400:]:
            if c.startswith(("interface ", "vlan ")):
                cur = c
                lines.append("@@ " + c + " @@")
            else:
                lines.append(("-   " + c[3:]) if c.startswith("no ") else ("+   " + c))
        return ("--- flash:/startup-config\n+++ system:/running-config\n" + "\n".join(lines) + "\n") if lines else ""

    def configure(self, user, password, cmds):
        """Tiny interpreter for the exact command set build_commands() emits."""
        self.unsaved = True
        self.demo_pending = (getattr(self, "demo_pending", []) + [c for c in cmds if c not in ("enable", "configure", "end")])[-400:]
        with self.lock:
            cur = []
            vl = []
            in_al = False
            for c in cmds:
                if in_al and c == "exit":         # leaves the 'address locking' sub-mode only
                    in_al = False
                    continue
                if c.startswith("vlan "):
                    vl = [int(n) for part in c[5:].split(",")
                          for n in (range(int(part.split("-")[0]), int(part.split("-")[-1]) + 1))]
                    for v in vl:
                        self.vlans.setdefault(v, "VLAN%04d" % v)
                    cur = []
                    continue
                if c.startswith("name ") and vl:
                    for v in vl:
                        self.vlans[v] = c[5:]
                    continue
                if c == "no name" and vl:
                    for v in vl:
                        self.vlans[v] = "VLAN%04d" % v
                    continue
                if c == "exit":
                    vl, cur = [], []
                    continue
                if c.startswith("interface "):
                    vl = []
                    cur = expand_ifrange(c[len("interface "):])
                    for n in cur:
                        if n not in self.ports:
                            raise EapiError("Invalid interface %s" % n)
                    continue
                if c.startswith(("switchport port-security", "no switchport port-security",
                                 "dot1x", "no dot1x", "mac based", "no mac based", "aaa unresponsive",
                                 "no aaa unresponsive")):
                    for n in cur:
                        _demo_extra(self.ports[n]["cfg"], c)
                    continue
                if c.startswith("no vlan "):
                    for v in [int(x) for x in c[8:].split(",")]:
                        self.vlans.pop(v, None)
                    continue
                if c == "address locking" and cur:      # interface sub-mode, ended by its own 'exit'
                    in_al = True
                    continue
                if c in ("address-family ipv6 disabled", "default address-family ipv6"):
                    continue
                if c == "no locked-address ipv4 enforcement disabled":
                    for n in cur:
                        if self.ports[n]["cfg"].get("addrLock") == "guard":
                            self.ports[n]["cfg"]["addrLock"] = "on"
                    continue
                for n in cur:
                    p = self.ports[n]
                    if c == "shutdown":
                        p["admin"] = False
                        p["status"] = "disabled"
                    elif c == "no shutdown":
                        p["admin"] = True
                        p["status"] = "connected" if p["description"] or random.random() < .5 else "notconnect"
                    elif c.startswith("description "):
                        p["description"] = c[len("description "):]
                    elif c == "no description":
                        p["description"] = ""
                    elif c == "switchport":
                        if p["mode"] == "routed":
                            p["mode"] = "access"
                            p["cfg"]["ip"] = ""
                            p["cfg"]["vrf"] = ""
                    elif c == "no switchport":
                        p["mode"] = "routed"
                    elif c.startswith("vrf ") or c == "no vrf":
                        nv = "" if c == "no vrf" else c.split()[1]
                        if nv != p["cfg"].get("vrf", ""):
                            p["cfg"]["ip"] = ""        # like EOS: a VRF change removes the addresses
                        p["cfg"]["vrf"] = nv
                    elif c.startswith("ip address "):
                        p["cfg"]["ip"] = c.split()[2]
                    elif c == "no ip address":
                        p["cfg"]["ip"] = ""
                    elif c.startswith("mtu "):
                        p["cfg"]["mtu"] = int(c.split()[1])
                    elif c == "no mtu":
                        p["cfg"]["mtu"] = None
                    elif c.startswith("l2 mtu "):
                        p["cfg"]["l2mtu"] = int(c.split()[2])
                    elif c == "no l2 mtu":
                        p["cfg"]["l2mtu"] = None
                    elif c.startswith("speed "):
                        p["cfg"]["speed"] = c.split()[1]
                    elif c in ("spanning-tree portfast", "no spanning-tree portfast"):
                        p["cfg"]["portfast"] = not c.startswith("no ")
                    elif c in ("spanning-tree bpduguard enable", "no spanning-tree bpduguard"):
                        p["cfg"]["bpduguard"] = not c.startswith("no ")
                    elif c in ("spanning-tree guard root", "no spanning-tree guard"):
                        p["cfg"]["rootguard"] = not c.startswith("no ")
                    elif _STORM_RE.match(c):
                        m = _STORM_RE.match(c)
                        p["cfg"]["storm"][m.group(1)] = m.group(2)
                    elif c.startswith("no storm-control "):
                        p["cfg"]["storm"].pop(c.split()[-1], None)
                    elif c.startswith("poe shutdown action "):
                        p["cfg"]["poeShutdown"] = c.split()[-1]
                    elif c == "no poe shutdown action":
                        p["cfg"]["poeShutdown"] = ""
                    elif c == "address-family ipv4 disabled":
                        p["cfg"]["addrLock"] = "off"
                    elif c == "address-family ipv4":
                        p["cfg"]["addrLock"] = "on"
                    elif c == "default address-family ipv4":
                        p["cfg"]["addrLock"] = ""
                    elif c == "locked-address ipv4 enforcement disabled" and p["cfg"].get("addrLock") == "on":
                        p["cfg"]["addrLock"] = "guard"
                    elif c in ("poe disabled", "no poe disabled"):
                        p["cfg"]["poeDisabled"] = c == "poe disabled"
                        if p["poe"]:
                            p["poe"] = {"state": "disabled" if c == "poe disabled" else "searching", "watts": 0.0, "on": False}
                    elif c == "switchport mode trunk phone":
                        p["mode"] = "phone"
                        p["nativeVlan"] = p["nativeVlan"] or p["accessVlan"] or 1
                    elif c.startswith("switchport phone vlan "):
                        p["phoneVlan"] = int(c.split()[-1])
                    elif c.startswith("switchport phone trunk "):
                        p["cfg"]["phoneTagged"] = c.endswith(" tagged")
                    elif c.startswith("switchport mode "):
                        p["mode"] = c.split()[-1]
                        if p["mode"] == "trunk":
                            p["nativeVlan"] = p["nativeVlan"] or 1
                            p["trunkVlans"] = p["trunkVlans"] or "ALL"
                    elif c.startswith("switchport access vlan "):
                        vid = int(c.split()[-1])
                        p["accessVlan"] = vid
                    elif c.startswith("switchport trunk native vlan "):
                        p["nativeVlan"] = int(c.split()[-1])
                    elif c.startswith("switchport trunk allowed vlan "):
                        v = c[len("switchport trunk allowed vlan "):]
                        p["trunkVlans"] = "ALL" if v == "all" else v
                    else:
                        raise EapiError("demo: unsupported command %s" % c)

    unsaved = False

    def save(self, user, password):
        self.demo_pending = []
        self.unsaved = False

    def health(self):
        self._cpu = min(95, max(4, getattr(self, "_cpu", 18) + random.uniform(-6, 6)))
        return {"cpu": round(self._cpu, 1), "mem": 61.3, "memUsedMB": 4920, "memTotalMB": 8026,
                "load": [round(self._cpu / 40, 2), 0.71, 0.64]}

    def _demo_env(self):
        if self.model.startswith("710"):           # fanless, one internal supply
            return {"psus": [{"slot": "1", "state": "ok", "model": "PWR-250-AC", "watts": 38.0,
                              "capacity": 250.0, "inVolts": 230.0, "fan": None}],
                    "trays": [], "coolingKnown": True, "status": "coolingOk", "airflow": "", "ambient": 31.0}
        sp = 30 + (int(time.time()) // 60) % 3
        if self.model == "SWAG":                   # real SWAG names supplies/fans M/N
            ms = range(1, DEMO_SWAG_MEMBERS + 1)
            return {"psus": [{"slot": "%d/%d" % (m, i), "state": "ok" if (m, i) != (2, 2) else "powerLoss",
                              "model": "PWR-1050AC", "watts": 0.0 if (m, i) == (2, 2) else 160.0 + m * 9,
                              "capacity": 1050.0, "inVolts": 230.0, "temp": 30.0 + m,
                              "fan": {"status": "ok", "speed": 32.0}} for m in ms for i in (1, 2)],
                    "trays": [{"label": "%d/%d" % (m, i), "status": "ok",
                               "fans": [{"label": "%d/%d/1" % (m, i), "status": "ok", "speed": float(sp)}]}
                              for m in ms for i in (1, 2, 3)],
                    "coolingKnown": True, "status": "coolingOk", "airflow": "frontToBack", "ambient": 27.0}
        pm, pc = ("PWR-1021-AC-RED", 1050.0) if self.model == "720XP-48ZC2" else ("PWR-1900AC-F", 1900.0)
        return {"psus": [{"slot": "1", "state": "ok", "model": pm, "watts": 412.5,
                          "capacity": pc, "inVolts": 231.0, "temp": 38.0, "fan": {"status": "ok", "speed": 35.0}},
                         {"slot": "2", "state": "powerLoss", "model": pm, "watts": 0.0,
                          "capacity": pc, "inVolts": 0.0, "fan": {"status": "ok", "speed": 35.0}}],
                "trays": [{"label": str(i), "status": "ok" if i != 3 else "failed",
                           "fans": [{"label": "%d/1" % i, "status": "ok" if i != 3 else "failed",
                                     "speed": float(sp) if i != 3 else 0.0}]} for i in (1, 2, 3)],
                "coolingKnown": True, "status": "coolingOk", "airflow": "frontToBackAirflow", "ambient": 27.0}

    demo_boot = "EOS-4.32.2F.swi"
    demo_mgmt_ip = "192.0.2.10/24"
    demo_mgmt_old = None

    def mgmt_ip_change(self, user, password, ip, session, minutes):
        self.demo_mgmt_old, self.demo_mgmt_ip = self.demo_mgmt_ip, ip

    def mgmt_confirm(self, user, password, session):
        self.demo_mgmt_old = None
        self.unsaved = True

    def demo_mgmt_rollback(self):
        if self.demo_mgmt_old:
            self.demo_mgmt_ip, self.demo_mgmt_old = self.demo_mgmt_old, None

    def boot_image(self):
        return self.demo_boot

    def set_boot(self, user, password, name):
        # Demo only: mimic the image check a real switch does (seconds).
        try:
            time.sleep(min(30.0, max(0.0, float(os.environ.get("EOSVIEW_DEMO_BOOT_DELAY", "4")))))
        except ValueError:
            pass
        self.demo_boot = name

    def delete_image(self, user, password, name):
        os.remove(os.path.join(DEMO_FLASH, name))

    def mac_arp(self, ifname=None):
        macs, arp = [], []
        with self.lock:
            for p in self.ports.values():
                if p["status"] != "connected":
                    continue
                r = random.Random(p["name"])
                n = 4 if "UPLINK" in p["description"] else (2 if p["mode"] == "phone" or "PHONE" in p["description"] else 1)
                for i in range(n):
                    mac = "%02x%02x.%02x%02x.%02x%02x" % tuple(r.randrange(256) for _ in range(6))
                    vlan = p["accessVlan"] if p["mode"] == "access" else (p["nativeVlan"] or 1)
                    macs.append({"mac": mac, "vlan": vlan, "port": p["name"], "type": "dynamic"})
                    arp.append({"ip": "10.%d.%d.%d" % (vlan % 250, p["num"], 10 + i), "mac": mac,
                                "intf": "Vlan%d, %s" % (vlan, p["name"])})
        return macs, arp

    def arp_vrf(self, vrf):
        rows = [dict(a, vrf="default") for a in self.mac_arp()[1]]
        rows += [{"ip": "192.168.0.%d" % n, "mac": "001c.73%02x.%04x" % (n, n * 257), "intf": "Management1", "vrf": "MGMT"}
                 for n in (1, 2, 20)]
        rows += [{"ip": "172.16.10.%d" % n, "mac": "5254.00%02x.1a2b" % n, "intf": "Vlan100, Ethernet48", "vrf": "campus-dmz"}
                 for n in (1, 5)]
        return rows if vrf == "all" else [r for r in rows if r["vrf"] == vrf]

    def logs(self, lines):
        t0 = time.time() - 7200
        out = []
        for i, (n, ev) in enumerate([("Ethernet7", "ERRDISABLE-4-ERR_DISABLE: bpduguard error detected on Ethernet7."),
                                     ("Ethernet5", "LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet5, changed state to down"),
                                     ("Ethernet5", "LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet5, changed state to up"),
                                     ("", "SYS-5-CONFIG_I: Configured from console by admin on vty3 (10.0.0.5)"),
                                     ("Ethernet2", "POE-6-PD_CONNECTED: Ethernet2: PD connected, class 3"),
                                     ("Ethernet12", "LLDP-5-NEIGHBOR_NEW: LLDP neighbor with chassisId 0011.2233.4455 added on Ethernet12")]):
            out.append("%s campus-sw Ebra: %%%s" % (time.strftime("%b %d %H:%M:%S", time.localtime(t0 + i * 900)), ev))
        return "\n".join(out[-lines:]) + "\n"

    def cable_test(self, user, password, ifname):
        return {"command": "show interfaces %s phy diag cable (demo)" % ifname,
                "output": "Interface  Pair  Status   Length\n%s  A     Normal   23m\n%s  B     Normal   23m\n"
                          "%s  C     Open     12m\n%s  D     Normal   23m\n" % ((ifname,) * 4)}

    def _demo_mss_text(self):
        if getattr(self, "demo_mss_old", None) and time.time() > self.demo_mss_until:
            self.demo_mss, self.demo_mss_old = self.demo_mss_old, None     # timer ran out
        return getattr(self, "demo_mss", DEMO_MSS_CONFIG)

    def _demo_sys(self):
        if getattr(self, "demo_sys_old", None) and time.time() > self.demo_sys_until:
            self.demo_sys, self.demo_sys_old = self.demo_sys_old, None
        if not getattr(self, "demo_sys", None):
            st = json.loads(json.dumps(DEMO_SYS_STATE))
            st["hostname"] = "campus-sw-%s" % self.model.split("-")[0].lower()
            self.demo_sys = render_sys(st)
        return self.demo_sys

    def sys_read(self):
        return self._demo_sys()

    def login_banner(self):
        return parse_sys(self._demo_sys())["banner"]

    def show_text(self, cmd):
        if cmd == "show address locking table ipv4":
            return ("  IP Address     MAC Address      Interface   Installed   Expiration Time   Action\n"
                    "-------------- ---------------- ----------- ----------- ----------------- ------\n"
                    "  10.10.1.10     ba76.a467.7ff8   Et1         installed   in 0:41:57        permit\n"
                    "  10.10.3.10     0c1d.22aa.0101   Et3         installed   in 1:12:03        permit\n"
                    "  10.10.3.99     -                Et3         installed   -                 deny\n")
        return ("Interface   PAE    Port control  Status\n" +
                "\n".join("Et%-9d auth   auto          %s" % (i, "authorized" if i % 3 else "unauthorized") for i in range(1, 9))
                if cmd == "show dot1x all" else self._demo_addrlock_show() if cmd == "show address locking"
                else "demo output of: " + cmd + "\n")

    def _demo_addrlock_show(self):
        a = parse_addrlock(self._demo_sys())
        if not a["configured"]:
            return "IP Locking is inactive (not configured)\n"
        if a["disabled"]:
            return "IP Locking is inactive (disabled)\n"
        if not a["mode"]:
            return "IP Locking is inactive (no local or server interface)\n"
        return "IP Locking is active\nLease source: %s\n" % ("DHCP Lease Query" if a["mode"] == "query" else "DHCPACK packets")

    def ntp_status(self):
        srv = [x["host"] for x in parse_sys(self._demo_sys())["ntp"]["servers"]]
        if not srv:
            return {"line": "unsynchronised", "peers": []}
        peers = [{"host": h, "ip": "192.0.2.%d" % (10 + i), "condition": "sys.peer" if i == 0 else "candidate",
                  "stratum": 2 + i, "offset": 0.412 + i, "delay": 1.9 + i, "reach": 8 - 3 * i, "reachOf": 8}
                 for i, h in enumerate(srv[:4])]
        return {"line": "synchronised to NTP server (%s) at stratum 3" % peers[0]["ip"], "peers": peers}

    def pc_status(self):
        out = {}
        for pc in parse_portchannels(self._demo_sys()):
            act, ina = [], {}
            for m in pc["members"]:
                up = (self.ports.get(m["name"]) or {}).get("status") == "connected"
                if up:
                    act.append(m["name"])
                else:
                    ina[m["name"]] = "link down"
            out[pc["name"]] = {"active": act, "inactive": ina}
        return out

    def mlag_status(self):
        m = parse_mlag(self._demo_sys())
        if not m["configured"]:
            return {"state": "disabled", "negStatus": "", "peerLinkStatus": "", "localIntfStatus": ""}
        n = sum(1 for x in m["portChannels"] if x["mlag"] is not None)
        return {"state": "active", "negStatus": "connected", "peerLinkStatus": "up", "localIntfStatus": "up",
                "configSanity": "consistent", "domainId": m["domainId"], "peerAddress": m["peerAddress"],
                "mlagPorts": {"Disabled": 0, "Configured": 0, "Inactive": 0, "Active-partial": 0, "Active-full": n}}

    def support_bundle(self, user, password, case):
        import zipfile
        time.sleep(4)
        d = DEMO_FLASH
        os.makedirs(d, exist_ok=True)
        name = os.path.join(d, "support-bundle-%s%s-%s.zip" % (
            "campus-sw", "-" + case if case else "", time.strftime("%Y-%m-%d.%H%M")))
        with zipfile.ZipFile(name, "w") as z:
            z.writestr("show-tech-support.txt", "demo show tech-support\n" * 2000)
        return "Support bundle saved to flash:%s" % os.path.basename(name)

    def support_upload(self, user, password, name, url, vrf):
        time.sleep(3)
        if "fail" in url:
            raise EapiError("Error copying flash:%s to %s (demo: could not connect)" % (name, support_url_safe(url)))
        return "Copy completed successfully."

    def sys_preview(self, user, password, cmds, new_text, keep=()):
        import difflib
        old = self._demo_sys()
        new = demo_sys_apply(old, cmds)
        return "\n".join(difflib.unified_diff(old.splitlines(), new.splitlines(), "running-config", "session-config", lineterm=""))

    def sys_apply(self, user, password, cmds, session, minutes, new_text, keep=()):
        old = self._demo_sys()
        self.demo_sys_old, self.demo_sys = old, demo_sys_apply(old, cmds)
        self.demo_sys_until = time.time() + minutes * 60
        if not minutes:
            self.sys_confirm(user, password, session)

    def sys_confirm(self, user, password, session):
        self.demo_sys_old = None
        self.unsaved = True

    def swag_read(self):
        def nb(peer, member, role):
            return {"lldpSwagNeighborInfo": [{"interfaceId": peer, "swagInfo": {
                "member": member, "role": role,
                "sysdbConnected": True}}]}
        return {"lldp": {"lldpSwagMemberDetail": {
                    "1": {"lldpSwagNeighbors": {"Ethernet1/49": nb("Ethernet2/50", 2, "supervisorSwitch")}},
                    "2": {"lldpSwagNeighbors": {"Ethernet2/50": nb("Ethernet1/49", 1, "supervisorSwitch"),
                                                "Ethernet2/49": nb("Ethernet3/50", 3, "worker")}},
                    "3": {"lldpSwagNeighbors": {"Ethernet3/50": nb("Ethernet2/49", 2, "supervisorSwitch")}}}},
                "reach": {"reachabilityStatus": {m: {"reachability": {n: {"status": "reachable"}
                                                                      for n in "123" if n != m}} for m in "123"}},
                "summary": {"activeSupervisor": 1},
                "onboard": {"memberConfigs": {"1": {"localMemberId": 1, "backplaneChannels": {
                    "Backplane-Channel1/2": {"memberIntfs": {"Ethernet49": {}}, "peerMemberId": 2},
                    "Backplane-Channel1/3": {"memberIntfs": {"Ethernet50": {}}, "peerMemberId": 3}}}}}}

    def mss_errors(self):
        return []

    def mss_fieldsets_live(self):
        return {"IoT-Group": ["10.50.0.0/24", "10.50.1.0/24", "10.50.7.12/32"]}

    def mss_overrides(self):
        return [{"iface": k, "policy": v, "fallback": True} for k, v in
                sorted(self._demo_ovr().items(), key=lambda x: port_sort_key(x[0]))]

    def _demo_ovr(self):
        if getattr(self, "demo_ovr_old", None) is not None and time.time() > self.demo_mss_until:
            self.demo_ovr, self.demo_ovr_old = self.demo_ovr_old, None
        return getattr(self, "demo_ovr", {})

    def _demo_ovr_apply(self, cmds):
        d, cur = dict(self._demo_ovr()), None
        for c in cmds:
            if c.startswith("interface "):
                cur = c.split()[1]
            elif c.startswith("traffic-policy input ") and cur:
                d[cur] = c.split()[2]
            elif c == "no traffic-policy input" and cur:
                d.pop(cur, None)
        return d

    def mss_preview(self, user, password, cmds, text="", keep=()):
        import difflib
        if text is None:        # interface override change
            old, new = self._demo_ovr(), self._demo_ovr_apply(cmds)
            fmt = lambda d: sum([["interface " + k, "   traffic-policy input %s fallback traffic-policy none" % v]
                                 for k, v in sorted(d.items())], [])
            return "\n".join(difflib.unified_diff(fmt(old), fmt(new), "running-config", "session-config", lineterm=""))
        old = self._demo_mss_text().splitlines()
        new = text.splitlines()
        norm = lambda ls: [l.rstrip() for l in ls if l.strip() not in ("!", "end", "")]
        return "\n".join(difflib.unified_diff(norm(old), norm(new), "running-config", "session-config", lineterm=""))

    def mss_apply(self, user, password, cmds, session, minutes, text="", keep=()):
        if text is None:
            self.demo_ovr_old, self.demo_ovr = self._demo_ovr(), self._demo_ovr_apply(cmds)
            self.demo_mss_until = time.time() + minutes * 60
            if not minutes:
                self.mss_confirm(user, password, session)
            return
        self.demo_mss_old = self._demo_mss_text()
        self.demo_mss = text
        self.demo_mss_until = time.time() + minutes * 60
        if not minutes:
            self.mss_confirm(user, password, session)

    def mss_confirm(self, user, password, session):
        self.demo_mss_old = None
        self.demo_ovr_old = None
        self.unsaved = True

    def vrf_names(self):
        return sorted({"MGMT", "MSS", "default"} | set(parse_sys(self._demo_sys())["vrfList"]))

    def ip_routing(self):
        return [] if os.environ.get("EOSVIEW_DEMO_NO_ROUTING") else ["campus-dmz", "default"]

    def mss_clear(self, user, password):
        self._mss_n = 0

    def mss_read(self):
        self._mss_n = getattr(self, "_mss_n", 0) + random.randint(40, 400)
        n = self._mss_n
        st = {"trafficPolicies": {"POL1": {"source": "static", "input": {
            "configuredIntfs": [], "ipv4AppliedIntfs": ["Ethernet%d" % i for i in range(1, 25)],
            "configuredVni": []},
            "rules": [{"ruleString": "IOT-Devices", "actions": {"count": {"packetCount": n * 3, "byteCount": n * 3 * 410}}},
                      {"ruleString": "IOT-Devices-reverse", "actions": {"count": {"packetCount": n * 2, "byteCount": n * 2 * 980}}},
                      {"ruleString": "CAM-TO-NVR", "actions": {"count": {"packetCount": n * 9, "byteCount": n * 9 * 1200}}},
                      {"ruleString": "GUEST-BLOCK-CORP", "actions": {"count": {"packetCount": n // 7, "byteCount": n // 7 * 90}}},
                      {"ruleString": "REDIRECT-VLAN10-20-FW", "actions": {"count": {"packetCount": n, "byteCount": n * 640}}},
                      {"ruleString": "ipv4-all-default", "actions": {"countNamed": {"ipv4-all-default": {"packetCount": n * 40, "byteCount": n * 40 * 700}}}},
                      {"ruleString": "ipv6-all-default"}]}}}
        return self._demo_mss_text(), st

    def ssu_check(self):
        return ("No warnings or unsupported configuration found.\n" if self.has_poe else
                "Warning: spanning-tree portfast is not enabled on Ethernet13, Ethernet14\n")

    def agents(self):
        # demo: a few EOS agent names plus names of real processes in this container, so the
        # Restart button shows up in the Processes view
        return ["Lldp", "Stp", "Sysdb", "ProcMgr", "node", "chrome-headless", "python3"]

    def agent_restart(self, user, password, name):
        time.sleep(1)

    def reload(self, user, password, ssu=False):
        # Demo: look unreachable for a while, like a real restart (SSU is faster).
        try:
            secs = float(os.environ.get("EOSVIEW_DEMO_RELOAD_SECS", "25" if ssu else "40"))
        except ValueError:
            secs = 30.0
        self.demo_reloads = getattr(self, "demo_reloads", 0) + 1
        self.demo_down_until = time.time() + 3 + min(600.0, max(0.0, secs))
        self.started = time.time()
        m = re.search(r"(\d+\.\d+\.\d+\w*)", self.demo_boot)
        self.demo_eos = (m.group(1) if m else "?") + " (demo)"

    def clear_counters(self, user, password, ifname):
        with self.lock:
            if ifname not in self.ports:
                raise EapiError("Invalid interface %s" % ifname)
            for k in self.ports[ifname]["errors"]:
                self.ports[ifname]["errors"][k] = 0

    def port_config(self, ifname):
        with self.lock:
            p = self.ports.get(ifname)
            if not p:
                raise EapiError("Invalid interface %s" % ifname)
            c = p["cfg"]
            out = ["interface " + ifname]
            if p["description"]:
                out.append("   description " + p["description"])
            if not p["admin"]:
                out.append("   shutdown")
            if c["mtu"]:
                out.append("   mtu %d" % c["mtu"])
            if c.get("l2mtu"):
                out.append("   l2 mtu %d" % c["l2mtu"])
            if c["speed"] != "auto":
                out.append("   speed " + c["speed"])
            if p["mode"] == "routed":
                out.append("   no switchport")
                if c.get("vrf"):
                    out.append("   vrf " + c["vrf"])
                if c["ip"]:
                    out.append("   ip address " + c["ip"])
            elif p["mode"] == "phone":
                out.append("   switchport trunk native vlan %d" % (p["nativeVlan"] or 1))
                out.append("   switchport mode trunk phone")
                if p.get("phoneVlan"):
                    out.append("   switchport phone vlan %d" % p["phoneVlan"])
                if p["cfg"].get("phoneTagged") is not None:
                    out.append("   switchport phone trunk " + ("tagged" if p["cfg"]["phoneTagged"] else "untagged"))
            elif p["mode"] == "trunk":
                if p["nativeVlan"] and p["nativeVlan"] != 1:
                    out.append("   switchport trunk native vlan %d" % p["nativeVlan"])
                if p["trunkVlans"] not in ("ALL", "1-4094"):
                    out.append("   switchport trunk allowed vlan " + p["trunkVlans"])
                out.append("   switchport mode trunk")
            elif p["accessVlan"] != 1:
                out.append("   switchport access vlan %d" % p["accessVlan"])
            if c["poeDisabled"]:
                out.append("   poe disabled")
            if c["poeShutdown"]:
                out.append("   poe shutdown action " + c["poeShutdown"])
            for t in STORM_TYPES:
                if c["storm"].get(t):
                    out.append("   storm-control %s level %s" % (t, c["storm"][t]))
            for l in c.get("extra", []):
                out.append("   " + l)
            if c.get("addrLock"):
                out += ["   address locking"] + {
                    "on": ["      address-family ipv4"],
                    "guard": ["      address-family ipv4", "      locked-address ipv4 enforcement disabled"],
                    "off": ["      address-family ipv4 disabled", "      address-family ipv6 disabled"]}[c["addrLock"]]
            if c["portfast"]:
                out.append("   spanning-tree portfast")
            if c["bpduguard"]:
                out.append("   spanning-tree bpduguard enable")
            if c["rootguard"]:
                out.append("   spanning-tree guard root")
            return "\n".join(out) + "\n"

    def run_cli(self, user, password, lines, config, enable=True):
        res = []
        if config:
            self.unsaved = True
            cur, block = None, []
            for l in lines:
                if l.startswith("interface "):
                    cur = l
                    block.append(l)
                elif cur and l not in ("exit", "end"):
                    block.append(l)
            try:
                if block:
                    self.configure(user, password, block)
                res = [{"cmd": l, "output": ""} for l in lines]
                if not block:
                    res.append({"cmd": "", "output": "(demo) only interface commands are simulated"})
                return {"results": res, "error": None}
            except EapiError as e:
                return {"results": res, "error": str(e)}
        for l in lines:
            if l.startswith("show running-config interfaces "):
                out = self.port_config(l.split()[-1])
            elif l.startswith("show version"):
                out = ("Arista %s\nSoftware image version: 4.32.2F (demo)\nSerial number: JPE00DEMO01\n"
                       % self.model)
            elif l.startswith("show interfaces status"):
                out = "Port       Name                 Status       Vlan     Duplex Speed  Type\n" + "\n".join(
                    "%-10s %-20s %-12s %-8s full   %-6s %s" % (
                        short_if(p["name"]), p["description"][:20], p["status"],
                        "trunk" if p["mode"] == "trunk" else ("routed" if p["mode"] == "routed" else p["accessVlan"]),
                        "1G", p["type"])
                    for p in sorted(self.ports.values(), key=lambda p: port_sort_key(p["name"])))
            else:
                out = "(demo) '%s' is not simulated; on a switch the real output appears here" % l
            res.append({"cmd": l, "output": out})
        return {"results": res, "error": None}


# --------------------------------------------------------------------------
# EOS software upgrade (all steps are explicit user actions, privilege 15)
# --------------------------------------------------------------------------

_SWI_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.swi$")

_ARCH = {"i386": "i386", "i486": "i386", "i586": "i386", "i686": "i386", "x86": "i386",
         "x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}


def norm_arch(a):
    a = (a or "").strip().lower()
    return _ARCH.get(a, "arm" if a.startswith("arm") else a)


def swi_info(path):
    """Read the small 'version' file inside an EOS .swi (a zip archive). Only the zip
    directory and that one member are read, never the whole image."""
    try:
        with zipfile.ZipFile(path) as z:
            try:
                with z.open("version") as f:
                    txt = f.read(64 * 1024).decode("utf-8", "replace")
            except KeyError:
                return {"valid": False, "error": "no 'version' file inside: not an EOS image"}
    except (zipfile.BadZipFile, OSError, RuntimeError) as e:
        return {"valid": False, "error": "not a valid EOS image (%s)" % (str(e) or "bad zip")}
    kv = {}
    for line in txt.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return {"valid": True, "version": kv.get("SWI_VERSION", ""), "arch": kv.get("SWI_ARCH", ""),
            "flavor": kv.get("SWI_FLAVOR", "")}


SSU_MEMBERS = ("AsuPatchDb.py", "AsuPatchBase.py", "AsuPatchPkgs.tar.gz")


def swi_ssu_check(path):
    """(ok, reason) for 'reload fast-boot': EOS unpacks these members of the boot image
    first. Reads only them (tens of MB) and verifies their CRC, so a damaged image is
    caught here with a clear message instead of a bare '% AsuPatch failed'."""
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            missing = [m for m in SSU_MEMBERS if m not in names]
            if missing:
                return False, "the image has no SSU data (%s missing): this release cannot be " \
                              "installed with SSU, use a normal reload" % ", ".join(missing)
            for m in SSU_MEMBERS:
                with z.open(m) as f:
                    while f.read(1 << 20):
                        pass
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as e:
        return False, "the image is damaged or incomplete (%s). Verify its MD5 against " \
                      "arista.com and upload it again; do not boot it" % (str(e) or type(e).__name__)
    return True, ""


# Which EOS image architecture each hardware model takes. Sources: Arista "64Bit Images
# Readme" (2026-10-05) and the field notice on 4 GB / 8 GB SKUs. The restriction is enforced
# by EOS at boot time from 4.32.0F on; older releases run either image on these models.
# Entries match the model name exactly or as a prefix followed by "-" (airflow / PSU suffix).
ARCH_32, ARCH_64, ARCH_ARM = "32-bit", "64-bit", "ARM"
ARCH_FILE = {ARCH_32: "EOS-<version>.swi", ARCH_64: "EOS64-<version>.swi", ARCH_ARM: "EOSarm-<version>.swi"}
ARCH_ENFORCED_FROM = (4, 32, 0)

EOS_ONLY_32 = (   # 4 GB of RAM
    "CCS-710P-12", "CCS-710P-16P", "CCS-720DF-48Y-2F", "CCS-720DF-48Y-F", "CCS-720DP-24S-2F",
    "CCS-720DP-24S-F", "CCS-720DP-48S-2F", "CCS-720DP-48S-F", "CCS-720DT-24S-2F", "CCS-720DT-24S-F",
    "CCS-720XP-24Y6-F", "CCS-720XP-24Y6-R", "CCS-720XP-24ZY4-F", "CCS-720XP-48Y6-F", "CCS-720XP-48Y6-R",
    "CCS-720XP-48ZC2-F", "CCS-720XP-96ZC2-F", "CCS-722XPM-48Y4-F", "CCS-722XPM-48ZY8-F",
    "DCS-7010TX-48-DC-F", "DCS-7010TX-48-DC-R", "DCS-7010TX-48-F", "DCS-7010TX-48-R")
EOS_ONLY_64 = (   # 8 GB of RAM
    "CCS-720DT-24S-M-S", "CCS-720DT-48S", "CCS-720DF-48Y-M-S", "CCS-720DF-48Y-DC", "CCS-720DF-48Y-HVDC-2F",
    "CCS-720DP-24S-M-S", "CCS-720DP-48S-M-S", "CCS-720DP-24ZS", "CCS-720DP-48ZS", "CCS-720XDM-48T-6SY",
    "CCS-720XP-48TXH-2C-S", "CCS-720XP-96ZC2-M-S", "CCS-720XPM-48TH-6SY",
    "DCS-7010TX-48C",
    # 7050X3 models with 16 GB
    "DCS-7050CX3-32C", "DCS-7050SX3-48YC8C", "DCS-7050SX3-24YC4C", "DCS-7050SX3-48C8C")
# EOSarm image. The readme lists CCS-710XP-12TH-2S only as "64-bit", but it is an ARM system:
# 'show version' on a real one (EOS 4.37.0F) reports Architecture: aarch64.
EOS_ONLY_ARM = ("CCS-710XP-12TH-2S", "CCS-710XP-28TNH-2S", "CCS-710HXP-20TNH-4S", "CCS-710HXP-28TXH-4S")
# family rules, used when no exact model above matches: (regex, allowed, recommended)
EOS_ARCH_FAMILIES = (
    (r"^CCS-722", (ARCH_32,), ARCH_32),
    (r"^CCS-7(10|20)", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-7010TX", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-7050[A-Z]*X4", (ARCH_64,), ARCH_64),
    (r"^DCS-7050[A-Z]*X3", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-7060[A-Z]*X(5|6|E7)", (ARCH_64,), ARCH_64),
    (r"^DCS-7060[A-Z]*X4", (ARCH_32, ARCH_64), ARCH_64),
    (r"^DCS-7060[A-Z]*X2?(-|$)", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-7260[A-Z]*X3", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-7368X4", (ARCH_32, ARCH_64), ARCH_64),
    (r"^DCS-73(58X4|88X5)", (ARCH_64,), ARCH_64),
    (r"^DCS-7020[A-Z]*R4", (ARCH_64,), ARCH_64),
    (r"^DCS-7020[A-Z]*R(-|$)", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-728[09][A-Z]*R(3A|4)", (ARCH_64,), ARCH_64),
    (r"^DCS-7280[A-Z]*R[23]?[KM]*(-|$)", (ARCH_32, ARCH_64), ARCH_32),
    (r"^DCS-7170B", (ARCH_64,), ARCH_64),
    (r"^DCS-7170", (ARCH_32, ARCH_64), ARCH_64),
    (r"^(DCS-)?713[05]", (ARCH_64,), ARCH_64),
    (r"^AWE-7200R", (ARCH_64,), ARCH_64),
)
# not listed on purpose (the rule depends on chassis + line cards): 7300X3, 7320X, 7500R, 7800


def _ver_tuple(v):
    m = re.match(r"\s*(\d+)\.(\d+)(?:\.(\d+))?", v or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def arch_class(a):
    """SWI_ARCH / 'show version' architecture -> ARCH_32 / ARCH_64 / ARCH_ARM / ''"""
    a = norm_arch(a)
    return {"i386": ARCH_32, "x86_64": ARCH_64, "aarch64": ARCH_ARM, "arm": ARCH_ARM}.get(a, "")


def eos_arch_rule(model, version=""):
    """(allowed, recommended) image architectures for a hardware model and target EOS
    version, or None when the model is not in the table."""
    m = re.sub(r"^(CCS|DCS)-", "", (model or "").strip().upper())
    if not m:
        return None
    if not m.startswith("AWE-"):        # tolerate a missing or different CCS- / DCS- prefix
        m = ("CCS-" if re.match(r"7[125]\d([A-Z]|-|$)", m) else "DCS-") + m
    hit = lambda names: any(m == n or m.startswith(n + "-") for n in names)
    if hit(EOS_ONLY_ARM):
        return (ARCH_ARM,), ARCH_ARM
    v = _ver_tuple(version)
    enforced = v is None or v >= ARCH_ENFORCED_FROM
    if re.match(r"CCS-75\d", m):       # 750 chassis: 32-bit until 4.34.1F, 64-bit only from 4.34.2F
        return ((ARCH_64,) if v is None or v >= (4, 34, 2) else (ARCH_32, ARCH_64)), ARCH_64
    only = (ARCH_32,) if hit(EOS_ONLY_32) else (ARCH_64,) if hit(EOS_ONLY_64) else None
    if only:
        return (only if enforced else (ARCH_32, ARCH_64)), only[0]
    for rx, allowed, rec in EOS_ARCH_FAMILIES:
        if re.match(rx, m):
            return allowed, rec
    return None


# Memory decides 32-bit vs 64-bit (Arista 32/64-bit image guidance, from EOS 4.32.0F):
#   all 4 GB platforms (CCS and DCS)  -> 32-bit only
#   CCS platforms with 8 GB           -> 64-bit only
#   DCS platforms with 8 GB or more   -> 64-bit or 32-bit (64-bit recommended)
# The same hardware model is built with 4 GB and with 8 GB, so the RAM the switch reports
# in 'show version' (memTotal, kB) decides. It is slightly below the nominal size (a 4 GB
# system shows about 3.8-3.9 GB), so 6 GB is the dividing line. The model table above is
# only a fallback (memory not readable) and still marks the few DCS models that are 64-bit only.
MEM_64_MIN_KB = 6 * 1024 * 1024
_MEM_STRICT_RX = r"^CCS-"       # CCS with 8 GB or more: 64-bit only


def mem_kb(v):
    """'show version' memTotal (kB) -> int, 0 when missing or not a number (EOS releases differ)."""
    try:
        v = int(float(v))
    except (TypeError, ValueError):
        return 0
    return v if 512 * 1024 <= v <= 1024 * 1024 * 1024 else 0     # 512 MB .. 1 TB, else ignore


def demo_mem_kb(model):
    """Demo RAM: EOSVIEW_DEMO_MEM_KB, else what the Arista table implies for the model."""
    v = mem_kb(os.environ.get("EOSVIEW_DEMO_MEM_KB"))
    if v:
        return v
    r = eos_arch_rule(model)
    return 3956812 if r and r[0] == (ARCH_32,) else 8051340


def _gb(kb):
    """Nominal RAM size: the kernel reports a little less than is fitted (a 4 GB switch shows
    about 3.8 GB), so show the size it was built with: '4 GB', '8 GB', '16 GB' ..."""
    n = 1
    while n * 1048576 < kb * 1.0 and n < 4096:
        n *= 2
    return "%d GB" % n


def _ram(kb):
    return "%s of RAM" % _gb(kb)


def _norm_model(model):
    m = re.sub(r"^(CCS|DCS)-", "", (model or "").strip().upper())
    if m and not m.startswith("AWE-"):
        m = ("CCS-" if re.match(r"7[125]\d([A-Z]|-|$)", m) else "DCS-") + m
    return m


def _arch_by_memory(models, version, mem, running):
    """Decision from the switch itself (RAM and running architecture), or None."""
    v = _ver_tuple(version)
    enforced = v is None or v >= ARCH_ENFORCED_FROM
    later = "" if enforced else " (EOS releases before 4.32.0F still boot either image, but " \
                                "4.32.0F and later enforce this)"
    if arch_class(running) == ARCH_ARM:
        return {"allowed": [ARCH_ARM], "recommended": ARCH_ARM, "source": "switch",
                "text": "the ARM EOS image (%s)" % ARCH_FILE[ARCH_ARM],
                "why": "This switch runs ARM EOS now (architecture %s): it has an ARM processor "
                       "and boots only the ARM image." % running}
    if not mem or len(set(models)) > 1:
        return None
    m = _norm_model(models[0]) if models else ""
    if any(m == n or m.startswith(n + "-") for n in EOS_ONLY_ARM):
        return None     # ARM models are known by name
    if re.match(r"CCS-75\d", m):       # chassis: the rule depends on the release, not on RAM
        allowed, rec = eos_arch_rule(m, version)
        return {"allowed": list(allowed), "recommended": rec, "source": "table",
                "text": "the %s EOS image (%s)" % (rec, ARCH_FILE[rec]),
                "why": "This is a CCS-750 series chassis: from EOS 4.34.2F it boots only the 64-bit "
                       "image (older releases also run the 32-bit one)."}
    if mem < MEM_64_MIN_KB:
        return {"allowed": [ARCH_32] if enforced else [ARCH_32, ARCH_64], "recommended": ARCH_32,
                "source": "memory", "memTotalKB": mem,
                "text": "the 32-bit EOS image (%s)" % ARCH_FILE[ARCH_32],
                "why": "This switch has %s. The 64-bit EOS image needs 8 GB, so install the "
                       "32-bit image%s." % (_ram(mem), later)}
    table = eos_arch_rule(m, version)
    strict = re.match(_MEM_STRICT_RX, m) or (table and ARCH_32 not in table[0])
    both = not enforced or not strict
    return {"allowed": [ARCH_32, ARCH_64] if both else [ARCH_64], "recommended": ARCH_64,
            "source": "memory", "memTotalKB": mem,
            "text": "the 64-bit EOS image (%s)" % ARCH_FILE[ARCH_64],
            "why": ("This switch has %s, enough for the 64-bit image, which Arista "
                    "recommends here; the 32-bit image is also supported%s." % (
                        _ram(mem), later or (" (DCS switches with 8 GB or more run both)" if m.startswith("DCS-") else ""))) if both else
                   ("This switch has %s. From EOS 4.32.0F %s boots only the 64-bit EOS "
                    "image, so install the 64-bit image." % (_ram(mem), "a CCS switch with 8 GB"
                    if re.match(_MEM_STRICT_RX, m) else "this model"))}


def arch_need(models, version="", mem=0, running=""):
    """What to install on this switch: {"allowed": [...], "recommended": str, "text": str,
    "why": str, "source": "memory" | "switch" | "table"} or None when nothing is known.
    The switch's own RAM and running architecture decide; the Arista model table is only
    the fallback when those cannot be read (all stack members must accept the image)."""
    models = sorted(set(x for x in models or [] if x))
    names = ", ".join(models[:3]) + (" ..." if len(models) > 3 else "")
    got = _arch_by_memory(models, version, mem_kb(mem), running)
    if got:
        got["models"] = names
        return got
    rules = [(m, eos_arch_rule(m, version)) for m in models]
    if not rules or any(r is None for m, r in rules):
        return None
    allowed = [a for a in (ARCH_32, ARCH_64, ARCH_ARM) if all(a in r[0] for m, r in rules)]
    src = "the RAM size could not be read from the switch, so this comes from Arista's model list" \
        if not mem_kb(mem) else "taken from Arista's model list"
    if not allowed:
        return {"allowed": [], "recommended": "", "models": names, "source": "table",
                "text": "the members of this stack need different image architectures (%s)" % names,
                "why": "Arista's model list gives different image types for these members."}
    recs = set(r[1] for m, r in rules)
    rec = recs.pop() if len(recs) == 1 and next(iter(recs)) in allowed else allowed[0]
    if len(allowed) == 1:
        text = "the %s EOS image (%s)" % (allowed[0], ARCH_FILE[allowed[0]])
        why = "%s takes only the %s image (%s)." % (names, allowed[0], src)
    else:
        text = "the %s EOS image (%s)" % (rec, ARCH_FILE[rec])
        why = "%s takes the %s image; Arista recommends %s (%s)." % (names, " or ".join(allowed), rec, src)
    if len(models) > 1:
        why = "Every stack member must accept the image: " + why
    return {"allowed": allowed, "recommended": rec, "models": names, "text": text, "why": why,
            "source": "table"}


def swi_compat(info, running_arch, models=None, mem=0):
    """(ok, reason): ok is True (may boot), False (must not boot) or None (unknown).
    With known hardware the switch's RAM (or, as a fallback, the Arista model table)
    decides; otherwise the image must have the architecture the switch runs now."""
    if not info.get("valid"):
        return False, info.get("error", "not a valid EOS image")
    img, run = arch_class(info.get("arch")), arch_class(running_arch)
    need = arch_need(models, info.get("version", ""), mem, running_arch) if models else None
    if need and img:
        if img not in need["allowed"]:
            return False, "%s image, but this switch needs %s. %s" % (img, need["text"], need["why"])
        why = "%s image, supported on %s" % (img, need["models"])
        if need.get("memTotalKB"):
            why += " (%s RAM)" % _gb(need["memTotalKB"])
        if run and img != run and len(need["allowed"]) == 1:
            return True, why + "; the switch runs %s EOS now, but from EOS 4.32.0F this " \
                               "hardware boots only the %s image" % (run, img)
        if run and img != run:      # both are supported: changing is the admin's decision
            return None, why + ", but the switch runs %s EOS now: this changes the architecture. " \
                               "Arista recommends %s here; review memory use before migrating" % (
                                   run, need["recommended"])
        if img != need["recommended"]:
            why += "; Arista recommends %s on this platform" % need["recommended"]
        return True, why
    if not img or not run:
        return None, "could not determine the %s architecture" % ("image" if not img else "switch")
    if img != run:
        return False, "image is built for %s but this switch runs %s EOS" % (info.get("arch"), running_arch)
    return True, "%s image, matches the switch" % info.get("arch")


SET_BOOT_TIMEOUT = 600                    # 'boot system' checks the image: slow on 4 GB switches
UPLOAD_RESERVE = 64 * 1024 * 1024        # keep this much flash free after an upload
UPLOAD_IDLE_TIMEOUT = 180                 # seconds without data before an upload is dropped


def valid_image_name(name):
    if not isinstance(name, str) or not _SWI_RE.match(name) or ".." in name:
        raise ValueError("image name must look like EOS-4.33.1F.swi")
    return name


def cvp_managed():
    """TerminAttr running = streaming to CloudVision (image changes should go through CVP)."""
    try:
        for pid in os.listdir("/proc"):
            if pid.isdigit():
                try:
                    with open("/proc/%s/comm" % pid) as f:
                        if f.read().strip() == "TerminAttr":
                            return True
                except OSError:
                    pass
    except OSError:
        pass
    return False


class Software:
    def __init__(self, flash_dir, fake_capacity=None):
        self.dir = flash_dir
        self.fake_capacity = fake_capacity      # demo: pretend flash size
        self.lock = threading.Lock()
        self.uploading = None
        self._hash = {}
        self._info = {}
        self.hash_lock = threading.Lock()
        try:   # an upload interrupted by a restart must not keep using flash space
            os.remove(os.path.join(flash_dir, ".eosview-upload.part"))
        except OSError:
            pass

    def path(self, name):
        return os.path.join(self.dir, valid_image_name(name))

    def info(self, name):
        p = self.path(name)
        st = os.stat(p)
        key = (name, st.st_size, int(st.st_mtime))
        v = self._info.get(key)
        if v is None:
            if len(self._info) > 32:
                self._info.clear()
            v = self._info[key] = swi_info(p)
        return v

    def check(self, name, running_arch, models=None, mem=0):
        info = self.info(name)
        ok, why = swi_compat(info, running_arch, models, mem)
        return dict(info, compat=ok, why=why)

    def images(self, running_arch=None, models=None, mem=0):
        out = []
        try:
            for n in sorted(os.listdir(self.dir)):
                if _SWI_RE.match(n):
                    st = os.stat(os.path.join(self.dir, n))
                    e = {"name": n, "size": st.st_size, "mtime": int(st.st_mtime)}
                    if running_arch is not None and n != self.uploading_name():
                        e.update(self.check(n, running_arch, models, mem))
                    out.append(e)
        except OSError:
            pass
        return out

    def uploading_name(self):
        u = self.uploading
        return u.get("name") if isinstance(u, dict) else u

    def space(self):
        if self.fake_capacity:
            used = sum(i["size"] for i in self.images()) + 1200 * 1024 * 1024
            return {"total": self.fake_capacity, "free": max(0, self.fake_capacity - used)}
        st = os.statvfs(self.dir)
        return {"total": st.f_blocks * st.f_frsize, "free": st.f_bavail * st.f_frsize}

    def checksum(self, name):
        p = self.path(name)
        st = os.stat(p)
        key = (name, st.st_size, int(st.st_mtime))
        if key in self._hash:
            return self._hash[key]
        if not self.hash_lock.acquire(False):
            raise ValueError("another checksum is being computed, try again in a moment")
        try:
            return self._checksum(p, key)
        finally:
            self.hash_lock.release()

    def _checksum(self, p, key):
        if key not in self._hash:
            md5, sha = hashlib.md5(), hashlib.sha512()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    md5.update(chunk)
                    sha.update(chunk)
            self._hash[key] = {"md5": md5.hexdigest(), "sha512": sha.hexdigest()}
        return self._hash[key]

    def precheck(self, name, length):
        """Everything that would refuse an upload, checked before the browser sends the
        body: a refusal in the middle of a 1 GB body reaches the browser only as a reset."""
        valid_image_name(name)
        if length <= 0:
            raise ValueError("empty upload")
        if os.path.exists(os.path.join(self.dir, name)):
            raise ValueError("%s already exists on flash" % name)
        need = length + UPLOAD_RESERVE
        free = self.space()["free"]
        if need > free:
            raise ValueError("not enough flash space: image %d MB, free %d MB (keep %d MB spare)" % (
                length >> 20, free >> 20, UPLOAD_RESERVE >> 20))
        u = self.uploading
        if u:
            raise ValueError("another upload is in progress (%s by %s)" % (u.get("name"), u.get("user")))

    def upload(self, rfile, name, length, user):
        """Stream the request body to flash (never held in memory), hashing on the way."""
        self.precheck(name, length)
        dest = os.path.join(self.dir, name)
        if not self.lock.acquire(False):
            raise ValueError("another upload is in progress")
        tmp = os.path.join(self.dir, ".eosview-upload.part")
        try:
            self.uploading = {"name": name, "size": length, "done": 0, "user": user}
            md5, sha = hashlib.md5(), hashlib.sha512()
            left = length
            with open(tmp, "wb") as f:
                while left > 0:
                    try:
                        chunk = rfile.read(min(1 << 20, left))
                    except (OSError, ssl.SSLError) as e:
                        raise ConnectionResetError("upload of %s stopped after %d of %d MB: %s" % (
                            name, (length - left) >> 20, length >> 20, e or type(e).__name__))
                    if not chunk:
                        raise ConnectionResetError("upload of %s stopped after %d of %d MB: browser closed "
                                                   "the connection (cancelled or network)" % (
                                                       name, (length - left) >> 20, length >> 20))
                    f.write(chunk)
                    md5.update(chunk)
                    sha.update(chunk)
                    left -= len(chunk)
                    self.uploading["done"] = length - left
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp, dest)
            st = os.stat(dest)
            sums = {"md5": md5.hexdigest(), "sha512": sha.hexdigest()}
            self._hash[(name, st.st_size, int(st.st_mtime))] = sums
            sys.stderr.write("eosview software upload by %s: %s (%d bytes, md5 %s)\n" % (
                user, name, length, sums["md5"]))
            return dict(sums, name=name, size=length)
        finally:
            self.uploading = None
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            self.lock.release()


def _mac_hex(s):
    return re.sub(r"[^0-9a-f]", "", s.lower())


def search_mac_ip(q, macs, arp):
    """Find where a MAC (any notation, or its last digits) or an IPv4 address is connected."""
    q = q.strip()
    if len(q) < 3:
        raise ValueError("type at least 3 characters of a MAC or IP address")
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{0,3}){0,3}$", q))
    by_mac = {}
    for m in macs:
        by_mac.setdefault(_mac_hex(m["mac"]), []).append(m)
    out = []
    if is_ip:
        for a in arp:
            if a["ip"].startswith(q):     # also 10.0.0.1 -> 10.0.0.1x while typing
                hits = by_mac.get(_mac_hex(a["mac"])) or [{"vlan": None, "port": "", "type": ""}]
                for m in hits:
                    out.append({"ip": a["ip"], "mac": a["mac"], "vlan": m["vlan"], "port": m["port"],
                                "type": m["type"], "via": a["intf"]})
    else:
        h = _mac_hex(q)
        if len(h) < 3:
            raise ValueError("not a MAC or IP address")
        ips = {}
        for a in arp:
            ips.setdefault(_mac_hex(a["mac"]), []).append(a["ip"])
        for key, ms in by_mac.items():
            if h in key:
                for m in ms:
                    out.append({"ip": ", ".join(ips.get(key, [])), "mac": m["mac"], "vlan": m["vlan"],
                                "port": m["port"], "type": m["type"], "via": ""})
    if is_ip:       # exact address first, then in address order
        out.sort(key=lambda x: (x["ip"] != q, tuple(int(p) if p.isdigit() else 0 for p in x["ip"].split("."))))
    return {"results": out[:200], "total": len(out), "kind": "ip" if is_ip else "mac"}


def vlan_commands(body, state):
    action = body.get("action")
    try:
        vid = int(body.get("id"))
    except (TypeError, ValueError):
        raise ValueError("VLAN id must be a number")
    if not 1 <= vid <= 4094:
        raise ValueError("VLAN id must be 1-4094")
    name = str(body.get("name") or "").strip()
    if name and not re.match(r"^[A-Za-z0-9_.:/-]{1,32}$", name):
        raise ValueError("VLAN name: letters, digits and _ . : / - only, max 32")
    exists = any(v["id"] == vid for v in state.get("vlans", []))
    if action == "create":
        if exists:
            raise ValueError("VLAN %d already exists" % vid)
        return ["vlan %d" % vid] + (["name " + name] if name else []) + ["exit"]
    if not exists:
        raise ValueError("VLAN %d does not exist" % vid)
    if action == "rename":
        return ["vlan %d" % vid, "name " + name if name else "no name", "exit"]
    if action == "delete":
        if vid == 1:
            raise ValueError("VLAN 1 cannot be deleted")
        return ["no vlan %d" % vid]
    raise ValueError("unknown action")


def match_checksum(sums, expected):
    """expected is optional; md5 (32 hex) or sha512 (128 hex) detected by length."""
    e = (expected or "").strip().lower()
    if not e:
        return None
    if re.match(r"^[0-9a-f]{32}$", e):
        return e == sums["md5"]
    if re.match(r"^[0-9a-f]{128}$", e):
        return e == sums["sha512"]
    raise ValueError("checksum must be an MD5 (32 hex) or SHA-512 (128 hex) value")


# --------------------------------------------------------------------------
# Input validation -> EOS commands
# --------------------------------------------------------------------------

_IFNAME_RE = re.compile(r"^Ethernet\d{1,3}(/\d{1,2}){0,2}$")
_VLANLIST_RE = re.compile(r"^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$")


def _vlan(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise ValueError("VLAN must be a number")
    if not 1 <= v <= 4094:
        raise ValueError("VLAN must be 1-4094")
    return v


SPEEDS = ("auto", "100full", "1000full", "2.5gfull", "5gfull", "10gfull", "25gfull")


def parse_cli(text):
    lines = []
    for raw in str(text).replace("\r", "").split("\n"):
        l = raw.rstrip()
        if not l.strip() or l.strip().startswith("!"):
            continue
        if len(l) > 500 or any(ord(c) < 32 and c != "\t" for c in l):
            raise ValueError("invalid characters or line too long")
        lines.append(l.strip())
    if not lines:
        raise ValueError("no commands")
    if len(lines) > 200:
        raise ValueError("max 200 lines per run")
    return lines


_VRF_READD_RE = re.compile(r"^(ip address |ipv6 address |ipv6 enable$|ip virtual-router address |ipv6 virtual-router address )")


def vrf_readd_lines(cfg_text, skip_primary=False):
    """Address lines EOS removes when an interface moves to another VRF ('vrf NAME' clears
    them): they are sent again right after the VRF command."""
    out = []
    for l in (cfg_text or "").splitlines():
        l = l.strip()
        if not _VRF_READD_RE.match(l) or len(l) > 120 or not re.match(r"^[\w .:/-]+$", l):
            continue
        if skip_primary and l.startswith("ip address ") and (skip_primary == "all" or not l.endswith(" secondary")):
            continue
        out.append(l)
    return out[:40]


def vrf_lockout(cfg_text, local_ip):
    """True when EOSView is reached through an address on this interface."""
    local_ip = (local_ip or "").replace("::ffff:", "")
    for l in (cfg_text or "").splitlines():
        w = l.split()
        if w[:2] in (["ip", "address"], ["ipv6", "address"]) and len(w) >= 3 and w[2].split("/")[0] == local_ip:
            return True
    return False


def vrf_move_commands(cmds, ch, cfg_text, local_ip):
    """Port form: add back the addresses a VRF change removes, and refuse to move the
    interface EOSView itself is reached through (no rollback timer on the port form)."""
    if vrf_lockout(cfg_text, local_ip):
        raise ValueError("you are connected to EOSView through this interface: moving it to another VRF "
                         "would cut you off. Use Global Config > IP routing > Interfaces, which has a rollback timer")
    i = next(n for n, c in enumerate(cmds) if c == "no vrf" or c.startswith("vrf "))
    if i + 1 < len(cmds) and (cmds[i + 1].startswith("ip address ") or cmds[i + 1] == "no ip address"):
        i += 1
    return cmds[:i + 1] + vrf_readd_lines(cfg_text, skip_primary=("all" if not str(ch["ip"]).strip() else True) if "ip" in ch else False) + cmds[i + 1:]


MIRROR_WAIT_S = 30      # seconds to wait for EOS to program the capture mirror session


def parse_recirc(text):
    """Recirculation channels in the running-config: mirror to the CPU on 720XP needs one with
    'switchport recirculation features cpu-mirror' and at least one member port
    ('traffic-loopback source system device mac' + 'channel-group recirculation N')."""
    ch, members, block = {}, {}, ""
    for l in (text or "").splitlines():
        if l[:1] != " ":
            block = l.strip()
            m = re.match(r"^interface recirc-channel\s*(\d+)$", block, re.I)
            if m:
                ch.setdefault(m.group(1), {"name": "Recirc-Channel" + m.group(1), "num": int(m.group(1)), "cpuMirror": False})
            continue
        t = l.strip()
        m = re.match(r"^interface recirc-channel\s*(\d+)$", block, re.I)
        if m and t.startswith("switchport recirculation features") and "cpu-mirror" in t.split():
            ch[m.group(1)]["cpuMirror"] = True
        m2 = re.match(r"^channel-group recirculation (\d+)", t)
        if m2 and block.startswith("interface Ethernet"):
            members.setdefault(m2.group(1), []).append(block[10:])
    out = []
    for k, c in sorted(ch.items(), key=lambda x: int(x[0])):
        c["members"] = members.get(k, [])[:16]
        out.append(c)
    return {"channels": out, "ready": any(c["cpuMirror"] and c["members"] for c in out)}


def recirc_cpu_needed(model):
    """Models where mirror to the CPU needs a cpu-mirror recirculation channel (720XP: seen on
    720XP-48ZC2 EOS 4.37.0F)."""
    return "720XP" in str(model or "").upper()


def build_commands(req):
    """Turn a validated JSON request into EOS CLI commands.
    Only a fixed allow-list of interface commands can be produced."""
    ifaces = req.get("interfaces") or []
    if not isinstance(ifaces, list) or not ifaces or len(ifaces) > 128:
        raise ValueError("no interfaces selected")
    for n in ifaces:
        if not isinstance(n, str) or not _IFNAME_RE.match(n):
            raise ValueError("invalid interface name")
    ch = req.get("changes") or {}
    cmds = []
    if ch.get("bounce"):
        cmds += ["shutdown", "no shutdown"]
    if "shutdown" in ch:
        cmds.append("shutdown" if ch["shutdown"] else "no shutdown")
    if "description" in ch:
        d = str(ch["description"])
        if len(d) > 240 or any(ord(c) < 32 or ord(c) > 126 for c in d):
            raise ValueError("description: printable ASCII only, max 240 chars")
        d = d.strip()
        cmds.append("description " + d if d else "no description")
    if "speed" in ch:
        if ch["speed"] not in SPEEDS:
            raise ValueError("unsupported speed")
        cmds.append("speed " + ch["speed"])
    if "mode" in ch:
        if ch["mode"] not in ("access", "trunk", "routed", "phone"):
            raise ValueError("mode must be access, trunk, phone or routed")
        if ch["mode"] == "routed":
            cmds.append("no switchport")
        elif ch["mode"] == "phone":
            cmds.append("switchport")      # mode is set after the VLANs (Arista's order)
        else:
            cmds += ["switchport", "switchport mode " + ch["mode"]]
    if "vrf" in ch:
        v = str(ch["vrf"] or "").strip()
        if v and v != "default" and not _SYS_VRF_RE.match(v):
            raise ValueError("VRF name: starts with a letter; letters, digits, '_', '-' and '.'")
        if len(ifaces) != 1:
            raise ValueError("move one port at a time to another VRF")
        cmds.append("vrf " + v if v and v != "default" else "no vrf")
    if "ip" in ch:
        v = str(ch["ip"]).strip()
        if v:
            try:
                ipi = ipaddress.IPv4Interface(v)
            except ValueError:
                raise ValueError("IP address must look like 10.1.1.1/24")
            if "/" not in v:
                raise ValueError("IP address needs a prefix length, e.g. /24")
            cmds.append("ip address %s" % ipi.with_prefixlen)
        else:
            cmds.append("no ip address")
    if "mtu" in ch:
        if ch["mtu"] in ("", None):
            cmds.append("no mtu")
        else:
            try:
                m = int(ch["mtu"])
            except (TypeError, ValueError):
                raise ValueError("MTU must be a number")
            if not 68 <= m <= 9214:
                raise ValueError("MTU must be 68-9214")
            cmds.append("mtu %d" % m)
    if "l2mtu" in ch:
        if ch["l2mtu"] in ("", None):
            cmds.append("no l2 mtu")
        else:
            try:
                m = int(ch["l2mtu"])
            except (TypeError, ValueError):
                raise ValueError("L2 MTU must be a number")
            if not 68 <= m <= 10240:
                raise ValueError("L2 MTU must be 68-10240 (the switch may allow less)")
            cmds.append("l2 mtu %d" % m)
    if "accessVlan" in ch:
        cmds.append("switchport access vlan %d" % _vlan(ch["accessVlan"]))
    if "nativeVlan" in ch:
        cmds.append("switchport trunk native vlan %d" % _vlan(ch["nativeVlan"]))
    if "phoneVlan" in ch:
        cmds.append("switchport phone vlan %d" % _vlan(ch["phoneVlan"]))
    if ch.get("mode") == "phone":
        cmds.append("switchport mode trunk phone")
    if "phoneTagged" in ch:
        cmds.append("switchport phone trunk " + ("tagged" if ch["phoneTagged"] else "untagged"))
    # port security (MAC limit)
    if "psec" in ch:
        cmds.append("switchport port-security" if ch["psec"] else "no switchport port-security")
    if "psecMax" in ch:
        if ch["psecMax"] in ("", None):
            cmds.append("no switchport port-security mac-address maximum")
        else:
            try:
                n = int(ch["psecMax"])
            except (TypeError, ValueError):
                n = 0
            if not 1 <= n <= 1000:
                raise ValueError("port-security maximum MAC addresses: 1-1000")
            cmds.append("switchport port-security mac-address maximum %d" % n)
    if "psecViolation" in ch:
        if ch["psecViolation"] == "protect":
            cmds.append("switchport port-security violation protect")
        elif ch["psecViolation"] == "shutdown":
            cmds.append("no switchport port-security violation")
        else:
            raise ValueError("port-security violation is shutdown or protect")
    # 802.1X / MAB (global 'dot1x system-auth-control' and RADIUS are not managed here)
    if "dot1xControl" in ch:
        v = ch["dot1xControl"]
        if v in ("", "off"):
            cmds += ["no dot1x port-control", "no dot1x pae authenticator"]
        elif v in DOT1X_CONTROL:
            cmds += ["dot1x pae authenticator", "dot1x port-control " + v]
        else:
            raise ValueError("unknown 802.1X port-control")
    if "dot1xHostMode" in ch:
        v = ch["dot1xHostMode"]
        if v in ("", None):
            cmds.append("no dot1x host-mode")
        elif v in DOT1X_HOSTMODES:
            cmds.append("dot1x host-mode " + v)
        else:
            raise ValueError("unknown 802.1X host mode")
    if "dot1xMab" in ch:
        cmds.append("dot1x mac based authentication" if ch["dot1xMab"] else "no dot1x mac based authentication")
    if "dot1xReauth" in ch:
        cmds.append("dot1x reauthentication" if ch["dot1xReauth"] else "no dot1x reauthentication")
    cmds += _d1x_opt_cmds(ch)
    if "addrLock" in ch:
        v, was = ch["addrLock"], ch.get("addrLockWas")
        if v not in ("", "on", "guard", "off"):
            raise ValueError("unknown address locking setting")
        sub = {"": ["default address-family ipv4"], "on": ["address-family ipv4"], "guard": ["address-family ipv4"],
               "off": ["address-family ipv4 disabled", "address-family ipv6 disabled"]}[v]
        if v != "off" and was == "off":       # the exclusion also covered IPv6
            sub.append("default address-family ipv6")
        sub.append(("" if v == "guard" else "no ") + "locked-address ipv4 enforcement disabled")
        cmds += ["address locking"] + sub + ["exit"]
    if "trunkVlans" in ch:
        v = str(ch["trunkVlans"]).replace(" ", "")
        if v.lower() in ("all", ""):
            v = "all"
        elif not _VLANLIST_RE.match(v) or any(not 1 <= int(x) <= 4094 for x in re.split(r"[,-]", v)):
            raise ValueError("allowed VLANs: e.g. 10,20,30-40 or all")
        cmds.append("switchport trunk allowed vlan " + v)
    for key, on, off in (("portfast", "spanning-tree portfast", "no spanning-tree portfast"),
                         ("bpduguard", "spanning-tree bpduguard enable", "no spanning-tree bpduguard"),
                         ("rootguard", "spanning-tree guard root", "no spanning-tree guard"),
                         ("poe", "no poe disabled", "poe disabled")):
        if key in ch:
            cmds.append(on if bool(ch[key]) else off)
    storm = dict(ch.get("storm") or {})
    if "stormBroadcast" in ch:                  # older clients
        storm["broadcast"] = ch["stormBroadcast"]
    for t, v in storm.items():
        if t not in STORM_TYPES:
            raise ValueError("unknown storm-control type %r" % t)
        v = str(v).strip()
        if v == "":
            cmds.append("no storm-control " + t)
            continue
        try:
            f = float(v)
        except ValueError:
            raise ValueError("storm-control %s level is a percentage, e.g. 1 or 0.5" % t)
        if not 0.01 <= f <= 100:
            raise ValueError("storm-control %s level must be 0.01-100" % t)
        cmds.append("storm-control %s level %s" % (t, "%g" % f))
    if "poeShutdown" in ch:
        v = ch["poeShutdown"]
        if v in ("", None):
            cmds.append("no poe shutdown action")
        elif v in POE_SHUTDOWN:
            cmds.append("poe shutdown action " + v)
        else:
            raise ValueError("PoE shutdown action is maintain or power-off")
    if not cmds:
        raise ValueError("nothing to change")
    # Optional: create VLANs that do not exist yet (only when the user ticked it).
    out = []
    cv = req.get("createVlans")
    if cv:
        ids = str(cv.get("vlans", "")).replace(" ", "")
        if not _VLANLIST_RE.match(ids) or any(not 1 <= int(x) <= 4094 for x in re.split(r"[,-]", ids)):
            raise ValueError("VLANs to create: e.g. 50 or 50,60-62")
        out.append("vlan " + ids)
        name = str(cv.get("name") or "").strip()
        if name:
            if not re.match(r"^[A-Za-z0-9_.-]{1,32}$", name):
                raise ValueError("VLAN name: letters, digits, _ . - (max 32)")
            out.append("name " + name)
        out.append("exit")
    # One block per interface: unambiguous on every EOS release.
    for n in ifaces:
        out += ["interface " + n] + cmds
    return out


# --------------------------------------------------------------------------
# MSS (Multi-Domain Segmentation Services): traffic-policies view
# --------------------------------------------------------------------------

MSS_MIN_EOS = (4, 33, 2)          # Arista's minimum release for MSS
MSS_MULTICHIP_MIN_EOS = (4, 34, 2)  # multi-chip SKUs (720XP-96ZC2, 720XP-48TXH-2C-S, 722XPM-48ZY8)
# Platform families that support MSS (Arista MSS platform list, 2026-11), matched on
# the model key ('CCS-720XP-48ZC2-F' -> '720XP-48ZC2'): 720DP, 720DT, 720DF, 720XP,
# 720XPM, 722XPM, 750 series (755 / 758), 7010TX, 7050X3, 7280R3 / R3A, 7289R3A and
# the 7500R3 / 7800R3 modular chassis.
MSS_PLATFORM_RES = tuple(re.compile(x) for x in (
    r"^720(DP|DT|DF|XP|XPM)(-|$)", r"^722XPM(-|$)", r"^75[058]\b", r"^7010TX(-|$)",
    r"^7050[A-Z]*X3(-|$)", r"^7280[A-Z]*R3A?[A-Z]?(-|$)", r"^7289R3A", r"^7[58]\d\dR3"))
MSS_EXCLUDED = ("720DP-24S", "720DT-24S", "7280SR3-40YC6", "7280SR3E-40YC6", "7280TR3-40C6")
MSS_MULTICHIP = ("720XP-96ZC2", "720XP-48TXH-2C", "722XPM-48ZY8")
MSS_MAX_BYTES = 4 * 1024 * 1024   # per command; a policy with thousands of rules still fits


def eos_tuple(v):
    """'4.35.3F-46782207.4353F' -> (4, 35, 3); () when it cannot be read."""
    m = re.match(r"\s*(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else ()


def mss_support(model, eos):
    """(ok, reason). Platform list from Arista's MSS deployment guide."""
    key, ver = model_key(model), eos_tuple(eos)
    if any(key == x or key.startswith(x + "-") for x in MSS_EXCLUDED):
        return False, "%s does not support MSS (excluded on Arista's MSS platform list)" % key
    if not any(r.match(key) for r in MSS_PLATFORM_RES):
        return False, ("MSS is supported on 720DP/DT/DF, 720XP, 720XPM, 722XPM, 750, 7010TX, 7050X3, "
                       "7280R3/R3A, 7289R3A and 7500R3/7800R3 (this is %s)" % (key or "an unknown model"))
    if not ver:
        return False, "could not read the EOS version"
    need = MSS_MIN_EOS
    if any(key.startswith(x) for x in MSS_MULTICHIP):
        need = max(need, MSS_MULTICHIP_MIN_EOS)
    if ver < need:
        return False, "the MSS page needs EOS %s or later (this switch runs %s)" % (
            ".".join(map(str, need)), eos)
    return True, ""


# Strata (Broadcom) platforms need 'ip routing' and the transforms line before MSS works
# (Arista MSS / ZTX traffic-mapper configuration guide)
MSS_STRATA_RES = tuple(re.compile(x) for x in (
    r"^7050[A-Z]*X3(-|$)", r"^720(DP|DT|DF|XP|XPM)(-|$)", r"^722XPM(-|$)", r"^7010TX(-|$)"))


def mss_strata(state):
    models = list((state.get("memberModels") or {}).values()) or [(state.get("system") or {}).get("model", "")]
    return any(any(r.match(model_key(m)) for r in MSS_STRATA_RES) for m in models)


def mss_support_state(state, eos):
    """mss_support for the running switch. A Switch Aggregation Group is judged by its
    members' models (from show inventory): every member must support MSS."""
    system = state.get("system") or {}
    members = state.get("memberModels") or {}
    # A modular chassis (750 series) is judged by its chassis model; its "members" are
    # linecards (750X-...-LC) that are not on the platform list by themselves.
    if not members or state.get("modular"):
        return mss_support(system.get("model", ""), eos)
    for m, model in sorted(members.items()):
        ok, why = mss_support(model, eos)
        if not ok:
            return False, "member %s: %s" % (m, why)
    return True, ""


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def parse_traffic_policies(text):
    """Parse 'show running-config section traffic-policies' (text: its layout is the same on
    every release, the JSON of the field-sets is not). Unknown lines are kept, never lost."""
    out = {"fieldSets": [], "policies": [], "bindings": [], "other": []}
    lines = [l.rstrip() for l in (text or "").splitlines()]
    lines = [l for l in lines if l.strip() and l.strip() != "!"]
    i, n = 0, len(lines)

    def block(start, base):
        """Lines indented deeper than `base` that follow `start`."""
        j = start
        while j < n and _indent(lines[j]) > base:
            j += 1
        return j

    while i < n:
        l = lines[i]
        s, ind = l.strip(), _indent(l)
        if s == "traffic-policies" or ind == 0:
            i += 1
            continue
        end = block(i + 1, ind)
        body = [x.strip() for x in lines[i + 1:end]]
        w = s.split()
        if w[0] == "field-set" and len(w) >= 3:
            out["fieldSets"].append({"name": w[-1], "type": " ".join(w[1:-1]), "entries": body})
        elif w[0] == "traffic-policy" and len(w) == 2:
            out["policies"].append(_parse_policy(w[1], lines[i + 1:end]))
        elif w[0] == "vrf" and len(w) == 2:
            for b in body:
                bw = b.split()
                if bw[:1] == ["traffic-policy"] and len(bw) >= 3:
                    out["bindings"].append({"vrf": w[1], "direction": bw[1], "policy": bw[2],
                                            "options": " ".join(bw[3:])})
                else:
                    out["other"].append("vrf %s: %s" % (w[1], b))
        else:
            out["other"].append(s + ("" if not body else " { " + "; ".join(body) + " }"))
        i = end
    return out


def _parse_policy(name, lines):
    pol = {"name": name, "description": "", "counters": [], "rules": [], "other": []}
    i, n = 0, len(lines)
    while i < n:
        s, ind = lines[i].strip(), _indent(lines[i])
        j = i + 1
        while j < n and _indent(lines[j]) > ind:
            j += 1
        w = s.split()
        if w[0] == "description":
            pol["description"] = s[len("description"):].strip()
        elif w[0] == "counter":
            pol["counters"] += w[1:]
        elif w[0] == "match" and len(w) >= 2:
            pol["rules"].append(_parse_rule(w[1], w[2] if len(w) > 2 else "", lines[i + 1:j]))
        else:
            pol["other"].append(s)
        i = j
    return pol


def _parse_rule(name, family, lines):
    r = {"name": name, "family": family, "source": [], "destination": [], "service": [],
         "match": [], "actions": [], "action": "forward", "monitor": False, "description": ""}
    sect = None
    base = min([_indent(l) for l in lines] or [0])
    for l in lines:
        s = l.strip()
        if s.startswith("!!"):            # comment = rule description (CloudVision style)
            r["description"] = (r["description"] + " " + s[2:].strip()).strip()
            continue
        if _indent(l) == base:
            sect = None
            if s == "actions":
                sect = "actions"
                continue
            if s.startswith("source prefix"):
                r["source"].append(_fs(s[len("source prefix"):]))
            elif s.startswith("destination prefix"):
                r["destination"].append(_fs(s[len("destination prefix"):]))
            elif s.startswith("protocol"):
                r["service"].append(_fs(s[len("protocol"):].replace("service field-set", "field-set", 1)))
            else:
                r["match"].append(s)
                sect = "match"
        elif sect == "actions":
            r["actions"].append(s)
        elif sect == "match" and r["match"]:
            r["match"][-1] += " / " + s
    for a in r["actions"]:
        if a.startswith("drop"):
            r["action"] = "drop"
        elif a.startswith("redirect") and r["action"] != "drop":
            r["action"] = "redirect"
        if a.split()[0] in ("log", "mirror", "sample", "sflow", "monitor") or "monitor" in a:
            r["monitor"] = True
    return r


def _fs(v):
    v = v.strip()
    if v.startswith("field-set "):
        return {"fieldSet": v.split()[-1]}
    return {"value": v}


def _counter_sum(d):
    """Sum packetCount/byteCount found anywhere inside one counters dict."""
    p = b = 0
    found = False
    stack = [d]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            if "packetCount" in x:
                found = True
                p += int(x.get("packetCount") or 0)
                b += int(x.get("byteCount") or 0)
            else:
                stack.extend(x.values())
    return (p, b) if found else None


def traffic_policy_status(j):
    """From 'show traffic-policy interface | json': per policy its source, interfaces and
    per-rule counters. Counter keys differ between releases, so the first known key wins
    (countNamed and inputNamedCounters repeat the same numbers)."""
    out = {}
    for pname, p in ((j or {}).get("trafficPolicies") or {}).items():
        if not isinstance(p, dict):
            continue
        inp = p.get("input") or {}
        intfs = set()
        for k in ("configuredIntfs", "ipv4AppliedIntfs", "ipv6AppliedIntfs"):
            for src in (p.get(k), inp.get(k)):
                if isinstance(src, list):
                    intfs.update(str(x) for x in src)
        rules, nh = {}, {}
        for r in p.get("rules") or []:
            if not isinstance(r, dict):
                continue
            acts = r.get("actions") or {}
            c = None
            # dicts with packetCount/byteCount first (older releases); EOS 4.37 gives plain
            # packet numbers: "count": N, "inputCounter": N (no bytes)
            for k in ("countNamed", "count", "counter", "counters", "inputNamedCounters", "inputCounters"):
                if isinstance(acts.get(k), dict):
                    c = _counter_sum(acts[k])
                    if c:
                        break
            if c is None and isinstance(r.get("counters"), dict):
                c = _counter_sum(r["counters"])
            if c is None:
                for k in ("count", "inputCounter", "counter"):
                    v = acts.get(k)
                    if isinstance(v, int) and not isinstance(v, bool):
                        c = (v, None)
                        break
            name = str(r.get("ruleString", ""))
            rules[name] = {"packets": c[0], "bytes": c[1]} if c else None
            rn = acts.get("redirectNexthop")
            if isinstance(rn, dict) and rn.get("nexthops"):
                res = rn.get("resolvedNexthops")
                nh[name] = bool(isinstance(res, dict) and any((v or {}).get("nexthops") for v in res.values()
                                                             if isinstance(v, dict)))
        out[pname] = {"source": p.get("source", ""), "interfaces": sorted(intfs, key=_ifsort),
                      "vni": sorted(str(x) for x in (inp.get("configuredVni") or [])), "rules": rules, "nh": nh,
                      "vrfsConfigured": [str(x) for x in (inp.get("configuredVrfs") or [])],
                      "vrfsApplied": sorted({str(x) for k in ("ipv4AppliedVrfs", "ipv6AppliedVrfs")
                                             for x in (inp.get(k) or [])})}
    return out


def _ifsort(name):
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", name)]


MSS_EDIT_MAX = 256 * 1024


MSS_TRANSFORMS = "transforms interface prefix common source-destination"


def mss_has_transforms(text):
    return any(l.strip() == MSS_TRANSFORMS for l in (text or "").splitlines())


def mss_bindings(text):
    """[(vrf, 'traffic-policy input P ...')] from the traffic-policies section text."""
    out, vrf = [], None
    for l in (text or "").splitlines():
        if _indent(l) == 3:
            m = re.match(r"^\s*vrf (\S+)\s*$", l)
            vrf = m.group(1) if m else None
        elif vrf and l.strip().startswith("traffic-policy "):
            out.append((vrf, " ".join(l.split())))
    return out


# Interface override (Arista traffic-policy TOI): an interface policy that replaces the
# VRF policy on that interface, e.g. to exclude uplinks or MLAG peer links.
#   interface Ethernet49
#      traffic-policy input POLICY fallback traffic-policy none
_OVR_LINE_RE = re.compile(r"^\s+traffic-policy input (\S+)(.*)$")
_OVR_IF_RE = re.compile(r"^(Ethernet\d{1,3}(/\d{1,2}){0,2}|Port-Channel\d{1,6})$")


def parse_overrides(text):
    """'show running-config section traffic-policy input' -> [{iface, policy, fallback}]
    (interface blocks only; the vrf bindings of the traffic-policies section are skipped)."""
    out, cur = [], None
    for l in (text or "").splitlines():
        if not l.startswith(" "):
            m = re.match(r"^interface (\S+)", l)
            cur = m.group(1) if m else None
            continue
        m = _OVR_LINE_RE.match(l)
        if cur and m and _indent(l) == 3:
            out.append({"iface": cur, "policy": m.group(1), "fallback": "fallback traffic-policy none" in m.group(2)})
    return sorted(out, key=lambda o: (0, port_sort_key(o["iface"])) if o["iface"].startswith("Ethernet")
                  else (1, (int(re.sub(r"\D", "", o["iface"]) or 0),)))


def override_ifaces(spec):
    """'Et49-52, Ethernet1/3, Po1, Port-Channel2' -> full interface names (max 128)."""
    out = []
    for tok in re.split(r"[,\s]+", str(spec or "").strip()):
        if not tok:
            continue
        po = re.match(r"^(?:port-channel|po)(\d{1,6})(?:-(\d{1,6}))?$", tok, re.I)
        if po:
            lo, hi = int(po.group(1)), int(po.group(2) or po.group(1))
            out += ["Port-Channel%d" % n for n in range(lo, min(hi, lo + 127) + 1)]
            continue
        try:
            out += expand_ifrange(tok)
        except EapiError:
            raise ValueError("invalid interface: %s" % tok[:40])
    seen, res = set(), []
    for n in out:
        if not _OVR_IF_RE.match(n):
            raise ValueError("invalid interface: %s" % n[:40])
        if n not in seen:
            seen.add(n)
            res.append(n)
    if not res:
        raise ValueError("no interface given")
    if len(res) > 128:
        raise ValueError("at most 128 interfaces per change")
    return res


def override_cmds(ifaces, policy):
    """policy '' removes the override."""
    cmds = []
    for i in ifaces:
        cmds += ["interface " + i,
                 ("traffic-policy input %s fallback traffic-policy none" % policy) if policy else "no traffic-policy input"]
    return cmds + ["exit"]


def mss_override_support(state, eos):
    """(ok, reason): interface override needs EOS 4.34.0F on Strata (4.34.2F multi-chip,
    4.35.2F 755/758) and 4.35.1F on 7280R3/7500R3/7800R3 (plus a TCAM profile there)."""
    ver = eos_tuple(eos)
    models = list((state.get("memberModels") or {}).values()) or [(state.get("system") or {}).get("model", "")]
    need = ()
    for m in models:
        k = model_key(m)
        if any(k.startswith(x) for x in MSS_MULTICHIP):
            n = (4, 34, 2)
        elif re.match(r"^75[58]\b", k):
            n = (4, 35, 2)
        elif any(r.match(k) for r in MSS_STRATA_RES):
            n = (4, 34, 0)
        elif re.match(r"^(7280[A-Z]*R3|7[58]\d\dR3)", k):
            n = (4, 35, 1)
        else:
            return False, "interface override is not supported on %s" % (k or "this model")
        need = max(need, n)
    if not ver or ver < need:
        return False, "interface override needs EOS %s or later" % ".".join(map(str, need))
    return True, ""


def tp_errors(j):
    """'show traffic-policy interface errors' JSON -> [{policy, family, vrfs, intfs}] for
    policies EOS could not install (only the failed ones)."""
    out = []
    for name, p in ((j or {}).get("trafficPolicies") or {}).items():
        if not isinstance(p, dict):
            continue
        fail = {}
        for src in (p.get("input") or {}, p):
            for fam in ("ipv4", "ipv6"):
                for kind, key in (("vrfs", fam + "FailedVrfs"), ("intfs", fam + "FailedIntfs")):
                    for x in src.get(key) or []:
                        lst = fail.setdefault(fam, {"vrfs": [], "intfs": []})[kind]
                        if str(x) not in lst:
                            lst.append(str(x))
        for fam, f in sorted(fail.items()):
            out.append({"policy": name, "family": fam, "vrfs": f["vrfs"][:50], "intfs": f["intfs"][:200]})
    return out


_PFX_RE = re.compile(r"^[0-9A-Fa-f:.]+/\d{1,3}$")


def tp_fieldset_entries(j):
    """'show traffic-policy field-set ipv4 prefix' JSON -> {name: [prefixes]}: the live
    content, including field-sets filled by a controller (not in the running-config)."""
    def walk(v, acc):
        if isinstance(v, str):
            if _PFX_RE.match(v) and len(acc) < 5000:
                acc.append(v)
        elif isinstance(v, dict):
            for k, x in v.items():
                if _PFX_RE.match(str(k)) and len(acc) < 5000:
                    acc.append(str(k))
                walk(x, acc)
        elif isinstance(v, list):
            for x in v:
                walk(x, acc)
        return acc
    res = {}
    for name, fs in ((j or {}).get("prefixFieldSets") or {}).items():
        # EOS 4.36 (lab 720DP): {"source": "static", "prefixes": [{"prefix": "10.99.1.0/24"}], ...}
        pl = fs.get("prefixes") if isinstance(fs, dict) else None
        if isinstance(pl, list):
            got = [str(x.get("prefix")) for x in pl[:5000] if isinstance(x, dict) and x.get("prefix")]
        else:       # other releases: any prefix-looking value
            got = walk(fs, [])
        res[name] = sorted(set(got), key=lambda x: got.index(x))
    return res


def _mss_blocks(text, check=True):
    """Split a traffic-policies section into its top-level blocks:
    [(header, [(indent, line), ...] of the block's children)], in order."""
    blocks = []
    for raw in text.replace("\r", "").split("\n"):
        l = raw.rstrip()
        s = l.strip()
        if not s or s == "!" or s == "end":
            continue
        if s == "traffic-policies" and _indent(l) == 0:
            continue
        if _indent(l) == 0:
            if check:
                raise ValueError("line outside the traffic-policies section: %r" % s[:80])
            continue
        if any(c in s for c in "\x00\x1b"):
            continue
        if s.startswith("!") and not s.startswith("!!"):
            continue                      # "!!" is a comment EOS keeps (rule description)
        if not blocks or _indent(l) <= 3:
            blocks.append((s, []))
        else:
            blocks[-1][1].append((_indent(l), s))
    return blocks


_MSS_MODE_HDR = re.compile(r"^(traffic-policy|field-set|vrf)\s")
_MSS_MODE_LINE = re.compile(r"^(match\s|actions$)")


def vlan_ranges(ids):
    """[10, 11, 12, 20] -> '10-12,20'"""
    out, ids = [], sorted(set(ids))
    i = 0
    while i < len(ids):
        j = i
        while j + 1 < len(ids) and ids[j + 1] == ids[j] + 1:
            j += 1
        out.append(str(ids[i]) if i == j else "%d-%d" % (ids[i], ids[j]))
        i = j + 1
    return ",".join(out)


def addrlock_vlan_set(text, existing=None):
    """'10, 20-22' -> {10, 20, 21, 22}; every VLAN must exist on the switch (when known)."""
    out = set()
    for part in re.split(r"[,\s]+", str(text or "").strip()):
        if not part:
            continue
        m = re.match(r"^(\d{1,4})(?:-(\d{1,4}))?$", part)
        if not m:
            raise ValueError("VLANs: %s is not a VLAN number or range (e.g. 10, 20-30)" % part[:20])
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= lo <= hi <= 4094:
            raise ValueError("VLANs: %s is outside 1-4094" % part)
        out.update(range(lo, hi + 1))
    if existing:
        missing = sorted(out - set(existing))
        if missing:
            raise ValueError("VLANs: %s do not exist on this switch" % vlan_ranges(missing[:50]))
    if len(out) > 1024:
        raise ValueError("VLANs: at most 1024 VLANs at once")
    return out


def mss_touched_blocks(text, running):
    """Headers of the top-level blocks that an edit adds, removes or changes."""
    new, old = dict(_mss_blocks(text)), dict(_mss_blocks(running or "", check=False))
    return {h for h in set(new) | set(old) if new.get(h) != old.get(h)}


def mss_section_cmds(text, running):
    """Commands that turn the traffic-policies section `running` (the current
    'show running-config section traffic-policies') into `text` (the edited copy). Run
    inside a configuration session, so the user sees EOS's diff first and the change is
    atomic.

    Only the top-level blocks that really changed are sent: an unchanged policy, field-set
    or VRF binding is never touched. (Replacing the whole section removed an existing
    controller policy on lab 720DP, 4.37.0F, 0.16.5.) A changed block is removed and written
    again; every block starts with 'traffic-policies', which only exists in global
    configuration, so each block starts in the right mode whatever mode the previous one
    left EOS in."""
    if len(text) > MSS_EDIT_MAX:
        raise ValueError("configuration too large (max %d KB)" % (MSS_EDIT_MAX // 1024))
    new = _mss_blocks(text)
    old = _mss_blocks(running or "", check=False)
    hs = [h for h, _ in new]
    dup = sorted(set(h for h in hs if hs.count(h) > 1 and not h.startswith("!!")))
    if dup:
        raise ValueError("the same block is in the text twice: %s" % dup[0][:80])
    oldd = dict(old)
    newd = dict(new)
    cmds = []
    for h, body in old:
        if h not in newd or newd[h] != body:
            if h.startswith("!!"):
                continue
            cmds += ["traffic-policies", "no " + h]
    for h, body in new:
        if h in oldd and oldd[h] == body:
            continue
        cmds += ["traffic-policies", h]
        # Leave every mode with an explicit 'exit': EOS keeps a traffic-policy edit pending
        # until its mode is exited, and a command that walks up to a parent mode drops it
        # (lab 720DP, 4.37.0F, 0.16.11: the new policy was missing from the session). A line
        # opens a mode when it has children, or always for 'match' / 'actions' and the
        # block headers below, even when nothing is configured under it.
        stack = [3] if (body or _MSS_MODE_HDR.match(h)) else []
        for j, (ind, s) in enumerate(body):
            while len(stack) > 1 and stack[-1] >= ind:
                stack.pop()
                cmds.append("exit")
            cmds.append(s)
            if (j + 1 < len(body) and body[j + 1][0] > ind) or _MSS_MODE_LINE.match(s):
                stack.append(ind)
        cmds += ["exit"] * len(stack)
    return cmds


def mss_view(text, status_json):
    d = parse_traffic_policies(text)
    st = traffic_policy_status(status_json) if status_json is not None else {}
    for p in d["policies"]:
        s = st.get(p["name"]) or {}
        p["source"] = s.get("source", "")
        p["interfaces"] = s.get("interfaces", [])
        p["vni"] = s.get("vni", [])
        p["vrfsConfigured"], p["vrfsApplied"] = s.get("vrfsConfigured", []), s.get("vrfsApplied", [])
        for r in p["rules"]:
            r["counter"] = (s.get("rules") or {}).get(r["name"])
            if r["name"] in (s.get("nh") or {}):
                r["nhResolved"] = s["nh"][r["name"]]
    d["statusAvailable"] = status_json is not None
    d["raw"] = text
    return d


# --------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------


_REDACT = [re.compile(x, re.I) for x in (
    r"(\b(?:secret|password|passphrase|authentication-key|key-string|shared-secret)\s+"
    r"(?:(?:0|5|7|8a|sha512|sha256|md5)\s+)?)\S+",
    r"((?<![\w-])key\s+(?:(?:0|7|8a)\s+)?)(?!chain\b)\S+",
    r"(\bmessage-digest-key\s+\d+\s+\S+\s+(?:(?:0|7|8a)\s+)?)\S+",
    r"(\bauthentication\s+text\s+)\S+",
    r"(\bsnmp-server\s+community\s+)\S+",
    r"(\bsnmp-server\s+host\s+\S+(?:\s+vrf\s+\S+)?(?:\s+(?:traps|informs))?\s+version\s+(?:1|2c)\s+)\S+",
    r"(\bsnmp-server\s+user\s.*?\bauth\s+\S+\s+)\S+",
    r"(\bsnmp-server\s+user\s.*?\bpriv\s+\S+\s+)\S+",
)]


def redact(text):
    """Hide passwords, keys and community strings in configuration text or typed commands
    (the change history, the agent log, and what a read-only user is shown)."""
    out = []
    for l in str(text).split("\n"):
        for r in _REDACT:
            l = r.sub(lambda m: m.group(1) + "****", l)
        out.append(l)
    return "\n".join(out)


class Settings:
    """Shared by all users; persisted to flash so it survives a restart."""
    POLL_CHOICES = (0, 5, 10, 30, 60)   # 0 = manual refresh only
    DEFAULTS = {"pollInterval": 10, "mss": False, "mssTransformsAt": 0}

    def __init__(self, path):
        self.path = path
        self.data = dict(self.DEFAULTS)
        try:
            with open(path) as f:
                d = json.load(f)
            if d.get("pollInterval") in self.POLL_CHOICES:
                self.data["pollInterval"] = d["pollInterval"]
            if isinstance(d.get("mss"), bool):
                self.data["mss"] = d["mss"]
            if isinstance(d.get("mssTransformsAt"), (int, float)):
                self.data["mssTransformsAt"] = d["mssTransformsAt"]
        except (OSError, ValueError):
            pass

    def update(self, d):
        if "pollInterval" in d:
            v = d.get("pollInterval")
            if v not in self.POLL_CHOICES:
                raise ValueError("pollInterval must be one of %s" % (self.POLL_CHOICES,))
            self.data["pollInterval"] = v
        if "mss" in d:
            if not isinstance(d["mss"], bool):
                raise ValueError("mss must be true or false")
            self.data["mss"] = d["mss"]
        if "mssTransformsAt" in d:      # internal: set by the server, not by the settings form
            self.data["mssTransformsAt"] = float(d["mssTransformsAt"])
        try:
            dname = os.path.dirname(self.path)
            if dname and not os.path.isdir(dname):
                os.makedirs(dname)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.data, f)
            os.replace(tmp, self.path)       # never a half-written settings file
        except OSError as e:
            sys.stderr.write("eosview: could not save settings: %s\n" % e)
        return self.data


class Sessions:
    IDLE = 30 * 60
    MAX_AGE = 12 * 3600        # sign in again after this long, even when active

    def __init__(self):
        self._s = {}
        self._lock = threading.Lock()

    def create(self, user, password, priv):
        tok = secrets.token_urlsafe(32)
        with self._lock:
            now = time.time()
            for k in [k for k, v in self._s.items() if now - v["seen"] > self.IDLE]:
                del self._s[k]
            if len(self._s) >= MAX_SESSIONS:       # drop the least recently used
                del self._s[min(self._s, key=lambda k: self._s[k]["seen"])]
            self._s[tok] = {"user": user, "pw": password, "priv": priv, "seen": time.time(), "born": time.time(),
                            "csrf": secrets.token_urlsafe(16)}
        return tok

    def get(self, tok):
        if not tok:
            return None
        with self._lock:
            s = self._s.get(tok)
            if not s:
                return None
            if time.time() - s["seen"] > self.IDLE or time.time() - s.get("born", 0) > self.MAX_AGE:
                del self._s[tok]
                return None
            s["seen"] = time.time()
            return s

    def drop(self, tok):
        with self._lock:
            self._s.pop(tok, None)


class LoginThrottle:
    def __init__(self):
        self._f = {}
        self._lock = threading.Lock()

    def check(self, ip):
        with self._lock:
            fails = [t for t in self._f.get(ip, []) if time.time() - t < 300]
            if fails:
                self._f[ip] = fails
            else:
                self._f.pop(ip, None)
            if len(self._f) > 1000:
                self._f.clear()
            return len(fails) < 5

    def fail(self, ip):
        with self._lock:
            self._f.setdefault(ip, []).append(time.time())
            del self._f[ip][:-10]


# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Support bundle for Arista TAC: 'send support-bundle flash: case-number N'. One at a
# time, only with enough free flash, and EOSView keeps only the newest bundle it made.
# --------------------------------------------------------------------------
SUPPORT_MIN_FREE = 300 * 1024 * 1024       # a bundle is ~20-60 MB; keep a wide margin
_SUPPORT_URL_RE = re.compile(r"^(https?|ftp|scp|sftp|tftp)://[^\s'\"`;|&<>]+$", re.I)
_VRF_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")


def support_url_safe(url):
    """The URL without its password, for logs and history."""
    return re.sub(r"(://[^/:@]+):[^/@]*@", r"\1:****@", url)


_SUPPORT_NAME_RE = re.compile(r"support-bundle.*\.(zip|tar|tgz|tar\.gz)$", re.I)


class SupportBundles:
    def __init__(self, flash, state_file):
        self.flash, self.state_file = flash, state_file
        self.lock = threading.Lock()
        self.job = None          # {"user", "case", "started", "running", "error", "output", "file"}

    def files(self):
        """Support bundles on flash (top level and one directory down)."""
        out = []
        try:
            for root, dirs, files in os.walk(self.flash):
                depth = root[len(self.flash):].count(os.sep)
                if depth >= 1:
                    dirs[:] = []
                else:
                    dirs[:] = [x for x in dirs if "support" in x.lower()]
                for f in files:
                    if _SUPPORT_NAME_RE.search(f):
                        full = os.path.join(root, f)
                        try:
                            st = os.stat(full)
                        except OSError:
                            continue
                        out.append({"name": os.path.relpath(full, self.flash), "size": st.st_size,
                                    "mtime": int(st.st_mtime)})
        except OSError:
            pass
        j = self.job
        if j and j.get("running") and j.get("kind") == "create":
            # the bundle being written right now is not complete: not listed, not downloadable
            out = [f for f in out if f["mtime"] < j["started"] - 2]
        return sorted(out, key=lambda x: -x["mtime"])

    def path(self, name):
        """Full path of a listed bundle; anything else (../, other files) is refused."""
        for f in self.files():
            if f["name"] == name:
                return os.path.join(self.flash, name)
        raise ValueError("no such support bundle")

    def free(self):
        try:
            st = os.statvfs(self.flash)
            return st.f_bavail * st.f_frsize
        except OSError:
            return None

    def _mine(self):
        try:
            with open(self.state_file) as f:
                return [str(x) for x in json.load(f)][:20]
        except (OSError, ValueError):
            return []

    def _remember(self, names):
        try:
            os.makedirs(os.path.dirname(self.state_file), exist_ok=True)
            with open(self.state_file, "w") as f:
                json.dump(names, f)
        except OSError:
            pass

    def start(self, backend, user, password, case):
        case = str(case or "").strip()
        if case and not re.match(r"^\d{1,7}$", case):      # EOS: case-number <0-9999999>
            raise ValueError("the case number is 1 to 7 digits (EOS accepts 0-9999999)")
        free = self.free()
        if free is not None and free < SUPPORT_MIN_FREE:
            raise ValueError("not enough free flash: %d MB free, %d MB needed" % (free >> 20, SUPPORT_MIN_FREE >> 20))
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("a support bundle is already being created (started by %s)" % self.job["user"])
            self.job = {"kind": "create", "user": user, "case": case, "started": time.time(), "running": True,
                        "error": "", "output": "", "file": ""}
        before = {f["name"] for f in self.files()}
        threading.Thread(target=self._run, args=(backend, user, password, case, before), daemon=True).start()

    def cancel(self, user):
        """Cancel a bundle being created. EOSView does not kill EOS processes, so the switch
        finishes the bundle; EOSView then deletes it from flash instead of keeping it."""
        with self.lock:
            j = self.job
            if not (j and j.get("running") and j.get("kind") == "create"):
                raise ValueError("no support bundle is being created")
            j["cancel"] = user

    def _discard(self, job, before):
        for f in self.files():
            if f["name"] not in before and f["mtime"] >= job["started"] - 2:
                try:
                    os.remove(os.path.join(self.flash, f["name"]))
                except OSError:
                    pass

    def _run(self, backend, user, password, case, before):
        job = self.job
        try:
            job["output"] = (backend.support_bundle(user, password, case) or "")[-2000:]
            if job.get("cancel"):
                job["running"] = False           # so files() lists the new bundle, then delete it
                self._discard(job, before)
                job["cancelled"] = True
                return
            new = [f for f in self.files() if f["name"] not in before]
            if not new:
                raise EapiError("the switch finished but no new support bundle was found on flash")
            job["file"] = new[0]["name"]
            # keep only the newest bundle EOSView made: delete the older ones it made
            mine = self._mine()
            for old in mine:
                if old != job["file"]:
                    try:
                        os.remove(self.path(old))
                    except (OSError, ValueError):
                        pass
            self._remember([job["file"]])
        except Exception as e:      # shown in the GUI
            if job.get("cancel"):
                job["running"] = False
                self._discard(job, before)
                job["cancelled"] = True
                return
            msg = str(e)
            if case and "Invalid input" in msg and case in msg:
                msg = ("the switch did not accept case number %s (EOS: %s). Check the number on the "
                       "Arista support portal, or create the bundle without a case number and give "
                       "the number to TAC with the file" % (case, msg.strip()[:120]))
            job["error"] = msg[:500]
        finally:
            job["running"] = False
            job["finished"] = time.time()

    def upload(self, backend, user, password, name, url, vrf):
        """Copy a bundle from flash to a server (TAC upload server, an FTP/SCP server...)."""
        self.path(name)                       # must be a listed bundle
        url = str(url or "").strip()
        if not _SUPPORT_URL_RE.match(url):
            raise ValueError("the destination must be a URL such as ftp://, scp://, sftp:// or https://")
        vrf = str(vrf or "").strip()
        if vrf and not _VRF_NAME_RE.match(vrf):
            raise ValueError("invalid VRF name")
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("a support bundle job is already running (started by %s)" % self.job["user"])
            self.job = {"kind": "upload", "user": user, "file": name, "dest": support_url_safe(url), "vrf": vrf,
                        "started": time.time(), "running": True, "error": "", "output": ""}
        threading.Thread(target=self._run_upload, args=(backend, user, password, name, url, vrf), daemon=True).start()

    def _run_upload(self, backend, user, password, name, url, vrf):
        job = self.job
        try:
            out = backend.support_upload(user, password, name, url, vrf) or ""
            # never echo the password back to the browser
            job["output"] = out.replace(url, support_url_safe(url))[-2000:]
            if re.search(r"%|error|fail|denied|refused|timed out", out, re.I) and \
                    not re.search(r"success", out, re.I):
                raise EapiError(job["output"] or "the upload failed")
        except Exception as e:
            job["error"] = str(e).replace(url, support_url_safe(url))[:500]
        finally:
            job["running"] = False
            job["finished"] = time.time()

    def delete(self, name):
        p = self.path(name)
        os.remove(p)
        self._remember([x for x in self._mine() if x != name])


# --------------------------------------------------------------------------
# System settings page: hostname, IP routing, users, DNS, NTP, syslog, STP.
# Read from the running-config; every change is built server-side from a small
# structured form (the client never sends raw commands), previewed as a diff in a
# throw-away configuration session and committed with a rollback timer.
# --------------------------------------------------------------------------

SYS_STP_MODES = ("mstp", "rstp", "rapid-pvst", "none")
SYS_ROLES = ("network-admin", "network-operator")
_SYS_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_SYS_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_SYS_VRF_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SYS_TZ_RE = re.compile(r"^[A-Za-z0-9/_+-]{1,64}$")
_SYS_DOMAIN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}$")


def _sys_ip(v, what):
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        raise ValueError("%s: %r is not an IP address" % (what, str(v)[:60]))


def _sys_host(v, what):
    """IP address or DNS name (NTP / syslog servers)."""
    v = str(v or "").strip()
    try:
        return _sys_ip(v, what)
    except ValueError:
        if re.match(r"^[0-9.]+$", v):          # looks like an IPv4 address but is not a valid one
            raise ValueError("%s: %r is not a valid IP address" % (what, v[:60]))
        if _SYS_DOMAIN_RE.match(v) and len(v) <= 253:
            return v
        raise ValueError("%s: %r is not an IP address or host name" % (what, v[:60]))


_VRF_CTX = threading.local()      # VRFs of the running-config while sys_change() runs


def _sys_vrf(v):
    v = str(v or "default").strip() or "default"
    if not _SYS_VRF_RE.match(v):
        raise ValueError("invalid VRF name")
    known = getattr(_VRF_CTX, "known", None)
    if known is not None and v not in known:
        raise ValueError("no such VRF: %s (add it under IP routing first)" % v)
    return v


def sys_public(cfg):
    """parse_sys() result for the browser: SNMP community strings are secrets, so they are
    replaced by their position; edits refer to the position."""
    out = json.loads(json.dumps(cfg))
    sn = out["snmp"]
    sn["communities"] = [{"id": i, "access": c["access"], "acl": c["acl"]} for i, c in enumerate(sn["communities"])]
    sn["hosts"] = [{"id": i, "host": h["host"], "vrf": h["vrf"], "version": h["version"],
                    "user": h["community"] if h["version"] == "3" else ""} for i, h in enumerate(sn["hosts"])]
    for g in sn["groups"]:
        g.pop("line", None)
    out["l3"] = l3_list(cfg)
    return out


def l3_list(cfg):
    """Layer-3 interfaces for Global Config: VLAN interfaces, loopbacks, management ports and
    routed (no switchport) Ethernet / port-channel interfaces."""
    out = []
    for n, x in (cfg.get("l3") or {}).items():
        if n.startswith(("Vlan", "Loopback", "Management")) or x["routed"]:
            out.append({"name": n, "vrf": x["vrf"], "ip": x["ip"], "desc": x["desc"], "shut": x["shut"],
                        "kind": "svi" if n.startswith("Vlan") else "mgmt" if n.startswith("Management")
                        else "loopback" if n.startswith("Loopback") else "routed"})
    out.sort(key=lambda x: ({"svi": 1, "routed": 2, "loopback": 3, "mgmt": 4}[x["kind"]], port_sort_key(x["name"])))
    return out[:500]


_L3_NAME_RE = re.compile(r"^(Vlan\d{1,4}|Loopback\d{1,4}|Ethernet\d{1,3}(/\d{1,2}){0,2}|Port-Channel\d{1,6}|Management\d(/\d)?)$")


_SNMP_COMM_RE = re.compile(r"^[A-Za-z0-9!#$%&()*+,./:;<=>?@\[\]^_{|}~-]{1,32}$")


DOT1X_AVPAIRS = ("service-type", "lldp system-name", "lldp system-description", "dhcp hostname",
                 "dhcp parameter-request-list", "dhcp vendor-class-id")


def _dot1x_global_line(D1, l):
    """Lines of the global 'dot1x' block (and their top-level forms on some releases)."""
    w = l.split()
    if w[:2] == ["radius", "av-pair"] and len(w) > 2:
        D1["avPairs"].append(" ".join(w[2:]))
    elif w[:4] == ["eapol", "unresponsive", "action", "traffic"] and "vlan" in w[:-1]:
        D1["eapolUnrespVlan"] = w[w.index("vlan") + 1]
    elif w[:2] == ["aaa", "unresponsive"] and "allow" in w:
        D1["aaaUnresp"] = w[w.index("vlan") + 1] if "vlan" in w[:-1] else "allow"
    elif w[:4] == ["aaa", "accounting", "update", "interval"] and len(w) > 4:
        D1["acctInterval"] = w[4]


def _vrf_rec():
    return {"ipv4": False, "ipv4Extra": "", "ipv6": False, "gw4": None, "gw6": None}


_SYS_VRF_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}$")


# Address locking (IP Locking). Release history that matters for the GUI:
#   4.31.0F  sub-modes under 'vlan N' and 'interface X' (address-family, per VLAN / port
#            enforcement, deny, excluding a port)                    -> needed to edit here
#   4.34.2F  logging event denied-address drop
#   4.36.0F  'dhcp server interface': leases are learned from the DHCP ACKs the switch
#            sees, no DHCP LeaseQuery (RFC 4388), and DHCP relay may run on the same switch
#   4.36.2F  logging event dhcp server drop
ADDRLOCK_EDIT_FROM, ADDRLOCK_ACK_FROM = (4, 31, 0), (4, 36, 0)
ADDRLOCK_LOG_DENY_FROM, ADDRLOCK_LOG_DHCP_FROM = (4, 34, 2), (4, 36, 2)


def parse_addrlock(text):
    """'address locking' in the running-config: the global block, VLANs and ports."""
    a = {"configured": False, "disabled": False, "localIf": "", "serverIfs": [], "servers": [],
         "enf4Off": False, "enf6Off": False, "expMacOff": False, "leases": [], "logDenied": False,
         "logDhcp": False, "retry": "", "vlans": [], "ports": [], "conflicts": []}
    block, sub, rec = "", False, None
    conf = set()
    for l in (text or "").splitlines():
        if not l.strip() or l.strip() == "!":
            continue
        ind = len(l) - len(l.lstrip(" "))
        t = l.split()
        if ind == 0:
            block, sub, rec = l.strip(), False, None
            if block == "address locking":
                a["configured"] = True
            elif t[:3] == ["ip", "dhcp", "snooping"]:
                conf.add("DHCP snooping is configured: address locking stays inactive while it is")
            elif t[:3] == ["ip", "arp", "inspection"]:
                conf.add("ARP inspection is configured: address locking stays inactive while it is")
            elif block == "dhcp server" or t[:2] == ["dhcp", "server"]:
                conf.add("this switch is a DHCP server: before EOS 4.36 address locking is then inactive, "
                         "and in 4.36.0 the DHCP server cannot work together with the DHCP ACK mode")
            elif block == "mlag configuration":
                conf.add("MLAG is configured: address locking is not supported on MLAG switches")
            continue
        if block == "address locking":
            if t[:1] == ["disabled"]:
                a["disabled"] = True
            elif t[:1] == ["local-interface"] and len(t) > 1:
                a["localIf"] = t[1]
            elif t[:3] == ["dhcp", "server", "interface"] and len(t) > 3:
                a["serverIfs"] += [x for x in " ".join(t[3:]).replace(" ", "").split(",") if x]
            elif t[:3] == ["dhcp", "server", "ipv4"] and len(t) > 3:
                a["servers"].append(t[3])
            elif t[:2] == ["locked-address", "ipv4"] and t[-2:] == ["enforcement", "disabled"]:
                a["enf4Off"] = True
            elif t[:2] == ["locked-address", "ipv6"] and t[-2:] == ["enforcement", "disabled"]:
                a["enf6Off"] = True
            elif t[:4] == ["locked-address", "expiration", "mac", "disabled"]:
                a["expMacOff"] = True
            elif t[:1] == ["lease"] and len(t) >= 4 and t[2] == "mac":
                a["leases"].append({"ip": t[1], "mac": t[3]})
            elif t[:3] == ["logging", "event", "denied-address"]:
                a["logDenied"] = True
            elif t[:4] == ["logging", "event", "dhcp", "server"]:
                a["logDhcp"] = True
            elif t[:3] == ["lease", "query", "retry"]:
                a["retry"] = " ".join(t[3:])
            continue
        mv = re.match(r"^vlan (\d+)$", block)
        mi = re.match(r"^interface (\S+)$", block)
        if not (mv or mi):
            continue
        if mi and t[:3] == ["ip", "verify", "source"]:
            conf.add("IP source guard is configured: address locking stays inactive while it is")
        if mi and t[:3] == ["ip", "address", "dhcp"]:
            conf.add("%s gets its address by DHCP: address locking blocks the DHCP answers to the switch" % mi.group(1))
        if mi and t[:2] == ["ip", "helper-address"]:
            conf.add("DHCP relay is configured: before EOS 4.36 address locking with enforcement is then inactive")
        if ind <= 3:
            sub = False
            if t[:2] != ["address", "locking"]:
                continue
            if rec is None:
                rec = ({"id": int(mv.group(1))} if mv else {"name": mi.group(1), "deny": []})
                rec.update(ipv4=False, ipv6=False, off4=False, off6=False, enfOff=False)
                (a["vlans"] if mv else a["ports"]).append(rec)
            sub = len(t) == 2
            if "ipv4" in t[2:]:           # older one-line form: address locking ipv4 [ipv6]
                rec["ipv4"] = True
            if "ipv6" in t[2:]:
                rec["ipv6"] = True
            continue
        if not sub or rec is None:
            continue
        if t[:1] == ["address-family"] and len(t) >= 2 and t[1] in ("ipv4", "ipv6"):
            fam = t[1][-1]
            if t[2:3] == ["disabled"]:
                rec["off" + fam] = True
            else:
                rec["ipv" + fam] = True
        elif t[:2] == ["locked-address", "ipv4"] and t[-2:] == ["enforcement", "disabled"]:
            rec["enfOff"] = True
        elif t[:1] == ["deny"] and len(t) > 1 and "deny" in rec:
            rec["deny"].append(t[1])
    a["conflicts"] = sorted(conf)
    a["mode"] = "guard" if a["enf4Off"] else "query" if a["localIf"] else "ack" if a["serverIfs"] else ""
    return a


def addrlock_status(text):
    """First lines of 'show address locking': {"active": bool|None, "line": str, "source": str}"""
    out = {"active": None, "line": "", "source": ""}
    for l in (text or "").splitlines()[:12]:
        l = l.strip()
        m = re.match(r"^IP Locking is (active|inactive)\b(.*)$", l, re.I)
        if m:
            out["active"], out["line"] = m.group(1).lower() == "active", l[:200]
        m = re.match(r"^Lease source:\s*(.+)$", l, re.I)
        if m:
            out["source"] = m.group(1)[:80]
    return out


_ACL_HDR_RE = re.compile(r"^ip access-list (standard )?(\S+)$")
_ACL_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_ACL_RULE_RE = re.compile(r"^(permit|deny) [A-Za-z0-9 ./:_-]{1,200}$")
ACL_MAX_RULES = 500


def parse_acls(text):
    """IPv4 access lists in the running-config, with their rules and where each is used."""
    acls, cur, block = [], None, ""
    uses = {}
    for l in (text or "").splitlines():
        if not l.strip() or l.strip() == "!":
            continue
        if l[0] != " ":
            block = l.strip()
            m = _ACL_HDR_RE.match(block)
            cur = None
            if m:
                cur = {"name": m.group(2), "standard": bool(m.group(1)), "rules": [], "other": [], "usedBy": []}
                acls.append(cur)
        elif cur is not None:
            t = l.strip()
            m = re.match(r"^(\d+) (.+)$", t)
            if m:
                cur["rules"].append({"seq": int(m.group(1)), "text": m.group(2)})
            else:
                cur["other"].append(t)
            continue
        # references: ... access-group NAME ..., ip access-class NAME, snmp-server community X ro NAME
        w = l.split()
        for i, x in enumerate(w[:-1]):
            if x in ("access-group", "access-class", "access-list") and not _ACL_HDR_RE.match(l.strip()):
                where = block if l[0] == " " else " ".join(w[:3])
                uses.setdefault(w[i + 1], [])
                if where not in uses[w[i + 1]]:
                    uses[w[i + 1]].append(where)
        if w[:2] == ["snmp-server", "community"] and len(w) >= 5 and w[3] in ("ro", "rw"):
            uses.setdefault(w[-1], []).append("SNMP community")
    for a in acls:
        a["usedBy"] = uses.get(a["name"], [])[:12]
    return acls


def acl_rules_from_text(text, standard):
    """The rule lines of the form -> [(seq, rule)]. Lines without a number are numbered
    10, 20, ... (only when no line has one)."""
    lines = [l.strip() for l in str(text or "").replace("\r", "").split("\n") if l.strip()]
    if len(lines) > ACL_MAX_RULES:
        raise ValueError("at most %d rules" % ACL_MAX_RULES)
    numbered = [bool(re.match(r"^\d+\s", l)) for l in lines]
    if any(numbered) and not all(numbered):
        raise ValueError("number every rule (10 permit ...) or none of them")
    out, seen = [], set()
    for i, l in enumerate(lines):
        if numbered[i]:
            seq, rule = l.split(None, 1)
            seq = int(seq)
        else:
            seq, rule = (i + 1) * 10, l
        rule = " ".join(rule.split())
        if not 1 <= seq <= 4294967295 or seq in seen:
            raise ValueError("rule %d: sequence numbers must be unique" % seq)
        seen.add(seq)
        if rule.startswith("remark "):
            if len(rule) > 110 or re.search(r"[^\x20-\x7e]", rule):
                raise ValueError("rule %d: a remark is up to 100 printable characters" % seq)
        elif not _ACL_RULE_RE.match(rule):
            raise ValueError("rule %d: must start with permit, deny or remark, e.g. 'permit ip 10.0.0.0/8 any' (got: %s)"
                             % (seq, rule[:60]))
        elif standard and rule.split()[1] in ("ip", "tcp", "udp", "icmp"):
            raise ValueError("rule %d: a standard access list matches only the source, e.g. 'permit 10.0.0.0/8'" % seq)
        out.append((seq, rule))
    return out


def parse_mlag(text):
    """'mlag configuration' block and the port-channels that carry an 'mlag N' id."""
    m = {"configured": False, "domainId": "", "localInterface": "", "peerAddress": "", "peerLink": "",
         "reloadDelay": "", "reloadDelayNonMlag": "", "localIp": "", "peerLinkPorts": [], "portChannels": []}
    svi, members = {}, {}
    block, pc = None, None
    for l in (text or "").splitlines():
        if not l.strip():
            continue
        if l[0] != " ":
            block = l.strip()
            pc = None
            if block == "mlag configuration":
                m["configured"] = True
            mm = re.match(r"^interface (Port-Channel\d+)$", block)
            if mm:
                pc = {"name": mm.group(1), "mlag": None, "description": "", "peerLink": False}
                m["portChannels"].append(pc)
            continue
        t = l.strip().split()
        if block and block.startswith("interface Vlan") and t[:2] == ["ip", "address"] and len(t) >= 3:
            svi[block[10:]] = t[2]
        elif block and block.startswith("interface Ethernet") and t[:1] == ["channel-group"] and len(t) >= 2:
            members.setdefault("Port-Channel" + t[1], []).append(block[10:])
        if block == "mlag configuration" and len(t) >= 2:
            k = {"domain-id": "domainId", "local-interface": "localInterface", "peer-address": "peerAddress",
                 "peer-link": "peerLink"}.get(t[0])
            if k:
                m[k] = t[1]
            elif t[0] == "reload-delay":
                if t[1:2] == ["non-mlag"] and len(t) > 2:
                    m["reloadDelayNonMlag"] = t[2]
                else:
                    m["reloadDelay"] = t[-1]
        elif pc is not None:
            if t[0] == "mlag" and len(t) == 2 and t[1].isdigit():
                pc["mlag"] = int(t[1])
            elif t[0] == "description":
                pc["description"] = l.strip()[12:]
    for pc in m["portChannels"]:
        pc["peerLink"] = pc["name"] == m["peerLink"]
    m["localIp"] = svi.get(m["localInterface"], "")
    m["peerLinkPorts"] = members.get(m["peerLink"], [])
    return m


def expand_ports(text, known):
    """'Et49-50, Ethernet52, 1/49-50' -> ['Ethernet49', 'Ethernet50', 'Ethernet52', ...]."""
    out = []
    for tok in re.split(r"[,\s]+", str(text or "").strip()):
        if not tok:
            continue
        m = re.match(r"^(?:Ethernet|Eth|Et|e)?((?:\d+/)*)(\d+)(?:-(\d+))?(/\d+)?$", tok, re.I)
        if not m:
            raise ValueError("port %r: write e.g. Et49-50 or Et49,Et50" % tok[:30])
        a, b = int(m.group(2)), int(m.group(3) or m.group(2))
        if b < a or b - a > 64:
            raise ValueError("port range %r" % tok[:30])
        for n in range(a, b + 1):
            name = "Ethernet%s%d%s" % (m.group(1), n, m.group(4) or "")
            if known and name not in known:
                # 'Et49' on a switch whose port is Ethernet49/1
                if name + "/1" in known:
                    name += "/1"
                else:
                    raise ValueError("this switch has no %s" % name)
            if name not in out:
                out.append(name)
    return out


_MLAG_DOMAIN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def parse_portchannels(text):
    """Every 'interface Port-ChannelN' with its L2 settings, and the Ethernet members
    ('channel-group N mode active|passive|on')."""
    pcs, members = {}, {}
    block, pc = None, None
    for l in (text or "").splitlines():
        if not l.strip():
            continue
        if l[0] != " ":
            block, pc = l.strip(), None
            mm = re.match(r"^interface (Port-Channel(\d+))$", block)
            if mm:
                pc = pcs.setdefault(mm.group(1), {
                    "name": mm.group(1), "num": int(mm.group(2)), "description": "", "mode": "access",
                    "accessVlan": 1, "nativeVlan": 1, "allowed": "", "routed": False, "shutdown": False,
                    "mlag": None, "members": []})
            continue
        t = l.strip().split()
        if pc is not None:
            if t[0] == "description":
                pc["description"] = l.strip()[12:]
            elif t[:2] == ["switchport", "mode"] and len(t) > 2:
                pc["mode"] = t[2]
            elif t[:3] == ["switchport", "access", "vlan"] and len(t) > 3 and t[3].isdigit():
                pc["accessVlan"] = int(t[3])
            elif t[:4] == ["switchport", "trunk", "native", "vlan"] and len(t) > 4 and t[4].isdigit():
                pc["nativeVlan"] = int(t[4])
            elif t[:4] == ["switchport", "trunk", "allowed", "vlan"] and len(t) > 4:
                pc["allowed"] = " ".join(t[4:])
            elif t == ["no", "switchport"]:
                pc["routed"] = True
            elif t == ["shutdown"]:
                pc["shutdown"] = True
            elif t[0] == "mlag" and len(t) == 2 and t[1].isdigit():
                pc["mlag"] = int(t[1])
        elif block and block.startswith("interface Ethernet") and t[:1] == ["channel-group"] and len(t) >= 2 \
                and t[1].isdigit():
            mode = t[3] if len(t) >= 4 and t[2] == "mode" else "on"
            members.setdefault("Port-Channel" + t[1], []).append({"name": block[10:], "lacp": mode})
    for name, ms in members.items():
        pcs.setdefault(name, {"name": name, "num": int(name[12:]), "description": "", "mode": "access",
                              "accessVlan": 1, "nativeVlan": 1, "allowed": "", "routed": False,
                              "shutdown": False, "mlag": None, "members": []})["members"] = ms
    return sorted(pcs.values(), key=lambda x: x["num"])


def pc_vlan_list(text, field):
    """'10,20-30' / 'all' / 'none' for 'switchport trunk allowed vlan'."""
    t = re.sub(r"\s+", "", str(text or "").lower())
    if t in ("", "all"):
        return "all"
    if t == "none":
        return "none"
    for part in t.split(","):
        m = re.match(r"^(\d{1,4})(?:-(\d{1,4}))?$", part)
        if not m or not 1 <= int(m.group(1)) <= 4094 or (m.group(2) and not int(m.group(1)) < int(m.group(2)) <= 4094):
            raise ValueError("%s: VLAN list like 10,20-30 (1-4094), all or none" % field)
    return t


def parse_sys(text):
    """`show running-config` -> the settings shown on the System page."""
    st = {"hostname": "", "ipRouting": False, "defaultRoute": None, "users": [], "roles": [],
          "vrfs": {"default": _vrf_rec()}, "vrfUse": {}, "l3": {},
          "dot1x": {"enabled": False, "authMethod": "", "acctMethod": "", "radius": [], "srcIf": [],
                    "dynAuth": False, "lldpBypass": False, "eapolUnrespVlan": "", "aaaUnresp": "",
                    "avPairs": [], "acctInterval": "", "groups": [], "aaaUse": []},
          "banner": "", "varpMac": "",
          "snmp": {"contact": "", "location": "", "communities": [], "hosts": [], "vrfs": [], "traps": False,
                   "groups": [], "users": [], "views": []},
          "dns": {"servers": [], "domain": "", "domainCmd": "dns domain"},
          "ntp": {"servers": [], "timezone": ""}, "syslog": [],
          "stp": {"mode": "mstp", "priority": None, "bpduguard": False}, "mtu": {"l3": None}, "monitor": [], "acls": []}
    V = st["vrfs"]
    block = ""
    banner = None
    for l in (text or "").splitlines():
        if banner is not None:            # 'banner login' text runs until a line 'EOF'
            if l.strip() == "EOF":
                st["banner"], banner = "\n".join(banner), None
            else:
                banner.append(l)
            continue
        if l.strip() == "banner login":
            banner = []
            continue
        if l[:1] == " " and block == "dot1x":
            _dot1x_global_line(st["dot1x"], l.strip())
            continue
        if l[:1] == " " and block == "interface defaults":
            t = l.split()
            if t[:1] == ["mtu"] and len(t) == 2 and t[1].isdigit():
                st["mtu"]["l3"] = int(t[1])
            continue
        if l[:1] == " " and block.startswith("aaa group server radius ") and st["dot1x"]["groups"]:
            t = l.split()
            if t[:1] == ["server"] and len(t) >= 2:
                st["dot1x"]["groups"][-1]["servers"].append(
                    {"host": t[1], "vrf": t[t.index("vrf") + 1] if "vrf" in t[:-1] else "default"})
            continue
        if l[:1] == " ":
            # who uses a VRF (interfaces, eAPI, ...): deleting it would cut them off
            m = re.match(r"^\s+vrf (?:forwarding )?(\S+)\s*$", l)
            if m and block:
                st["vrfUse"].setdefault(m.group(1), []).append(block)
            if block.startswith("interface "):
                L3 = st["l3"].setdefault(block[10:], {"vrf": "default", "ip": [], "routed": False, "desc": "",
                                                      "shut": False, "raw": []})
                t = l.split()
                if len(L3["raw"]) < 60:
                    L3["raw"].append(l.strip())
                if t[:1] == ["description"]:
                    L3["desc"] = l.strip()[12:]
                elif t == ["shutdown"]:
                    L3["shut"] = True
                if m:
                    L3["vrf"] = m.group(1)
                elif t == ["no", "switchport"]:
                    L3["routed"] = True
                elif t[:2] in (["ip", "address"], ["ipv6", "address"]) and len(t) >= 3 and len(L3["ip"]) < 8:
                    L3["ip"].append(t[2] + (" (secondary)" if t[-1] == "secondary" else ""))
            continue
        if not l:
            continue
        block = l.strip()
        w = l.split()
        neg = w[0] == "no"
        x = w[1:] if neg else w
        vrf = x[x.index("vrf") + 1] if "vrf" in x[:-1] else "default"
        D1 = st["dot1x"]
        SN = st["snmp"]
        if w[0] == "hostname" and len(w) == 2:
            st["hostname"] = w[1]
        elif w[:3] == ["ip", "virtual-router", "mac-address"] and len(w) >= 4:
            st["varpMac"] = w[3]
        elif w[:2] == ["monitor", "session"] and len(w) >= 5 and w[3] in ("source", "destination"):
            ms = [m for m in st["monitor"] if m["name"] == w[2]]
            if not ms:
                ms = [{"name": w[2], "sources": [], "direction": "both", "acl": "", "dest": []}]
                st["monitor"].append(ms[0])
            m = ms[0]
            if w[3] == "source":
                m["sources"].append(w[4])
                if len(w) > 5 and w[5] in ("rx", "tx", "both"):
                    m["direction"] = w[5]
                if "access-group" in w[:-1]:
                    m["acl"] = w[w.index("access-group") + 1]
            else:
                m["dest"].append(" ".join(w[4:]))
        elif w[:2] == ["ip", "access-list"] and len(w) >= 3:
            st["acls"].append(w[-1])
        elif w[:2] == ["snmp-server", "contact"]:
            SN["contact"] = l.split(None, 2)[2] if len(w) > 2 else ""
        elif w[:2] == ["snmp-server", "location"]:
            SN["location"] = l.split(None, 2)[2] if len(w) > 2 else ""
        elif w[:2] == ["snmp-server", "community"] and len(w) >= 3:
            SN["communities"].append({"name": w[2], "access": "rw" if "rw" in w[3:] else "ro",
                                      "acl": next((w[i + 1] for i, t in enumerate(w[:-1]) if t in ("ipv4", "acl")), "")})
        elif w[:2] == ["snmp-server", "host"] and len(w) >= 4:
            h = {"host": w[2], "vrf": "default", "version": "1", "community": "", "line": l}
            r = w[3:]
            if r[:1] == ["vrf"] and len(r) >= 2:
                h["vrf"], r = r[1], r[2:]
            r = [t for t in r if t not in ("traps", "informs")]
            if r[:1] == ["version"] and len(r) >= 2:
                h["version"], r = r[1], r[2:]
                if h["version"] == "3" and r[:1] and r[0] in ("auth", "noauth", "priv"):
                    r = r[1:]
            h["community"] = r[0] if r else ""
            SN["hosts"].append(h)
        elif w[:2] == ["snmp-server", "group"] and len(w) >= 4:
            g = {"name": w[2], "version": w[3], "level": w[4] if len(w) > 4 and w[4] in ("auth", "noauth", "priv") else "",
                 "read": "", "write": "", "line": l}
            for i, t in enumerate(w[:-1]):
                if t in ("read", "write"):
                    g[t] = w[i + 1]
            SN["groups"].append(g)
        elif w[:2] == ["snmp-server", "user"] and len(w) >= 5:
            u = {"name": w[2], "group": w[3], "version": w[4].lstrip("v"), "auth": "", "priv": ""}
            for i, t in enumerate(w[:-1]):
                if t in ("auth", "priv") and w[i + 1] not in ("auth", "priv"):
                    u[t] = w[i + 1]
            SN["users"].append(u)
        elif w[:2] == ["snmp-server", "view"] and len(w) >= 4:
            SN["views"].append(w[2])
        elif w[:2] == ["snmp-server", "vrf"] and len(w) == 3:
            SN["vrfs"].append(w[2])
        elif l.strip() == "snmp-server enable traps":
            SN["traps"] = True
        elif w[:3] == ["aaa", "authentication", "login"] and "radius" in w:
            D1["loginRadius"] = True
            D1["aaaUse"].append(l.strip())
        elif l == "dot1x system-auth-control":
            D1["enabled"] = True
        elif w[:4] == ["aaa", "group", "server", "radius"] and len(w) == 5:
            D1["groups"].append({"name": w[4], "servers": []})
        elif l == "dot1x dynamic-authorization":
            D1["dynAuth"] = True
        elif l == "dot1x protocol lldp bypass":
            D1["lldpBypass"] = True
        elif w[:3] == ["aaa", "accounting", "update"] or w[:2] in (["eapol", "unresponsive"], ["aaa", "unresponsive"]):
            _dot1x_global_line(D1, l.strip())
        elif w[:4] == ["aaa", "authentication", "dot1x", "default"]:
            D1["authMethod"] = " ".join(w[4:])
            D1["aaaUse"].append(l.strip())
        elif w[:4] == ["aaa", "accounting", "dot1x", "default"]:
            D1["acctMethod"] = " ".join(w[4:])
            D1["aaaUse"].append(l.strip())
        elif w[:1] == ["aaa"] and w[1:2] in (["authentication"], ["authorization"], ["accounting"]) and "group" in w:
            D1["aaaUse"].append(l.strip())
        elif w[:2] == ["radius-server", "host"] and len(w) >= 3:
            r = {"host": w[2], "vrf": "default", "authPort": None, "acctPort": None, "key": False}
            for i, t in enumerate(w):
                if t in ("vrf", "auth-port", "acct-port") and i + 1 < len(w):
                    r[{"vrf": "vrf", "auth-port": "authPort", "acct-port": "acctPort"}[t]] = w[i + 1]
                elif t == "key":
                    r["key"] = True
                    break
            D1["radius"].append(r)
        elif w[:2] == ["ip", "radius"] and "source-interface" in w:
            D1["srcIf"].append({"vrf": w[w.index("vrf") + 1] if "vrf" in w[:-1] else "default",
                                "intf": w[w.index("source-interface") + 1] if w[-1] != "source-interface" else ""})
        elif x[:2] == ["vrf", "instance"] and len(x) >= 3 and not neg:
            V.setdefault(x[2], _vrf_rec())
        elif x[:2] == ["vrf", "definition"] and len(x) >= 3 and not neg:
            V.setdefault(x[2], _vrf_rec())
        elif x[:2] == ["ip", "routing"]:
            if neg and vrf not in V:      # 'no ip routing vrf X' alone does not define a VRF
                continue
            v = V.setdefault(vrf, _vrf_rec())
            v["ipv4"] = not neg
            v["ipv4Extra"] = "" if neg else " ".join(t for t in x[2:] if t not in ("vrf", vrf))
        elif x[:1] == ["ipv6"] and x[1:2] == ["unicast-routing"]:
            if not (neg and vrf not in V):
                V.setdefault(vrf, _vrf_rec())["ipv6"] = not neg
        elif not neg and x[:2] in (["ip", "route"], ["ipv6", "route"]):
            r = [t for t in x[2:]]
            if r[:1] == ["vrf"]:
                r = r[2:]
            if len(r) >= 2 and r[0] in ("0.0.0.0/0", "::/0"):
                V.setdefault(vrf, _vrf_rec())["gw4" if x[0] == "ip" else "gw6"] = r[1]
        elif w[0] == "username" and len(w) >= 2:
            u = {"name": w[1], "privilege": 1, "role": "", "password": False}
            for i, t in enumerate(w):
                if t == "privilege" and i + 1 < len(w) and w[i + 1].isdigit():
                    u["privilege"] = int(w[i + 1])
                elif t == "role" and i + 1 < len(w):
                    u["role"] = w[i + 1]
                elif t == "secret":
                    u["password"] = True
            old = next((x for x in st["users"] if x["name"] == u["name"]), None)
            if old:                 # 'username X ssh-key ...' and similar extra lines
                old["password"] = old["password"] or u["password"]
            else:
                st["users"].append(u)
        elif w[0] == "role" and len(w) == 2:
            st["roles"].append(w[1])
        elif w[:2] == ["ip", "name-server"]:
            vrf, rest = "default", w[2:]
            if rest[:1] == ["vrf"] and len(rest) >= 2:
                vrf, rest = rest[1], rest[2:]
            for ip in rest:
                st["dns"]["servers"].append({"vrf": vrf, "ip": ip})
        elif w[:2] == ["ip", "domain-name"] and len(w) == 3:
            st["dns"]["domain"], st["dns"]["domainCmd"] = w[2], "ip domain-name"
        elif w[:2] == ["dns", "domain"] and len(w) == 3:
            st["dns"]["domain"], st["dns"]["domainCmd"] = w[2], "dns domain"
        elif w[:2] == ["ntp", "server"] and len(w) >= 3:
            vrf, rest = "default", w[2:]
            if rest[:1] == ["vrf"] and len(rest) >= 3:
                vrf, rest = rest[1], rest[2:]
            st["ntp"]["servers"].append({"vrf": vrf, "host": rest[0], "prefer": "prefer" in rest[1:],
                                         "extra": " ".join(x for x in rest[1:] if x != "prefer")})
        elif w[:2] == ["clock", "timezone"] and len(w) == 3:
            st["ntp"]["timezone"] = w[2]
        elif w[0] == "logging" and "host" in w:
            i = w.index("host")
            vrf = w[2] if w[1:2] == ["vrf"] and len(w) > 2 else "default"
            if i + 1 < len(w):
                st["syslog"].append({"vrf": vrf, "host": w[i + 1], "extra": " ".join(w[i + 2:])})
        elif w[:2] == ["spanning-tree", "mode"] and len(w) == 3:
            st["stp"]["mode"] = w[2]
        elif w[:2] == ["spanning-tree", "priority"] and len(w) == 3 and w[2].isdigit():
            st["stp"]["priority"] = int(w[2])
        elif w[:4] == ["spanning-tree", "mst", "0", "priority"] and len(w) == 5 and w[4].isdigit():
            st["stp"]["priority"] = int(w[4])
        elif w[:2] == ["spanning-tree", "vlan-id"] and len(w) == 5 and w[3] == "priority" and w[4].isdigit():
            st["stp"]["priority"] = int(w[4])
            st["stp"]["priorityVlans"] = w[2]
        elif l == "spanning-tree edge-port bpduguard default":
            st["stp"]["bpduguard"] = True
    st["roles"] = sorted(set(SYS_ROLES) | set(st["roles"]))
    d = V["default"]
    st["ipRouting"], st["defaultRoute"] = d["ipv4"], ({"nh": d["gw4"]} if d["gw4"] else None)
    st["mlag"] = parse_mlag(text)
    st["portChannelList"] = parse_portchannels(text)
    st["vrfList"] = ["default"] + sorted(k for k in V if k != "default")
    st["recirc"] = parse_recirc(text)
    return st


def _stp_prio_cmd(stp, prio):
    if stp.get("mode") == "rapid-pvst":
        return "spanning-tree vlan-id %s priority %d" % (stp.get("priorityVlans") or "1-4094", prio)
    return "spanning-tree mst 0 priority %d" % prio


_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def sha512_crypt(pw, salt, rounds=5000):
    """SHA-512 crypt ($6$, Ulrich Drepper's spec) in pure Python: the crypt module is
    missing from newer Python releases."""
    p, s = pw.encode(), salt.encode()[:16]
    b = hashlib.sha512(p + s + p).digest()
    a = hashlib.sha512(p + s)
    n = len(p)
    while n > 64:
        a.update(b)
        n -= 64
    a.update(b[:n])
    n = len(p)
    while n:
        a.update(b if n & 1 else p)
        n >>= 1
    a = a.digest()
    dp = hashlib.sha512(p * len(p)).digest()
    P = (dp * (len(p) // 64 + 1))[:len(p)]
    ds = hashlib.sha512(s * (16 + a[0])).digest()
    S = (ds * (len(s) // 64 + 1))[:len(s)]
    c = a
    for i in range(rounds):
        h = hashlib.sha512()
        h.update(P if i & 1 else c)
        if i % 3:
            h.update(S)
        if i % 7:
            h.update(P)
        h.update(c if i & 1 else P)
        c = h.digest()
    order = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
             (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
             (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41)]
    out = ""
    for x, y, z in order:
        v = (c[x] << 16) | (c[y] << 8) | c[z]
        for _ in range(4):
            out += _B64[v & 63]
            v >>= 6
    v = c[63]
    for _ in range(2):
        out += _B64[v & 63]
        v >>= 6
    return "$6$%s$%s" % (salt[:16], out)


def _sha512_secret(pw):
    """'username X secret sha512 <hash>': the password itself never appears in the
    command, so it is not written to AAA accounting or the eAPI log."""
    return "secret sha512 " + sha512_crypt(pw, "".join(secrets.choice(_B64) for _ in range(16)))


def _sys_l3if(cur, d):
    """Add / edit / delete a layer-3 interface (VLAN interface) and move it to another VRF."""
    act = d.get("action")
    if act == "add":
        try:
            vid = int(d.get("vlan"))
        except (TypeError, ValueError):
            raise ValueError("VLAN must be a number")
        if not 1 <= vid <= 4094:
            raise ValueError("VLAN must be 1-4094")
        name = "Vlan%d" % vid
        if name in (cur.get("l3") or {}):
            raise ValueError("interface %s already exists: use Edit" % name)
        vrf = _sys_vrf(d.get("vrf"))
        ip = _l3_ip(d.get("ip"), required=True)
        desc = _l3_desc(d.get("desc"))
        cmds = ["interface " + name] + (["description " + desc] if desc else []) + \
            ([] if vrf == "default" else ["vrf " + vrf]) + ["ip address " + ip, "no shutdown", "exit"]
        return cmds, "add interface %s (%s, VRF %s)" % (name, ip, vrf)
    name = str(d.get("name", "")).strip()
    x = (cur.get("l3") or {}).get(name)
    if not _L3_NAME_RE.match(name) or not x:
        raise ValueError("no such interface: " + name)
    if act == "delete":
        if not name.startswith("Vlan"):
            raise ValueError("only VLAN interfaces can be deleted here")
        return ["no interface " + name], "delete interface " + name
    if act != "edit":
        raise ValueError("unknown action")
    if name.startswith("Management"):
        raise ValueError("the management interface is not changed from here")
    vrf = _sys_vrf(d.get("vrf"))
    cmds, what = ["interface " + name], []
    if "desc" in d and _l3_desc(d.get("desc")) != x["desc"]:
        desc = _l3_desc(d.get("desc"))
        cmds.append("description " + desc if desc else "no description")
        what.append("description")
    new_ip = _l3_ip(d.get("ip"), required=False) if "ip" in d else None
    old_ip = next((a for a in x["ip"] if ":" not in a and not a.endswith("(secondary)")), "")
    moved = vrf != x["vrf"]
    if moved:
        cmds.append("no vrf" if vrf == "default" else "vrf " + vrf)
        what.append("VRF %s -> %s" % (x["vrf"], vrf))
        ip = old_ip if new_ip is None else new_ip
        if ip:
            cmds.append("ip address " + ip)
        # 'vrf' removes every address: send the others again (secondary, IPv6, virtual-router)
        cmds += vrf_readd_lines("\n".join(x["raw"]), skip_primary="all" if not ip else True)
    elif new_ip is not None and new_ip != old_ip:
        cmds.append("ip address " + new_ip if new_ip else "no ip address")
    if new_ip is not None and new_ip != old_ip:
        what.append("IP %s -> %s" % (old_ip or "none", new_ip or "none"))
    if len(cmds) == 1:
        return [], ""
    return cmds + ["exit"], "interface %s: %s" % (name, ", ".join(what))


def _sys_recirc(cur, d):
    """Recirculation channel for mirror to the CPU (720XP): uses one front-panel port, which then
    carries no traffic. Only on the administrator's explicit request (Capture page)."""
    rc = cur.get("recirc") or {"channels": [], "ready": False}
    if d.get("action") == "remove":
        ch = [c for c in rc["channels"] if c["cpuMirror"]]
        if not ch:
            raise ValueError("no recirculation channel with cpu-mirror is configured")
        cmds = []
        for c in ch:
            for m in c["members"]:
                cmds += ["interface " + m, "no channel-group recirculation", "no traffic-loopback", "exit"]
            cmds.append("no interface " + c["name"])
        return cmds, "remove " + ", ".join(c["name"] for c in ch)
    port = str(d.get("port", "")).strip()
    if not _IFNAME_RE.match(port):
        raise ValueError("choose a free Ethernet port for the recirculation channel")
    if rc["ready"]:
        raise ValueError("a recirculation channel with cpu-mirror already exists")
    used = {n for c in rc["channels"] for n in c["members"]}
    if port in used:
        raise ValueError("%s is already in a recirculation channel" % port)
    raw = ((cur.get("l3") or {}).get(port) or {}).get("raw") or []
    if any(l.startswith(("channel-group ", "ip address ", "mlag ")) for l in raw):
        raise ValueError("%s is in use (port-channel member or routed port with an address): choose a free port" % port)
    nums = [c["num"] for c in rc["channels"]]
    ch = next((c for c in rc["channels"] if not c["members"]), None)
    num = ch["num"] if ch else next(n for n in range(1, 100) if n not in nums)
    cmds = ["interface Recirc-Channel%d" % num, "switchport recirculation features cpu-mirror", "exit",
            "interface " + port, "traffic-loopback source system device mac",
            "channel-group recirculation %d" % num, "exit"]
    return cmds, "recirculation channel %d for mirror to CPU on %s" % (num, port)


def _l3_ip(v, required):
    v = str(v or "").strip()
    if not v:
        if required:
            raise ValueError("IP address is needed, e.g. 10.1.1.1/24")
        return ""
    try:
        ipi = ipaddress.IPv4Interface(v)
    except ValueError:
        raise ValueError("IP address must look like 10.1.1.1/24")
    if "/" not in v:
        raise ValueError("IP address needs a prefix length, e.g. /24")
    return ipi.with_prefixlen


def _l3_desc(v):
    v = str(v or "").strip()
    if len(v) > 240 or any(ord(c) < 32 or ord(c) > 126 for c in v):
        raise ValueError("description: printable ASCII only, max 240 chars")
    return v


def sys_change(cur, section, data, me):
    """(commands, summary) for one section of the System page. `cur` is parse_sys() of the
    running-config, `data` the submitted form, `me` the signed-in user name."""
    _VRF_CTX.known = set(cur.get("vrfs") or {}) | {"default"}
    try:
        return _sys_change(cur, section, data, me)
    finally:
        _VRF_CTX.known = None


def _sys_change(cur, section, data, me):
    d = data if isinstance(data, dict) else {}
    cmds = []
    if section == "hostname":
        h = str(d.get("hostname", "")).strip()
        if not _SYS_HOST_RE.match(h):
            raise ValueError("host name: letters, digits, '-' and '.', max 63 characters")
        if h == cur.get("hostname"):
            return [], ""
        return ["hostname " + h], "hostname " + h
    if section == "routing":
        vrf = str(d.get("vrf") or "default").strip()
        if vrf not in cur["vrfs"]:
            raise ValueError("no such VRF: " + vrf)
        v, sfx = cur["vrfs"][vrf], ("" if vrf == "default" else " vrf " + vrf)
        on4, on6 = bool(d.get("ipv4")), bool(d.get("ipv6"))
        if on4 != v["ipv4"]:
            cmds.append(("ip routing" + sfx) if on4 else ("no ip routing" + sfx))
        if on6 != v["ipv6"]:
            cmds.append(("ipv6 unicast-routing" + sfx) if on6 else ("no ipv6 unicast-routing" + sfx))
        rt = "" if vrf == "default" else "vrf %s " % vrf
        for fam, key, pfx, ipcmd in (("IPv4", "gw4", "0.0.0.0/0", "ip"), ("IPv6", "gw6", "::/0", "ipv6")):
            nh = str(d.get(key) or "").strip()
            if nh:
                try:
                    a = ipaddress.ip_address(nh)
                except ValueError:
                    raise ValueError("%s default gateway: not a valid address" % fam)
                if a.version != (4 if fam == "IPv4" else 6):
                    raise ValueError("%s default gateway: not an %s address" % (fam, fam))
                nh = str(a)
            if (nh or None) != (v[key] or None):
                if v[key]:
                    cmds.append("no %s route %s%s %s" % (ipcmd, rt, pfx, v[key]))
                if nh:
                    cmds.append("%s route %s%s %s" % (ipcmd, rt, pfx, nh))
        return cmds, "VRF %s: IPv4 routing %s, IPv6 routing %s" % (vrf, "on" if on4 else "off", "on" if on6 else "off")
    if section == "l3if":
        return _sys_l3if(cur, d)
    if section == "recirc":
        return _sys_recirc(cur, d)
    if section == "vrf":
        name = str(d.get("name", "")).strip()
        if d.get("delete"):
            if name not in cur["vrfs"] or name == "default":
                raise ValueError("no such VRF")
            if name == d.get("_mgmtVrf"):
                raise ValueError("VRF %s is the management VRF; EOSView does not delete it" % name)
            used = cur.get("vrfUse", {}).get(name)
            if used:
                raise ValueError("VRF %s is in use (%s); move those to another VRF first" % (
                    name, ", ".join(used[:5]) + (" ..." if len(used) > 5 else "")))
            v = cur["vrfs"][name]
            pre = (["no ipv6 unicast-routing vrf " + name] if v["ipv6"] else []) + \
                  (["no ip routing vrf " + name] if v["ipv4"] else []) + \
                  (["no ip route vrf %s 0.0.0.0/0 %s" % (name, v["gw4"])] if v["gw4"] else []) + \
                  (["no ipv6 route vrf %s ::/0 %s" % (name, v["gw6"])] if v["gw6"] else [])
            return pre + ["no vrf instance " + name], "delete VRF " + name
        if not _SYS_VRF_RE.match(name) or name.lower() == "default":
            raise ValueError("VRF name: starts with a letter; letters, digits, '_', '-' and '.'")
        if name in cur["vrfs"]:
            raise ValueError("VRF %s already exists" % name)
        cmds = ["vrf instance " + name, "exit"]
        if d.get("ipv4"):
            cmds.append("ip routing vrf " + name)
        if d.get("ipv6"):
            cmds.append("ipv6 unicast-routing vrf " + name)
        return cmds, "add VRF " + name
    if section == "user":
        name = str(d.get("name", "")).strip()
        if not _SYS_USER_RE.match(name):
            raise ValueError("user name: letters, digits, '.', '_' and '-', max 32 characters")
        old = next((u for u in cur["users"] if u["name"] == name), None)
        if d.get("delete"):
            if not old:
                raise ValueError("no such user")
            if name == me:
                raise ValueError("you cannot delete the user you are signed in with")
            admins = [u for u in cur["users"] if u["privilege"] >= 15 and u["password"] and u["name"] != name]
            if not admins:
                raise ValueError("this is the last privilege-15 user with a password: keep it")
            return ["no username " + name], "delete user " + name
        priv = int(d.get("privilege") or 1)
        if priv not in (1, 15):
            raise ValueError("privilege is 1 or 15")
        role = str(d.get("role") or "")
        if role and role not in cur["roles"]:
            raise ValueError("unknown role")
        pw = str(d.get("password") or "")
        if old is None and not pw:
            raise ValueError("a new user needs a password")
        if pw and (len(pw) < 8 or len(pw) > 128 or any(ord(c) < 33 or ord(c) > 126 for c in pw)):
            raise ValueError("password: 8-128 printable characters, no spaces")
        if name == me and (priv < 15 or (role and role != "network-admin")):
            raise ValueError("you cannot lower the privilege of the user you are signed in with")
        c = "username %s privilege %d" % (name, priv) + (" role " + role if role else "")
        if pw:
            c += " " + _sha512_secret(pw)
        cmds.append(c)
        if old and not role and old.get("role"):
            cmds.append("no username %s role" % name)
        return cmds, "%s user %s (privilege %d%s%s)" % ("update" if old else "add", name, priv,
                                                      ", role " + role if role else "",
                                                      ", new password" if pw and old else "")
    if section == "dns":
        new = []
        for s in d.get("servers") or []:
            new.append({"vrf": _sys_vrf(s.get("vrf")), "ip": _sys_ip(s.get("ip"), "name server")})
        if len(new) > 6:
            raise ValueError("at most 6 name servers")
        key = lambda s: (s["vrf"], s["ip"])
        for s in cur["dns"]["servers"]:
            if key(s) not in {key(x) for x in new}:
                cmds.append("no ip name-server vrf %s %s" % (s["vrf"], s["ip"]))
        for s in new:
            if key(s) not in {key(x) for x in cur["dns"]["servers"]}:
                cmds.append("ip name-server vrf %s %s" % (s["vrf"], s["ip"]))
        dom = str(d.get("domain") or "").strip()
        if dom and not _SYS_DOMAIN_RE.match(dom):
            raise ValueError("invalid domain name")
        if dom != cur["dns"]["domain"]:
            dc = cur["dns"].get("domainCmd") or "dns domain"
            cmds.append(dc + " " + dom if dom else "no " + dc)
        return cmds, "DNS servers %s, domain %s" % (", ".join(s["ip"] for s in new) or "none", dom or "none")
    if section == "ntp":
        new = []
        for s in d.get("servers") or []:
            new.append({"vrf": _sys_vrf(s.get("vrf")), "host": _sys_host(s.get("host"), "NTP server"),
                        "prefer": bool(s.get("prefer"))})
        if len(new) > 8:
            raise ValueError("at most 8 NTP servers")
        if len({s["vrf"] for s in new}) > 1:
            raise ValueError("EOS needs all NTP servers in the same VRF (found: %s)"
                             % ", ".join(sorted({s["vrf"] for s in new})))
        old = {(s["vrf"], s["host"]): s for s in cur["ntp"]["servers"]}
        nk = {(s["vrf"], s["host"]) for s in new}
        vrfp = lambda v: "" if v == "default" else "vrf %s " % v
        for k, s in old.items():
            if k not in nk:
                cmds.append("no ntp server %s%s" % (vrfp(s["vrf"]), s["host"]))
        for s in new:
            o = old.get((s["vrf"], s["host"]))
            if not o or o["prefer"] != s["prefer"]:
                extra = (" " + o["extra"]) if o and o.get("extra") else ""
                cmds.append("ntp server %s%s%s%s" % (vrfp(s["vrf"]), s["host"], " prefer" if s["prefer"] else "", extra))
        tz = str(d.get("timezone") or "").strip()
        if tz and not _SYS_TZ_RE.match(tz):
            raise ValueError("invalid time zone")
        if tz != cur["ntp"]["timezone"]:
            cmds.append("clock timezone " + tz if tz else "no clock timezone")
        return cmds, "NTP servers %s, time zone %s" % (", ".join(s["host"] for s in new) or "none", tz or "UTC")
    if section == "syslog":
        new = [{"vrf": _sys_vrf(s.get("vrf")), "host": _sys_host(s.get("host"), "syslog server")}
               for s in d.get("servers") or []]
        if len(new) > 8:
            raise ValueError("at most 8 syslog servers")
        vrfp = lambda v: "" if v == "default" else "vrf %s " % v
        ok = {(s["vrf"], s["host"]) for s in cur["syslog"]}
        nk = {(s["vrf"], s["host"]) for s in new}
        for s in cur["syslog"]:
            if (s["vrf"], s["host"]) not in nk:
                cmds.append("no logging %shost %s" % (vrfp(s["vrf"]), s["host"]))
        for s in new:
            if (s["vrf"], s["host"]) not in ok:
                cmds.append("logging %shost %s" % (vrfp(s["vrf"]), s["host"]))
        return cmds, "syslog servers %s" % (", ".join(s["host"] for s in new) or "none")
    if section == "dot1x":
        c = cur["dot1x"]
        on = bool(d.get("enabled"))
        if on and not c["radius"]:
            raise ValueError("802.1X needs a RADIUS server: add one in the RADIUS servers card first")
        names = ["radius"] + [g["name"] for g in c["groups"]]
        # keep the groups in use when the request does not name one
        _grp = lambda m: m.split()[-1] if m and m.split()[-2:-1] == ["group"] else ""
        ag = str(d.get("authGroup") or _grp(c["authMethod"]) or "radius")
        cg = str(d.get("acctGroup") or _grp(c["acctMethod"]) or ag)
        if ag not in names or cg not in names:
            raise ValueError("choose 'radius' (all servers) or an existing RADIUS server group")
        if on and c["authMethod"] != "group " + ag and (d.get("authGroup") or not c["authMethod"]):
            cmds.append("aaa authentication dot1x default group " + ag)
        acct = bool(d.get("accounting"))
        if acct and c["acctMethod"] != "start-stop group " + cg and (d.get("acctGroup") or not c["acctMethod"]):
            cmds.append("aaa accounting dot1x default start-stop group " + cg)
        elif not acct and c["acctMethod"]:
            cmds.append("no aaa accounting dot1x default")
        if on != c["enabled"]:
            cmds.append(("" if on else "no ") + "dot1x system-auth-control")
        for k, cmd in (("dynAuth", "dot1x dynamic-authorization"), ("lldpBypass", "dot1x protocol lldp bypass")):
            if k in d and bool(d[k]) != c[k]:
                cmds.append(("" if d[k] else "no ") + cmd)
        sub = []
        if "eapolUnrespVlan" in d:
            v = str(d.get("eapolUnrespVlan") or "").strip()
            if v and not (v.isdigit() and 1 <= int(v) <= 4094):
                raise ValueError("EAPOL unresponsive VLAN: 1-4094")
            if v != c["eapolUnrespVlan"]:
                # EOS needs the full line to negate it ("no eapol unresponsive action" is incomplete)
                sub.append("eapol unresponsive action traffic allow vlan " + v if v else
                           "no eapol unresponsive action traffic allow vlan " + c["eapolUnrespVlan"])
        if "aaaUnresp" in d:
            v = str(d.get("aaaUnresp") or "").strip()
            if v not in ("", "allow") and not (v.isdigit() and 1 <= int(v) <= 4094):
                raise ValueError("RADIUS unresponsive VLAN: 1-4094")
            if v != c["aaaUnresp"]:
                ov = c["aaaUnresp"]
                sub.append(("aaa unresponsive action apply cached-results else traffic allow" +
                            ("" if v == "allow" else " vlan " + v)) if v else
                           "no aaa unresponsive action apply cached-results else traffic allow" +
                           ("" if ov == "allow" else " vlan " + ov))
        if "avPairs" in d:
            want = [x for x in DOT1X_AVPAIRS if x in (d.get("avPairs") or [])]
            for x in DOT1X_AVPAIRS:
                if x in want and x not in c["avPairs"]:
                    sub.append("radius av-pair " + x)
                elif x not in want and x in c["avPairs"]:
                    sub.append("no radius av-pair " + x)
        if "acctInterval" in d:
            v = str(d.get("acctInterval") or "").strip()
            if v and not (v.isdigit() and 5 <= int(v) <= 65535):
                raise ValueError("accounting update interval: 5-65535 seconds")
            if v != c["acctInterval"]:
                sub.append("aaa accounting update interval %s seconds" % (v or c["acctInterval"]) if v else
                           "no aaa accounting update interval %s seconds" % c["acctInterval"])
        if sub:
            cmds += ["dot1x"] + sub + ["exit"]
        return cmds, "802.1X %s" % ("on" if on else "off")
    if section == "radiusgroup":
        c = cur["dot1x"]
        name = str(d.get("name") or "")
        if not re.match(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}$", name) or name.lower() in ("radius", "tacacs+", "default"):
            raise ValueError("group name: starts with a letter; letters, digits, '_', '-', '.'")
        old = next((g for g in c["groups"] if g["name"] == name), None)
        if d.get("delete"):
            if not old:
                raise ValueError("no such group")
            used = [u for u in c["aaaUse"] if re.search(r"\bgroup %s\b" % re.escape(name), u)]
            if used:
                raise ValueError("group %s is used by: %s" % (name, "; ".join(used)))
            return ["no aaa group server radius " + name], "delete RADIUS group " + name
        known = {(r["host"], r["vrf"]) for r in c["radius"]}
        want = []
        for x in d.get("servers") or []:
            k = (str(x.get("host") or ""), str(x.get("vrf") or "default"))
            if k not in known:
                raise ValueError("%s is not a configured RADIUS server" % k[0])
            if k not in want:
                want.append(k)
        if not want:
            raise ValueError("choose at least one server")
        have = [(x["host"], x["vrf"]) for x in (old or {}).get("servers", [])]
        sfx = lambda v: "" if v == "default" else " vrf " + v
        sub = ["no server %s%s" % (h, sfx(v)) for h, v in have if (h, v) not in want] + \
              ["server %s%s" % (h, sfx(v)) for h, v in want if (h, v) not in have]
        if not sub:
            return [], ""
        return ["aaa group server radius " + name] + sub + ["exit"], "RADIUS group %s: %s" % (name, ", ".join(h for h, v in want))
    if section == "radius":
        c = cur["dot1x"]
        # RADIUS servers: keep unchanged ones as they are (their key stays encrypted on the switch)
        want, seen = [], set()
        for r in d.get("radius") or []:
            host = _sys_host(r.get("host"), "RADIUS server")
            vrf = _sys_vrf(r.get("vrf"))
            if (host, vrf) in seen:
                raise ValueError("RADIUS server %s is listed twice" % host)
            seen.add((host, vrf))
            key = str(r.get("key") or "")
            if key and (len(key) > 64 or re.search(r"\s|[\"'`]", key)):
                raise ValueError("RADIUS key: up to 64 characters, no spaces or quotes")
            want.append((host, vrf, key))
        old = {(r["host"], r["vrf"]): r for r in c["radius"]}
        sfx = lambda v: "" if v == "default" else " vrf " + v
        for (h, v), r in old.items():
            if (h, v) not in seen:
                cmds.append("no radius-server host %s%s" % (h, sfx(v)))
        for h, v, key in want:
            o = old.get((h, v))
            if not o and not key:
                raise ValueError("RADIUS server %s: enter the shared key" % h)
            if key:
                cmds.append("radius-server host %s%s key 0 %s" % (h, sfx(v), key))
        # source interface: one per VRF. "srcIfs" is the full wanted list; "srcIf" changes a single VRF
        def _si(x):
            intf = str(x.get("intf") or "").strip()
            if intf and not re.match(r"^(Management|Loopback|Vlan|Ethernet|Port-Channel)[0-9/.]+$", intf):
                raise ValueError("source interface: e.g. Management1, Loopback0 or Vlan99")
            return _sys_vrf(x.get("vrf")), intf
        cur_si = {x["vrf"]: x["intf"] for x in c["srcIf"]}
        if isinstance(d.get("srcIfs"), list):
            want_si = {}
            for x in d["srcIfs"][:32]:
                if not isinstance(x, dict):
                    raise ValueError("source interface: bad entry")
                sv, intf = _si(x)
                if not intf:
                    continue
                if sv in want_si:
                    raise ValueError("source interface: VRF %s is listed twice (one interface per VRF)" % sv)
                want_si[sv] = intf
            for sv in cur_si:
                if sv not in want_si:
                    cmds.append("no ip radius%s source-interface" % sfx(sv))
            for sv, intf in want_si.items():
                if cur_si.get(sv) != intf:
                    cmds.append("ip radius%s source-interface %s" % (sfx(sv), intf))
        else:
            si = d.get("srcIf") or {}
            sv, intf = _si(si)
            if intf and cur_si.get(sv) != intf:
                cmds.append("ip radius%s source-interface %s" % (sfx(sv), intf))
            elif not intf and sv in cur_si and si.get("clear"):
                cmds.append("no ip radius%s source-interface" % sfx(sv))
        if c["enabled"] and not want:
            raise ValueError("802.1X is on and needs at least one RADIUS server: turn 802.1X off first")
        return cmds, "RADIUS servers: %s" % (", ".join(h for h, v, k in want) or "none")
    if section == "mlag":
        m = cur["mlag"]
        ports = set(d.get("_ports") or [])
        if d.get("remove"):
            if not m["configured"]:
                raise ValueError("MLAG is not configured")
            return ["no mlag configuration"], "remove the MLAG configuration"
        dom = str(d.get("domainId") or "").strip()
        if not _MLAG_DOMAIN_RE.match(dom):
            raise ValueError("domain ID: letters, digits, '_', '-' and '.', the same on both switches")
        try:
            vlan = int(d.get("vlan") or 4094)
            pcn = int(d.get("portChannel") or 1000)
        except (TypeError, ValueError):
            raise ValueError("VLAN and port-channel are numbers")
        if not 2 <= vlan <= 4094:
            raise ValueError("peer VLAN: 2-4094")
        if not 1 <= pcn <= 2000:
            raise ValueError("peer-link port-channel: 1-2000")
        try:
            local = ipaddress.ip_interface(str(d.get("localIp") or "").strip())
            peer = ipaddress.ip_address(str(d.get("peerIp") or "").strip())
        except ValueError:
            raise ValueError("local address is like 10.255.255.1/30 and peer address like 10.255.255.2")
        if local.version != 4 or peer.version != 4 or peer not in local.network or peer == local.ip:
            raise ValueError("the peer address must be another IPv4 address in the local subnet")
        links = expand_ports(d.get("links"), ports) if isinstance(d.get("links"), str) else \
            [str(x).strip() for x in d.get("links") or [] if str(x).strip()]
        if not links and not m["configured"]:
            raise ValueError("choose the ports of the peer link (at least one, two recommended)")
        for x in links:
            if not re.match(r"^Ethernet[0-9/]+$", x) or (ports and x not in ports):
                raise ValueError("unknown port %s" % x)
        rd = str(d.get("reloadDelay") or "").strip()
        rdn = str(d.get("reloadDelayNonMlag") or "").strip()
        for v in (rd, rdn):
            if v and not (v.isdigit() and 0 <= int(v) <= 86400):
                raise ValueError("reload delay: seconds, 0-86400")
        pc, sfx = "Port-Channel%d" % pcn, "MLAGPEER"
        cmds = ["vlan %d" % vlan, "name MLAG-PEER", "trunk group " + sfx, "exit",
                "no spanning-tree vlan-id %d" % vlan,
                "interface " + pc, "description MLAG peer link", "switchport mode trunk",
                "switchport trunk group " + sfx, "exit"]
        for x in links:
            cmds += ["interface " + x, "channel-group %d mode active" % pcn, "exit"]
        cmds += ["interface Vlan%d" % vlan, "description MLAG peer", "no autostate",
                 "ip address %s" % local.with_prefixlen, "exit",
                 "mlag configuration", "domain-id " + dom, "local-interface Vlan%d" % vlan,
                 "peer-address %s" % peer, "peer-link " + pc]
        if rd:
            cmds.append("reload-delay mlag %s" % rd)
        elif m["reloadDelay"]:
            cmds.append("no reload-delay mlag")
        if rdn:
            cmds.append("reload-delay non-mlag %s" % rdn)
        elif m["reloadDelayNonMlag"]:
            cmds.append("no reload-delay non-mlag")
        cmds.append("exit")
        return cmds, "MLAG domain %s, peer link %s (%s), peer %s" % (dom, pc, ", ".join(links) or "unchanged", peer)
    if section == "varp":
        mac = str(d.get("mac") or "").strip().lower()
        if mac:
            hexs = re.sub(r"[^0-9a-f]", "", mac)
            if len(hexs) != 12 or not re.match(r"^[0-9a-f:.-]+$", mac):
                raise ValueError("virtual router MAC: e.g. 00:1c:73:00:00:99")
            if int(hexs[1], 16) & 1:
                raise ValueError("virtual router MAC must be a unicast address")
            mac = ":".join(hexs[i:i + 2] for i in range(0, 12, 2))
        oh = re.sub(r"[^0-9a-f]", "", (cur.get("varpMac") or "").lower())
        old = ":".join(oh[i:i + 2] for i in range(0, 12, 2)) if len(oh) == 12 else ""
        if mac == old:
            return [], ""
        if not mac:
            # EOS needs the address to negate it ("no ip virtual-router mac-address" is incomplete)
            return ["no ip virtual-router mac-address " + old], "remove the virtual router MAC"
        return ["ip virtual-router mac-address " + mac], "virtual router MAC " + mac
    if section == "portchannel":
        pcs = {x["name"]: x for x in cur.get("portChannelList") or []}
        ports = set(d.get("_ports") or [])
        peer = cur["mlag"].get("peerLink") or ""
        act = d.get("action")
        try:
            num = int(d.get("num"))
        except (TypeError, ValueError):
            raise ValueError("port-channel number: 1-2000")
        if not 1 <= num <= 2000:
            raise ValueError("port-channel number: 1-2000")
        name = "Port-Channel%d" % num
        pc = pcs.get(name)
        if name == peer:
            raise ValueError("%s is the MLAG peer link: change it in the MLAG card" % name)
        if act == "delete":
            if not pc:
                raise ValueError("%s does not exist" % name)
            cmds = []
            for m in pc["members"]:
                cmds += ["interface " + m["name"], "no channel-group", "exit"]
            return cmds + ["no interface " + name], "delete %s (members %s become normal ports)" % (
                name, ", ".join(m["name"] for m in pc["members"]) or "none")
        if act not in ("create", "edit"):
            raise ValueError("bad action")
        if act == "create" and pc:
            raise ValueError("%s already exists" % name)
        if act == "edit" and not pc:
            raise ValueError("%s does not exist" % name)
        lacp = str(d.get("lacp") or "active")
        if lacp not in ("active", "passive", "on"):
            raise ValueError("LACP mode: active, passive or on (static)")
        mem = d.get("members")
        mem = expand_ports(mem, ports) if isinstance(mem, str) else [str(x).strip() for x in mem or [] if str(x).strip()]
        if not mem:
            raise ValueError("choose at least one member port")
        if len(mem) > 16:
            raise ValueError("at most 16 member ports")
        other = {m["name"]: p["name"] for p in pcs.values() for m in p["members"] if p["name"] != name}
        for x in mem:
            if not re.match(r"^Ethernet[0-9/]+$", x) or (ports and x not in ports):
                raise ValueError("unknown port %s" % x)
            if x in other:
                raise ValueError("%s is already a member of %s" % (x, other[x]))
        desc = str(d.get("description") or "").strip()
        if len(desc) > 100 or re.search(r"[^\x20-\x7e]", desc):
            raise ValueError("description: plain text, at most 100 characters")
        mode = str(d.get("mode") or "access")
        if mode not in ("access", "trunk"):
            raise ValueError("mode: access or trunk")
        cmds = ["interface " + name]
        old = pc or {}
        if desc != old.get("description", ""):
            cmds.append("description " + desc if desc else "no description")
        if mode == "access":
            try:
                v = int(d.get("accessVlan") or 1)
            except (TypeError, ValueError):
                raise ValueError("access VLAN: 1-4094")
            if not 1 <= v <= 4094:
                raise ValueError("access VLAN: 1-4094")
            if act == "create" or old.get("mode") != "access":
                cmds.append("switchport mode access")
            if act == "create" or old.get("accessVlan") != v:
                cmds.append("switchport access vlan %d" % v)
        else:
            try:
                nv = int(d.get("nativeVlan") or 1)
            except (TypeError, ValueError):
                raise ValueError("native VLAN: 1-4094")
            if not 1 <= nv <= 4094:
                raise ValueError("native VLAN: 1-4094")
            al = pc_vlan_list(d.get("allowed"), "allowed VLANs")
            if act == "create" or old.get("mode") != "trunk":
                cmds.append("switchport mode trunk")
            if act == "create" or old.get("nativeVlan") != nv:
                cmds.append("switchport trunk native vlan %d" % nv)
            if al != (old.get("allowed") or "all"):
                cmds.append("switchport trunk allowed vlan " + al)
        if "mlag" in d and cur["mlag"].get("configured"):
            mid = d.get("mlag")
            if mid in (None, ""):
                if old.get("mlag") is not None:
                    cmds.append("no mlag")
            else:
                try:
                    mid = int(mid)
                except (TypeError, ValueError):
                    raise ValueError("MLAG id is a number")
                if not 1 <= mid <= 2000:
                    raise ValueError("MLAG id: 1-2000")
                if any(p["mlag"] == mid and p["name"] != name for p in pcs.values()):
                    raise ValueError("MLAG id %d is already used" % mid)
                if old.get("mlag") != mid:
                    cmds.append("mlag %d" % mid)
        cmds.append("exit")
        if len(cmds) == 2:
            cmds = []
        oldm = {m["name"]: m["lacp"] for m in old.get("members") or []}
        for x in sorted(oldm):
            if x not in mem:
                cmds += ["interface " + x, "no channel-group", "exit"]
        for x in mem:
            if oldm.get(x) != lacp:
                cmds += ["interface " + x, "channel-group %d mode %s" % (num, lacp), "exit"]
        if not cmds:
            return [], ""
        what = "%s %s: members %s, LACP %s, %s" % ("create" if act == "create" else "change", name, ", ".join(mem),
                                                  "static (on)" if lacp == "on" else lacp,
                                                  "access VLAN %s" % d.get("accessVlan") if mode == "access" else "trunk")
        return cmds, what
    if section == "mlagpc":
        name = str(d.get("name") or "")
        pc = next((x for x in cur["mlag"]["portChannels"] if x["name"] == name), None)
        if not pc:
            raise ValueError("no such port-channel")
        if pc["peerLink"]:
            raise ValueError("%s is the MLAG peer link" % name)
        mid = d.get("mlag")
        if mid in (None, ""):
            if pc["mlag"] is None:
                return [], ""
            return ["interface " + name, "no mlag", "exit"], "%s: no MLAG id" % name
        try:
            mid = int(mid)
        except (TypeError, ValueError):
            raise ValueError("MLAG id is a number")
        if not 1 <= mid <= 2000:
            raise ValueError("MLAG id: 1-2000")
        if any(x["mlag"] == mid and x["name"] != name for x in cur["mlag"]["portChannels"]):
            raise ValueError("MLAG id %d is already used" % mid)
        return ["interface " + name, "mlag %d" % mid, "exit"], "%s: MLAG id %d" % (name, mid)
    if section == "banner":
        # keep the text as typed (leading blank lines, spaces): restoring a banner must give
        # back exactly what was there; only trailing empty lines are dropped
        t = str(d.get("text") or "").replace("\r", "").rstrip("\n")
        if not t.strip():
            t = ""
        if len(t) > 2000 or t.count("\n") > 40:
            raise ValueError("banner: at most 40 lines / 2000 characters")
        if re.search(r"[^\x20-\x7e\n\t]", t):
            raise ValueError("banner: plain ASCII text only")
        if any(x.strip() == "EOF" for x in t.split("\n")):
            raise ValueError("banner: a line may not be just 'EOF'")
        if t == cur["banner"].rstrip("\n") or (not t and not cur["banner"].strip()):
            return [], ""
        if not t:
            return ["no banner login"], "remove the login banner"
        return [{"cmd": "banner login", "input": t + "\nEOF"}], "login banner (%d lines)" % (t.count("\n") + 1)
    if section == "snmp":
        c = cur["snmp"]
        for k, what in (("contact", "contact"), ("location", "location")):
            v = " ".join(str(d.get(k) or "").split())
            if len(v) > 120 or re.search(r"[^\x20-\x7e]", v):
                raise ValueError("SNMP %s: plain text, up to 120 characters" % what)
            if v != c[k]:
                cmds.append(("snmp-server %s %s" % (k, v)) if v else "no snmp-server " + k)
        # communities: [{id} (keep) or {name, access}]
        keep, add = set(), []
        for x in d.get("communities") or []:
            if x.get("id") is not None and str(x.get("id")).isdigit() and int(x["id"]) < len(c["communities"]):
                keep.add(int(x["id"]))
                continue
            name = str(x.get("name") or "")
            if not _SNMP_COMM_RE.match(name):
                raise ValueError("SNMP community: 1-32 characters, no spaces or quotes")
            add.append("snmp-server community %s %s" % (name, "rw" if x.get("access") == "rw" else "ro"))
        for i, x in enumerate(c["communities"]):
            if i not in keep:
                cmds.append("no snmp-server community " + x["name"])
        cmds += add
        # trap hosts: [{id} or {host, vrf, community}] (SNMP v2c)
        keep, add = set(), []
        for x in d.get("hosts") or []:
            if x.get("id") is not None and str(x.get("id")).isdigit() and int(x["id"]) < len(c["hosts"]):
                keep.add(int(x["id"]))
                continue
            host = _sys_host(x.get("host"), "SNMP trap host")
            vrf = _sys_vrf(x.get("vrf"))
            com = str(x.get("community") or "")
            if not _SNMP_COMM_RE.match(com):
                raise ValueError("SNMP trap host %s: enter the community or v3 user (1-32 characters, no spaces)" % host)
            if x.get("version") == "3":
                lvl = x.get("level") if x.get("level") in ("auth", "priv", "noauth") else "priv"
                add.append("snmp-server host %s%s version 3 %s %s" % (host, "" if vrf == "default" else " vrf " + vrf, lvl, com))
            else:
                add.append("snmp-server host %s%s version 2c %s" % (host, "" if vrf == "default" else " vrf " + vrf, com))
        for i, x in enumerate(c["hosts"]):
            if i not in keep:
                cmds.append("no " + x["line"])
        cmds += add
        vrfs = []
        for v in d.get("vrfs") or []:
            v = _sys_vrf(v)
            if v not in vrfs:
                vrfs.append(v)
        for v in c["vrfs"]:
            if v not in vrfs:
                cmds.append("no snmp-server vrf " + v)
        for v in vrfs:
            if v not in c["vrfs"]:
                cmds.append("snmp-server vrf " + v)
        traps = bool(d.get("traps"))
        if traps != c["traps"]:
            cmds.append(("" if traps else "no ") + "snmp-server enable traps")
        return cmds, "SNMP settings"
    if section == "snmpv3":
        c = cur["snmp"]
        sfx = []
        if "group" in d:            # add / replace / delete a group
            g = d["group"] or {}
            name = str(g.get("name") or "")
            if not re.match(r"^[A-Za-z0-9_.-]{1,32}$", name):
                raise ValueError("group name: letters, digits, '_', '-', '.'")
            old = [x for x in c["groups"] if x["name"] == name]
            for x in old:
                cmds.append("no " + x["line"])
            if not g.get("delete"):
                lvl = g.get("level") if g.get("level") in ("auth", "priv", "noauth") else "priv"
                if "all" not in c["views"]:
                    cmds.append("snmp-server view all iso included")
                cmds.append("snmp-server group %s v3 %s read all%s" % (name, lvl, " write all" if g.get("write") else ""))
            elif not old:
                raise ValueError("no such group")
            elif any(u["group"] == name for u in c["users"]):
                raise ValueError("group %s has users: delete them first" % name)
            return cmds, "SNMPv3 group %s" % name
        u = d.get("user") or {}
        name = str(u.get("name") or "")
        if not re.match(r"^[A-Za-z0-9_.-]{1,32}$", name):
            raise ValueError("user name: letters, digits, '_', '-', '.'")
        old = next((x for x in c["users"] if x["name"] == name), None)
        if u.get("delete"):
            if not old:
                raise ValueError("no such user")
            return ["no snmp-server user %s %s v3" % (name, old["group"])], "delete SNMPv3 user " + name
        grp = str(u.get("group") or "")
        if not any(x["name"] == grp for x in c["groups"]):
            raise ValueError("choose an existing SNMPv3 group")
        auth = u.get("auth") if u.get("auth") in ("sha", "sha256", "sha384", "sha512", "md5") else "sha256"
        priv = u.get("priv") if u.get("priv") in ("aes", "aes192", "aes256", "des", "") else "aes"
        ap, pp = str(u.get("authPass") or ""), str(u.get("privPass") or "")
        for v, what in ((ap, "authentication"), (pp, "privacy")):
            if v and (len(v) < 8 or len(v) > 64 or re.search(r"[\s\"'`]", v)):
                raise ValueError("%s password: 8-64 characters, no spaces or quotes" % what)
        if not ap or (priv and not pp):
            raise ValueError("enter the authentication%s password" % (" and privacy" if priv else ""))
        if old and old["group"] != grp:
            cmds.append("no snmp-server user %s %s v3" % (name, old["group"]))
        cmds.append("snmp-server user %s %s v3 auth %s %s%s" % (name, grp, auth, ap, " priv %s %s" % (priv, pp) if priv else ""))
        return cmds, "SNMPv3 user " + name
    if section in ("addrlock", "addrlockvlan", "addrlockexcl"):
        a = cur.get("_addrlock") or parse_addrlock("")
        ver = _ver_tuple(d.get("_eos") or "")
        vtxt = lambda v: "%d.%d.%d" % v
        if ver is not None and ver < ADDRLOCK_EDIT_FROM:
            raise ValueError("address locking is edited here from EOS %s on (VLAN and port sub-modes). "
                             "Upgrade EOS; 4.36 or later is recommended" % vtxt(ADDRLOCK_EDIT_FROM))
        intf_re = r"^(Ethernet|Port-Channel)\d+(/\d+){0,2}$"
        known_if = set(d.get("_ports") or []) | set(d.get("_pcs") or [])

        def iflist(v, what):
            out = []
            for x in re.split(r"[,\s]+", str(v or "").strip()):
                if not x:
                    continue
                x = re.sub(r"^(?i:et(?:hernet)?)(?=\d)", "Ethernet", x)
                x = re.sub(r"^(?i:po(?:rt-channel)?)(?=\d)", "Port-Channel", x)
                if not re.match(intf_re, x):
                    raise ValueError("%s: %s is not an Ethernet or Port-Channel interface" % (what, x))
                if known_if and x not in known_if:
                    raise ValueError("%s: no such interface %s" % (what, x))
                if x not in out:
                    out.append(x)
            if len(out) > 64:
                raise ValueError("%s: at most 64 interfaces" % what)
            return out
        if section == "addrlock":
            mode = str(d.get("mode") or "")
            if mode not in ("ack", "query", "guard"):
                raise ValueError("choose how addresses are learned")
            # DHCP LeaseQuery is no longer offered; a switch that already uses it may keep it
            if mode == "query" and a["mode"] != "query":
                raise ValueError("DHCP LeaseQuery is not offered: choose DHCP ACK packets "
                                 "(EOS 4.36 or later) or rogue DHCP protection only")
            sub = []
            servers = []
            for x in d.get("servers") or []:
                ip = _sys_ip(x, "DHCP server")
                if ip not in servers:
                    servers.append(ip)
            if len(servers) > 16:
                raise ValueError("at most 16 DHCP servers")
            if mode == "ack":
                if ver is not None and ver < ADDRLOCK_ACK_FROM:
                    raise ValueError("learning from DHCP ACK packets needs EOS %s or later; this switch runs %s"
                                     % (vtxt(ADDRLOCK_ACK_FROM), d.get("_eos")))
                sifs = iflist(d.get("serverIfs"), "DHCP server interface")
                if not sifs:
                    raise ValueError("enter the port(s) toward the DHCP server (usually the uplink)")
                if a["localIf"]:          # a local interface overrides the server interface
                    sub.append("no local-interface")
                for x in a["serverIfs"]:
                    if x not in sifs:
                        sub.append("no dhcp server interface " + x)
                sub += ["dhcp server interface " + x for x in sifs if x not in a["serverIfs"]]
            elif mode == "query":
                lif = str(d.get("localIf") or "").strip()
                if not re.match(r"^(Management|Loopback|Vlan|Ethernet|Port-Channel)[0-9/.]+$", lif):
                    raise ValueError("local interface: a layer-3 interface with an address that reaches "
                                     "the DHCP server, e.g. Vlan100 or Management1")
                if not servers:
                    raise ValueError("DHCP LeaseQuery needs at least one DHCP server address")
                sub += ["no dhcp server interface " + x for x in a["serverIfs"]]
                if lif != a["localIf"]:
                    sub.append("local-interface " + lif)
            if mode != "guard":
                sub += ["no dhcp server ipv4 " + x for x in a["servers"] if x not in servers]
                sub += ["dhcp server ipv4 " + x for x in servers if x not in a["servers"]]

            def flag(key, want, cmd, need=None, what=""):
                want = bool(want)
                if want and need and ver is not None and ver < need:
                    raise ValueError("%s needs EOS %s or later" % (what, vtxt(need)))
                if want != a[key]:
                    sub.append(cmd if want else "no " + cmd)
            flag("enf4Off", mode == "guard", "locked-address ipv4 enforcement disabled")
            flag("enf6Off", d.get("ipv6"), "locked-address ipv6 enforcement disabled")
            flag("expMacOff", d.get("expMacOff"), "locked-address expiration mac disabled")
            flag("logDenied", d.get("logDenied"), "logging event denied-address drop", ADDRLOCK_LOG_DENY_FROM,
                 "logging of denied addresses")
            flag("logDhcp", d.get("logDhcp"), "logging event dhcp server drop", ADDRLOCK_LOG_DHCP_FROM,
                 "logging of dropped DHCP server packets")
            flag("disabled", d.get("disabled"), "disabled")
            if not d.get("ipv6") and a["enf6Off"] and any(v["ipv6"] for v in a["vlans"]):
                raise ValueError("IPv6 protection is used by VLAN %s: turn it off there first"
                                 % ", ".join(str(v["id"]) for v in a["vlans"] if v["ipv6"]))
            # VLANs with IPv4 address locking, set from the same form (only when the form sends them)
            vcmds, vtxt_ = [], ""
            if "vlans" in d:
                want_v = addrlock_vlan_set(d.get("vlans"), d.get("_vlans"))
                have_v = {v["id"] for v in a["vlans"] if v["ipv4"]}
                if want_v - have_v and any("MLAG is configured" in c for c in a["conflicts"]):
                    raise ValueError("address locking is not supported on MLAG switches")
                for vid in sorted(want_v ^ have_v):
                    vcmds += ["vlan %d" % vid, "address locking",
                              "address-family ipv4" if vid in want_v else "no address-family ipv4", "exit", "exit"]
                if want_v != have_v:
                    vtxt_ = "; VLANs " + (vlan_ranges(sorted(want_v)) or "none")
            if not sub and not vcmds:
                return [], ""
            return (["address locking"] + sub + ["exit"] if sub else []) + vcmds, "address locking: %s%s" % ({
                "ack": "learn from DHCP ACK", "query": "DHCP LeaseQuery", "guard": "rogue DHCP protection only"}[mode], vtxt_)
        if section == "addrlockvlan":
            try:
                vid = int(d.get("vlan"))
            except (TypeError, ValueError):
                raise ValueError("VLAN: a number 1-4094")
            if not 1 <= vid <= 4094:
                raise ValueError("VLAN: a number 1-4094")
            if d.get("_vlans") and vid not in d["_vlans"]:
                raise ValueError("VLAN %d does not exist on this switch" % vid)
            old = next((v for v in a["vlans"] if v["id"] == vid), None) or {"ipv4": False, "ipv6": False, "enfOff": False}
            want4, want6, wantoff = bool(d.get("ipv4")), bool(d.get("ipv6")), bool(d.get("enfOff"))
            if d.get("delete"):
                want4 = want6 = wantoff = False
            elif not (want4 or want6):
                raise ValueError("choose IPv4, IPv6 or both")
            if (want4 or want6) and any("MLAG is configured" in c for c in a["conflicts"]):
                raise ValueError("address locking is not supported on MLAG switches")
            if want6 and not a["enf6Off"]:
                raise ValueError("IPv6: first turn on 'IPv6 protection' in the address locking settings")
            if want4 and not wantoff and not a["mode"]:
                raise ValueError("first choose in the address locking settings how addresses are learned, "
                                 "or tick 'rogue DHCP protection only' for this VLAN")
            sub = []
            for key, want, cmd in (("ipv4", want4, "address-family ipv4"), ("ipv6", want6, "address-family ipv6"),
                                   ("enfOff", wantoff, "locked-address ipv4 enforcement disabled")):
                if want != bool(old[key]):
                    sub.append(cmd if want else "no " + cmd)
            if not sub:
                return [], ""
            return ["vlan %d" % vid, "address locking"] + sub + ["exit", "exit"], \
                "address locking on VLAN %d: %s" % (vid, "removed" if not (want4 or want6) else
                                                     " + ".join(x for x, w in (("IPv4", want4), ("IPv6", want6)) if w))
        want = iflist(d.get("ports"), "excluded ports")
        old = [p["name"] for p in a["ports"] if p["off4"] or p["off6"]]
        for name in [x for x in want if x not in old] + [x for x in old if x not in want]:
            add = name in want
            cmds += ["interface " + name, "address locking"] + (
                ["address-family ipv4 disabled", "address-family ipv6 disabled"] if add else
                ["default address-family ipv4", "default address-family ipv6"]) + ["exit", "exit"]
        return cmds, "address locking: excluded ports %s" % (", ".join(want) or "none")
    if section == "acl":
        acls = cur.get("_acls") or []
        name = str(d.get("name") or "").strip()
        if not _ACL_NAME_RE.match(name):
            raise ValueError("access list name: starts with a letter; letters, digits, '-', '_' and '.', max 64")
        old = next((a for a in acls if a["name"] == name), None)
        if d.get("delete"):
            if not old:
                raise ValueError("no such access list")
            if old["usedBy"]:
                raise ValueError("%s is in use (%s): remove it there first" % (name, ", ".join(old["usedBy"])))
            return ["no ip access-list %s%s" % ("standard " if old["standard"] else "", name)], "remove access list " + name
        if d.get("new") and old:
            raise ValueError("an access list named %s already exists" % name)
        if not d.get("new") and not old:
            raise ValueError("no such access list")
        standard = old["standard"] if old else bool(d.get("standard"))
        want = acl_rules_from_text(d.get("rules"), standard)
        if not want:
            raise ValueError("enter at least one rule (an access list without rules is removed by EOS)")
        have = {r["seq"]: r["text"] for r in (old or {"rules": []})["rules"]}
        wmap = dict(want)
        sub = ["no %d" % q for q in sorted(have) if q not in wmap or wmap[q] != have[q]]
        sub += ["%d %s" % (q, r) for q, r in want if have.get(q) != r]
        if not sub:
            return [], ""
        return ["ip access-list %s%s" % ("standard " if standard else "", name)] + sub + ["exit"], \
            "access list %s: %d rule(s)" % (name, len(want))
    if section == "monitor":
        name = str(d.get("name") or "").strip()
        if not re.match(r"^[A-Za-z0-9_.-]{1,40}$", name):
            raise ValueError("session name: letters, digits, '_', '-', '.'")
        if name in CAPTURE_SESSIONS:
            raise ValueError("%s belongs to the packet capture page" % name)
        old = [m for m in cur["monitor"] if m["name"] == name]
        if d.get("delete"):
            if not old:
                raise ValueError("no such monitor session")
            return ["no monitor session " + name], "remove monitor session " + name
        known = d.get("_ports") or []
        mg = d.get("_mgmtIf") or "Management1"
        src = expand_ports(d.get("sources"), known)
        if not src:
            raise ValueError("sources: e.g. Ethernet1-4 or Et1,Et5")
        if len(src) > 64:
            raise ValueError("at most 64 source ports")
        direction = d.get("direction") or "both"
        if direction not in ("rx", "tx", "both"):
            raise ValueError("direction is rx, tx or both")
        acl = str(d.get("acl") or "").strip()
        if acl and acl not in cur["acls"]:
            raise ValueError("no such IP access list: " + acl)
        dest = str(d.get("dest") or "").strip()
        if dest not in known or not dest.startswith("Ethernet"):
            raise ValueError("destination: an Ethernet port of this switch")
        if dest in src:
            raise ValueError("the destination cannot also be a source")
        if dest == mg:
            raise ValueError("the management port cannot be a mirror destination")
        others = [m for m in cur["monitor"] if m["name"] != name]
        if any(dest in m["dest"] for m in others):
            raise ValueError("%s is already the destination of another session" % dest)
        cmds = ["no monitor session " + name] if old else []
        cmds += ["monitor session %s source %s %s%s" % (name, x, direction, " ip access-group " + acl if acl else "") for x in src]
        cmds.append("monitor session %s destination %s" % (name, dest))
        return cmds, "monitor session %s: %d source port(s) -> %s" % (name, len(src), dest)
    if section == "mtu":
        v = str(d.get("l3") if d.get("l3") is not None else "").strip()
        if v and not (v.isdigit() and 68 <= int(v) <= 9214):
            raise ValueError("default L3 MTU: 68-9214")
        if (int(v) if v else None) == cur["mtu"]["l3"]:
            return [], ""
        return ["interface defaults", "mtu " + v if v else "no mtu", "exit"], \
            "default L3 MTU %s" % (v or "back to the EOS default")
    if section == "stp":
        mode = str(d.get("mode") or "mstp")
        if mode not in SYS_STP_MODES:
            raise ValueError("unknown spanning-tree mode")
        prio = d.get("priority")
        prio = None if prio in (None, "") else int(prio)
        if prio is not None and (prio < 0 or prio > 61440 or prio % 4096):
            raise ValueError("bridge priority is a multiple of 4096 from 0 to 61440")
        cs = cur["stp"]
        if cs.get("priority") is not None and (prio != cs["priority"] or mode != cs["mode"]):
            cmds.append("no " + _stp_prio_cmd(cs, cs["priority"]))
        if mode != cs["mode"]:
            cmds.append("spanning-tree mode " + mode)
        if prio is not None and mode != "none" and (prio != cs.get("priority") or mode != cs["mode"]):
            cmds.append(_stp_prio_cmd({"mode": mode}, prio))
        bg = bool(d.get("bpduguard"))
        if bg != cs["bpduguard"]:
            cmds.append(("" if bg else "no ") + "spanning-tree edge-port bpduguard default")
        return cmds, "spanning-tree %s%s%s" % (mode, ", priority %d" % prio if prio is not None else "",
                                               ", BPDU guard on edge ports" if bg else "")
    raise ValueError("unknown section")


def render_sys(st):
    """Demo only: the running-config lines parse_sys() reads."""
    out = ["hostname " + st["hostname"]] if st["hostname"] else []
    for s in st["dns"]["servers"]:
        out.append("ip name-server vrf %s %s" % (s["vrf"], s["ip"]))
    if st["dns"]["domain"]:
        out.append("%s %s" % (st["dns"].get("domainCmd") or "dns domain", st["dns"]["domain"]))
    if st["ntp"]["timezone"]:
        out.append("clock timezone " + st["ntp"]["timezone"])
    st_ = st["stp"]
    out.append("spanning-tree mode " + st_["mode"])
    if st_.get("priority") is not None:
        out.append(_stp_prio_cmd(st_, st_["priority"]))
    if st_["bpduguard"]:
        out.append("spanning-tree edge-port bpduguard default")
    for u in st["users"]:
        out.append("username %s privilege %d%s%s" % (u["name"], u["privilege"], " role " + u["role"] if u["role"] else "",
                                                    " secret sha512 $6$demo" if u["password"] else " nopassword"))
    for pc in st.get("demoPortChannels") or []:
        out += ["interface " + pc, "   description to access switch", "   switchport mode trunk",
                "   switchport trunk allowed vlan 10,20,30"]
    for pc, ms in sorted((st.get("demoPcMembers") or {}).items()):
        for m in ms:
            out += ["interface " + m, "   channel-group %s mode active" % pc[12:]]
    if st.get("varpMac"):
        out.append("ip virtual-router mac-address " + st["varpMac"])
    if st.get("banner"):
        out[:0] = ["banner login"] + st["banner"].split("\n") + ["EOF"]
    sn = st.get("snmp") or {}
    for k in ("contact", "location"):
        if sn.get(k):
            out.append("snmp-server %s %s" % (k, sn[k]))
    for c in sn.get("communities") or []:
        out.append("snmp-server community %s %s" % (c["name"], c["access"]))
    for h in sn.get("hosts") or []:
        out.append(h["line"])
    for v in sn.get("views") or []:
        out.append("snmp-server view %s iso included" % v)
    for g in sn.get("groups") or []:
        out.append(g["line"])
    for u in sn.get("users") or []:
        out.append("snmp-server user %s %s v3 localized 0000 auth %s 0x11 priv %s 0x22" % (u["name"], u["group"], u["auth"], u["priv"]))
    for v in sn.get("vrfs") or []:
        out.append("snmp-server vrf " + v)
    if sn.get("traps"):
        out.append("snmp-server enable traps")
    D1 = st.get("dot1x") or {}
    for g in D1.get("groups") or []:
        out += ["aaa group server radius " + g["name"]] + ["   server %s%s" % (x["host"], "" if x["vrf"] == "default" else " vrf " + x["vrf"])
                                                           for x in g["servers"]]
    if D1.get("authMethod"):
        out.append("aaa authentication dot1x default " + D1["authMethod"])
    if D1.get("acctMethod"):
        out.append("aaa accounting dot1x default " + D1["acctMethod"])
    if D1.get("enabled"):
        out.append("dot1x system-auth-control")
    if D1.get("avPairs"):
        out += ["dot1x"] + ["   radius av-pair " + x for x in D1["avPairs"]]
    for r in D1.get("radius") or []:
        out.append("radius-server host %s%s key 7 070C285F4D06" % (r["host"], "" if r["vrf"] == "default" else " vrf " + r["vrf"]))
    for x in D1.get("srcIf") or []:
        out.append("ip radius%s source-interface %s" % ("" if x["vrf"] == "default" else " vrf " + x["vrf"], x["intf"]))
    for name in st.get("vrfList") or ["default"]:
        v = st["vrfs"][name]
        sfx, rt = ("", "") if name == "default" else (" vrf " + name, "vrf %s " % name)
        if name != "default":
            out.append("vrf instance " + name)
        out.append(("ip routing" + (" " + v["ipv4Extra"] if v.get("ipv4Extra") else "") + sfx) if v["ipv4"] else "no ip routing" + sfx)
        if v["ipv6"]:
            out.append("ipv6 unicast-routing" + sfx)
        if v["gw4"]:
            out.append("ip route %s0.0.0.0/0 %s" % (rt, v["gw4"]))
        if v["gw6"]:
            out.append("ipv6 route %s::/0 %s" % (rt, v["gw6"]))
    for s in st["syslog"]:
        out.append("logging %shost %s" % ("" if s["vrf"] == "default" else "vrf %s " % s["vrf"], s["host"]))
    for s in st["ntp"]["servers"]:
        out.append("ntp server %s%s%s" % ("" if s["vrf"] == "default" else "vrf %s " % s["vrf"], s["host"],
                                          " prefer" if s["prefer"] else ""))
    out += ["interface Loopback0", "   ip address 10.255.0.1/32",
            "interface Management1", "   vrf MGMT", "   ip address 192.168.1.20/24",
            "interface Vlan10", "   description Users", "   ip address 10.10.0.1/24",
            "interface Vlan30", "   description DMZ servers", "   vrf campus-dmz", "   ip address 10.30.0.1/24",
            "interface Vlan99", "   description Guest", "   ip address 10.99.0.1/24", "   ip address 10.99.1.1/24 secondary"]
    out += ["ip access-list CAPTURE-WEB", "   10 permit tcp any any eq 443", "   20 permit tcp any any eq www",
            "ip access-list standard NMS-HOSTS", "   10 permit host 10.0.0.30"]
    return "\n".join(out) + "\n"


def _demo_in_block(lines, line, hdr):
    i = lines.index(hdr) + 1
    while i < len(lines) and lines[i].startswith(" "):
        if lines[i] == line:
            return True
        i += 1
    return False


def _demo_addrlock_apply(lines, cmds):
    """Demo only: 'address locking' command groups (global, or nested under vlan / interface).
    Returns (lines, the commands that are not about address locking)."""
    rest, i = [], 0
    while i < len(cmds):
        c = cmds[i]
        path = None
        if c == "address locking":
            path, i = [c], i + 1
        elif isinstance(c, str) and re.match(r"^(vlan \d+|interface \S+)$", c) and cmds[i + 1:i + 2] == ["address locking"]:
            path, i = [c, "address locking"], i + 2
        if path is None:
            rest.append(c)
            i += 1
            continue
        sub = []
        while cmds[i] != "exit":
            sub.append(cmds[i])
            i += 1
        i += len(path)
        # locate (or create) the nested block
        pos, depth = 0, 0
        for hdr in path:
            pre = "   " * depth
            j = pos
            while j < len(lines) and not (lines[j] == pre + hdr):
                if depth and not lines[j].startswith(pre):
                    break
                j += 1
            if j >= len(lines) or lines[j] != pre + hdr:
                j = j if depth else len(lines)
                lines.insert(j, pre + hdr)
            pos, depth = j + 1, depth + 1
        pre = "   " * depth
        end = pos
        while end < len(lines) and lines[end].startswith(pre):
            end += 1
        body = lines[pos:end]
        for x in sub:
            w = x.split()
            neg = w[0] in ("no", "default")
            key = " ".join(w[1:] if neg else w)
            fam = re.match(r"^address-family ipv[46]", key)
            if neg:
                body = [b for b in body if not b.strip().startswith(key)]
            else:
                single = key.split()[0] in ("local-interface",)
                body = [b for b in body if not (single and b.strip().split()[0] == key.split()[0])
                        and not (fam and b.strip().startswith(fam.group(0))) and b.strip() != key]
                body.append(pre + key)
        lines[pos:end] = body
        if not body and len(path) == 2:       # EOS does not keep an empty sub-mode
            del lines[pos - 1]
            hdr_i = pos - 2
            if path[0].startswith("interface ") and not (pos - 1 < len(lines) and lines[pos - 1].startswith("   ")):
                del lines[hdr_i]
    return lines, rest


def demo_sys_apply(text, cmds):
    """Demo only: apply the commands sys_change() builds to the demo running-config."""
    lines = [l for l in text.splitlines() if l]
    lines, cmds = _demo_addrlock_apply(lines, list(cmds))

    def rkey(l):
        x = l.split()
        x = x[1:] if x[:1] == ["no"] else x
        if x[:2] == ["ip", "routing"] or x[:2] == ["ipv6", "unicast-routing"]:
            return (x[0], x[x.index("vrf") + 1] if "vrf" in x[:-1] else "default")
        return None
    rest = []
    banner = []
    if "banner login" in lines:
        i = lines.index("banner login")
        j = lines.index("EOF", i)
        banner, lines = lines[i:j + 1], lines[:i] + lines[j + 1:]
    # configuration blocks (MLAG setup): keep sub-commands under their block header
    ctx = None
    blocks = {}
    for c in cmds:
        if isinstance(c, str) and (c.startswith("no aaa group server radius ") or c.startswith("no ip access-list ")
                                   or c.startswith("no interface ")):
            hdr, out, skip = c[3:], [], False
            for l in lines:
                if l == hdr:
                    skip = True
                    continue
                if skip and l.startswith(" "):
                    continue
                skip = False
                out.append(l)
            lines = out
            continue
        if isinstance(c, str) and (re.match(r"^(vlan \d+|interface \S+|mlag configuration|dot1x|aaa group server radius \S+|ip access-list (standard )?\S+)$", c)):
            ctx = c
            if c not in lines:
                lines.append(c)
            continue
        if ctx and c != "exit":
            if c == "no mlag":
                lines = [l for l in lines if not (l.startswith("   mlag ") and _demo_in_block(lines, l, ctx))]
            else:
                blocks.setdefault(ctx, []).append("   " + c)
            continue
        if c == "exit":
            ctx = None
            continue
        if c == "no mlag configuration":
            out, skip = [], False
            for l in lines:
                if l == "mlag configuration":
                    skip = True
                    continue
                if skip and l.startswith(" "):
                    continue
                skip = False
                out.append(l)
            lines = out
            continue
        rest.append(c)
    for hdr, sub in blocks.items():
        i = lines.index(hdr) + 1
        while i < len(lines) and lines[i].startswith(" "):
            i += 1
        old = lines[lines.index(hdr) + 1:i]

        def key(x):
            w = x.split()
            w = w[1:] if w[:1] == ["no"] else w
            if w[:1] == ["switchport"] and len(w) > 1:
                return " ".join(w[:3]) if w[1] == "trunk" else " ".join(w[:2])
            return " ".join(w) if w[:1] in (["radius"], ["server"]) else " ".join(w[:2]) if w[0] in ("aaa", "eapol") else w[0]
        keys = {key(x) for x in sub}
        keep = [x for x in old if key(x) not in keys]
        body = keep + [x for x in sub if not x.strip().startswith("no ")]
        if hdr.startswith("ip access-list "):
            body.sort(key=lambda x: int(x.split()[0]) if x.split()[0].isdigit() else 0)
        lines[lines.index(hdr) + 1:i] = body
    for c in rest:
        if isinstance(c, dict):        # banner login with its text
            banner = ["banner login"] + c["input"].split("\n")
            continue
        if c == "no banner login":
            banner = []
            continue
        w = c.split()
        if c == "exit":
            continue
        if w[:2] == ["snmp-server", "user"] and "auth" in w:
            lines = [l for l in lines if l.split()[:3] != w[:3]]
            c = " ".join(w[:5]) + " localized 0000 auth %s 0x11%s" % (w[w.index("auth") + 1],
                                                                       " priv %s 0x22" % w[w.index("priv") + 1] if "priv" in w else "")
        if c.startswith("no snmp-server user "):
            lines = [l for l in lines if l.split()[:3] != w[1:4]]
            continue
        if w[:2] == ["radius-server", "host"] and " key 0 " in c:
            pre = c[:c.index(" key 0 ")]
            lines = [l for l in lines if not l.startswith(pre + " key")]
            c = pre + " key 7 0D0A1B0C"
        if rkey(c):
            lines = [l for l in lines if rkey(l) != rkey(c)] + [c]
            continue
        if c.startswith("no "):
            body = c[3:]
            if body.startswith("username "):
                lines = [l for l in lines if l.split()[:2] != ["username", body.split()[1]]]
            elif body in ("dns domain", "ip domain-name", "clock timezone"):
                lines = [l for l in lines if not l.startswith(body + " ")]
            elif body == "ip routing":
                lines = [l for l in lines if l != "ip routing"] + ["no ip routing"]
            else:
                lines = [l for l in lines if not l.startswith(body)]
            continue
        if w[:1] == ["aaa"] and len(w) > 4 and w[3] == "default":
            lines = [l for l in lines if l.split()[:4] != w[:4]]
        if w[:3] == ["ip", "virtual-router", "mac-address"]:
            lines = [l for l in lines if not l.startswith("ip virtual-router mac-address")]
        if w[0] == "hostname" or w[:2] == ["spanning-tree", "mode"] or w[:2] in (["dns", "domain"], ["ip", "domain-name"]) \
                or w[:2] == ["clock", "timezone"]:
            lines = [l for l in lines if l.split()[:len(w) - 1] != w[:-1]]
        if w[0] == "username":
            lines = [l for l in lines if l.split()[:2] != w[:2]]
            if "secret" not in w:
                c += " secret sha512 $6$demo"
            else:
                c = c[:c.index(" secret ")] + " secret sha512 $6$demo"
        if c == "ip routing":
            lines = [l for l in lines if l != "no ip routing"]
        if w[:2] == ["ntp", "server"]:
            host = w[4] if w[2] == "vrf" else w[2]
            lines = [l for l in lines if not (l.startswith("ntp server") and host in l.split())]
        lines.append(c)
    lines = banner + lines
    return "\n".join(lines) + "\n"


DEMO_SYS_STATE = {"hostname": "", "ipRouting": True, "defaultRoute": {"nh": "10.1.1.1"},
                  "vrfList": ["default", "MGMT", "campus-dmz"], "vrfUse": {},
                  "banner": "Authorized access only.\nAll activity is logged and monitored.",
                  "demoPortChannels": ["Port-Channel10", "Port-Channel20"],
                  "demoPcMembers": {"Port-Channel10": ["Ethernet45", "Ethernet46"], "Port-Channel20": ["Ethernet47", "Ethernet48"]},
                  "snmp": {"contact": "noc@campus.example", "location": "Building A, floor 2, IDF-2", "traps": True,
                           "views": ["all"], "users": [{"name": "nms", "group": "NMS-RO", "version": "3", "auth": "sha256", "priv": "aes"}],
                           "groups": [{"name": "NMS-RO", "version": "v3", "level": "priv", "read": "all", "write": "",
                                       "line": "snmp-server group NMS-RO v3 priv read all"}],
                           "vrfs": ["MGMT"], "communities": [{"name": "campusRO", "access": "ro", "acl": ""}],
                           "hosts": [{"host": "10.0.0.30", "vrf": "MGMT", "version": "2c", "community": "campusRO",
                                      "line": "snmp-server host 10.0.0.30 vrf MGMT version 2c campusRO"}]},
                  "dot1x": {"enabled": True, "authMethod": "group radius", "acctMethod": "", "dynAuth": False,
                            "lldpBypass": False, "eapolUnrespVlan": "", "aaaUnresp": "", "acctInterval": "",
                            "avPairs": ["service-type"], "groups": [{"name": "RAD-GRP", "servers": [{"host": "10.0.0.20", "vrf": "MGMT"}]}],
                            "radius": [{"host": "10.0.0.20", "vrf": "MGMT", "authPort": None, "acctPort": None, "key": True}],
                            "srcIf": [{"vrf": "MGMT", "intf": "Management1"}]},
                  "vrfs": {"default": {"ipv4": True, "ipv4Extra": "ipv6 interfaces", "ipv6": True, "gw4": "10.1.1.1", "gw6": None},
                           "MGMT": {"ipv4": False, "ipv4Extra": "", "ipv6": False, "gw4": "10.0.0.1", "gw6": None},
                           "campus-dmz": {"ipv4": True, "ipv4Extra": "", "ipv6": False, "gw4": None, "gw6": None}},
                  "users": [{"name": "admin", "privilege": 15, "role": "network-admin", "password": True},
                            {"name": "noc", "privilege": 1, "role": "network-operator", "password": True}],
                  "roles": list(SYS_ROLES),
                  "dns": {"servers": [{"vrf": "MGMT", "ip": "10.0.0.53"}], "domain": "campus.example", "domainCmd": "dns domain"},
                  "ntp": {"servers": [{"vrf": "MGMT", "host": "10.0.0.123", "prefer": True, "extra": ""}], "timezone": "Asia/Jerusalem"},
                  "syslog": [{"vrf": "MGMT", "host": "10.0.0.14", "extra": ""}],
                  "stp": {"mode": "mstp", "priority": 32768, "bpduguard": True}}


INDEX_HTML = "__INDEX_HTML__"
MSS_HTML = "__MSS_HTML__"
SYS_HTML = "__SYS_HTML__"
CAP_HTML = "__CAP_HTML__"
VIEW_HTML = "__VIEW_HTML__"


BOUNCE_DOWN = 2   # seconds a bounced port stays shut down


# --------------------------------------------------------------------------
# Resource safety: EOSView must never hurt the switch it runs on
# --------------------------------------------------------------------------

CLI_MAX_OUTPUT = 512 * 1024    # per command shown in the browser
MAX_CONNECTIONS = 24           # concurrent HTTP connections; more are refused
MAX_SESSIONS = 64
PROCESS_ID = secrets.token_hex(8)   # changes on every EOSView start (= after a switch reload)


class LogLimiter:
    """stderr ends up in the EOS agent log: at most 30 lines a minute and 200 an hour
    (worst case about 0.5 MB a day; normal use writes a few lines a day)."""
    PER_MIN, PER_HOUR = 30, 200

    def __init__(self, stream):
        self.stream, self.lock = stream, threading.Lock()
        self.win, self.n, self.dropped = 0, 0, 0
        self.hwin, self.hn = 0, 0

    def write(self, text):
        with self.lock:
            now = int(time.time() // 60)
            if now != self.win:
                if self.dropped:
                    self.stream.write("eosview: %d log line(s) suppressed (rate limit)\n" % self.dropped)
                self.win, self.n, self.dropped = now, 0, 0
            if now // 60 != self.hwin:
                self.hwin, self.hn = now // 60, 0
            if self.n >= self.PER_MIN or self.hn >= self.PER_HOUR:
                self.dropped += 1
                return
            self.n += 1
            self.hn += 1
            self.stream.write(text[:600] + ("" if text.endswith("\n") else "\n"))
            self.stream.flush()

    def flush(self):
        self.stream.flush()


class Throttled:
    """Cache + minimum gap for expensive reads (MAC/ARP tables, logs, SSU check):
    many clicks or browsers cost one eAPI call per `ttl` seconds."""

    ALL = []

    def __init__(self, ttl):
        self.ttl, self.lock, self.val = ttl, threading.Lock(), {}
        Throttled.ALL.append(self)

    def purge(self):
        """Drop expired entries so a big table does not stay in memory after its TTL."""
        with self.lock:
            for k in [k for k, (t, _) in self.val.items() if time.time() - t >= self.ttl]:
                del self.val[k]

    def get(self, key, fn):
        with self.lock:
            t, v = self.val.get(key, (0, None))
            if time.time() - t < self.ttl:
                return v
            v = fn()
            if len(self.val) > 64:
                self.val.clear()
            self.val[key] = (time.time(), v)
            return v


ERR_KEYS = ("inErrors", "outErrors", "fcsErrors", "alignmentErrors", "symbolErrors")


class ErrorHistory:
    """Error counters are cumulative (since boot / clear counters). Keep a few samples per
    port in memory (never on disk, at most 40 per port) to show errors of the last
    WINDOW seconds, so the table only turns red for a problem that is happening now."""
    WINDOW, STEP, KEEP = 300, 20, 40

    def __init__(self):
        self.lock, self.hist = threading.Lock(), {}

    def annotate(self, ports, now=None):
        now = now or time.time()
        with self.lock:
            names = set()
            for p in ports:
                name = p["name"]
                names.add(name)
                cur = tuple(int((p.get("errors") or {}).get(k) or 0) for k in ERR_KEYS)
                h = self.hist.setdefault(name, collections.deque(maxlen=self.KEEP))
                if h and any(c < o for c, o in zip(cur, h[-1][1])):
                    h.clear()                      # counters were cleared
                if not h or now - h[-1][0] >= self.STEP:
                    h.append((now, cur))
                while len(h) > 1 and h[1][0] <= now - self.WINDOW:
                    h.popleft()                    # keep one sample at/before the window start
                t0, base = h[0]
                d = [c - b for c, b in zip(cur, base)]
                p["errRecent"] = {"in": d[0], "out": d[1], "fcs": d[2], "align": d[3], "symbol": d[4],
                                  "total": d[0] + d[1], "seconds": int(now - t0)}
            for gone in set(self.hist) - names:
                del self.hist[gone]


class RateLimiter:
    """Per client address: at most `n` requests in `window` seconds (a normal browser
    makes about one request every few seconds)."""

    def __init__(self, n=60, window=10):
        self.n, self.window, self.lock, self.hits = n, window, threading.Lock(), {}

    def allow(self, ip):
        with self.lock:
            now = time.time()
            w, c = self.hits.get(ip, (now, 0))
            if now - w > self.window:
                w, c = now, 0
            if len(self.hits) > 1000:
                self.hits.clear()
            self.hits[ip] = (w, c + 1)
            return c < self.n


def _rss_mb():
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 0


def watchdog(max_rss_mb, max_threads=MAX_CONNECTIONS + 16):
    """Restart (exit; the EOS daemon manager starts it again) if EOSView ever grows past
    its limits, and log when it uses too much CPU. Runs every 30 seconds."""
    def loop():
        hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        last = (time.time(), sum(os.times()[:2]))
        warned = 0
        while True:
            time.sleep(30)
            for c in Throttled.ALL:
                c.purge()
            gc.collect()
            rss, th = _rss_mb(), threading.active_count()
            if rss > max_rss_mb or th > max_threads:
                sys.stderr.write("eosview: watchdog: memory %d MB / threads %d over limit (%d MB / %d), restarting\n"
                                 % (rss, th, max_rss_mb, max_threads))
                sys.stderr.flush()
                os._exit(3)
            now = (time.time(), sum(os.times()[:2]))
            cpu = (now[1] - last[1]) / max(1e-6, now[0] - last[0]) * 100
            last = now
            if cpu > 50 and time.time() - warned > 600:
                warned = time.time()
                sys.stderr.write("eosview: watchdog: high CPU %.0f%% over the last 30 s\n" % cpu)
    t = threading.Thread(target=loop, name="watchdog", daemon=True)
    t.start()


def lower_priority():
    """Run below every EOS agent: lowest CPU priority, idle I/O class when possible."""
    try:
        os.nice(19 - os.nice(0))
    except OSError:
        pass
    try:   # ioprio_set(IOPRIO_WHO_PROCESS, self, IOPRIO_CLASS_IDLE) via syscall on x86_64
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        nr = {"x86_64": 251, "i686": 289, "aarch64": 30}.get(os.uname().machine)
        if nr:
            libc.syscall(nr, 1, 0, 3 << 13)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Packet capture (tcpdump). Every capture is bounded: one at a time, a time limit, a
# packet limit, a file size limit, low CPU / IO priority, a CPU guard, and the file is
# deleted after an hour. Data-plane traffic of a port is seen through a temporary
# 'monitor session ... destination cpu' (rate limited by CoPP), removed at the end.
CAPTURE_MAX_SEC = 300
CAPTURE_MAX_PKTS = 100000
CAPTURE_MAX_BYTES = 20 * 1024 * 1024
CAPTURE_KEEP_SEC = 3600
CAPTURE_MIN_FREE = 300 * 1024 * 1024
CAPTURE_MAX_SOURCES = 16                # source ports of one port capture
CAPTURE_CPU_STOP = 85.0          # stop when the switch CPU stays above this
CAPTURE_SESSION = "EOSVIEW-CAPTURE"
CAPTURE_SESSIONS = (CAPTURE_SESSION, "PORTGUI-CAPTURE")    # + the name used before the rename
_BPF_RE = re.compile(r"^[A-Za-z0-9 .:/()!&|=<>\[\]\-]{0,300}$")
_ACL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")


def _tcpdump():
    return shutil.which("tcpdump") or next((p for p in ("/sbin/tcpdump", "/usr/sbin/tcpdump", "/usr/bin/tcpdump")
                                            if os.path.exists(p)), "tcpdump")


def capture_kernel_if(name):
    """EOS interface name -> Linux device ('Ethernet1/2' -> 'et1_2')."""
    if name in ("any", ""):
        return "any"
    for pat, fmt in ((r"^Ethernet(\d+(?:/\d+){0,2})$", "et%s"), (r"^Vlan(\d{1,4})$", "vlan%s"),
                     (r"^Management(\d+(?:/\d+)?)$", "ma%s"), (r"^Port-Channel(\d+)$", "po%s")):
        m = re.match(pat, name)
        if m:
            return fmt % m.group(1).replace("/", "_")
    raise ValueError("interface: e.g. Ethernet1, Vlan10, Management1 or all interfaces")


def parse_monitor_text(text, name):
    """'show monitor session' -> (programmed, kernel device) for one session."""
    cur, prog, dev = None, None, None
    for l in (text or "").splitlines():
        m = re.match(r"^Session (\S+)", l.strip())
        if m:
            cur = m.group(1)
            continue
        if cur != name:
            continue
        if "Programmed in HW" in l:
            prog = l.split(":", 1)[1].strip().lower().startswith("yes")
        m = re.search(r"Cpu\s*:\s*(\w+)\s*\((mirror\d+)\)", l)
        if m:
            dev = m.group(2) if m.group(1).lower() == "active" else None
    return prog, dev


_ETH_NAMES = {0x0806: "ARP", 0x88cc: "LLDP", 0x888e: "EAPOL", 0x8809: "LACP", 0x8100: "802.1Q",
              0x88a8: "QinQ", 0x8847: "MPLS", 0x88e5: "MACsec", 0x8035: "RARP"}
_PORT_NAMES = {53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 161: "SNMP", 162: "SNMP trap",
               514: "syslog", 1812: "RADIUS", 1813: "RADIUS acct", 1645: "RADIUS", 1646: "RADIUS acct",
               3799: "RADIUS CoA", 22: "SSH", 23: "telnet", 80: "HTTP", 443: "HTTPS", 179: "BGP",
               3784: "BFD", 4789: "VXLAN", 546: "DHCPv6", 547: "DHCPv6", 5353: "mDNS", 137: "NetBIOS",
               138: "NetBIOS", 6343: "sFlow", 9910: "TerminAttr"}


def _mac(b):
    return ":".join("%02x" % x for x in b)


def pcap_summary(data, link):
    """One line for one packet: (src, dst, proto, info). Never raises."""
    try:
        vlan = ""
        if link == 1:                                   # Ethernet
            dst, src, et, off = _mac(data[0:6]), _mac(data[6:12]), struct.unpack("!H", data[12:14])[0], 14
        elif link == 113:                               # Linux cooked (tcpdump -i any)
            dst, src = "", _mac(data[6:6 + min(6, struct.unpack("!H", data[4:6])[0])])
            et, off = struct.unpack("!H", data[14:16])[0], 16
        elif link == 276:                               # Linux cooked v2
            et, off = struct.unpack("!H", data[0:2])[0], 20
            dst, src = "", _mac(data[12:12 + min(6, data[11])])
        else:
            return "", "", "link %d" % link, ""
        while et in (0x8100, 0x88a8) and len(data) >= off + 4:
            vlan = "vlan %d " % (struct.unpack("!H", data[off:off + 2])[0] & 0xfff)
            et, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
        p = data[off:]
        if et < 0x600:                                  # 802.3 length + LLC
            if dst.startswith("01:80:c2:00:00:00"):
                return src, dst, "STP", vlan + "BPDU"
            if dst.startswith("01:00:0c:cc:cc:cc"):
                return src, dst, "CDP", vlan
            return src, dst, "LLC", vlan + "len %d" % et
        if et == 0x0800 and len(p) >= 20:
            ihl, proto = (p[0] & 15) * 4, p[9]
            s, d = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])
            return _l4(s, d, proto, p[ihl:], vlan, "ttl %d" % p[8])
        if et == 0x86dd and len(p) >= 40:
            s, d = socket.inet_ntop(socket.AF_INET6, p[8:24]), socket.inet_ntop(socket.AF_INET6, p[24:40])
            return _l4(s, d, p[6], p[40:], vlan, "hlim %d" % p[7])
        if et == 0x0806 and len(p) >= 28:
            op, sha, spa, tpa = struct.unpack("!H", p[6:8])[0], _mac(p[8:14]), socket.inet_ntoa(p[14:18]), socket.inet_ntoa(p[24:28])
            info = ("who-has %s tell %s" % (tpa, spa)) if op == 1 else ("%s is-at %s" % (spa, sha)) if op == 2 else "op %d" % op
            return spa, tpa, "ARP", vlan + info
        name = _ETH_NAMES.get(et, "ethertype 0x%04x" % et)
        return src, dst, name, vlan.strip()
    except (struct.error, IndexError, ValueError, OSError):
        return "", "", "?", "truncated"


def _l4(s, d, proto, p, vlan, extra):
    if proto == 6 and len(p) >= 14:
        sp, dp = struct.unpack("!HH", p[0:4])
        fl = p[13]
        flags = "".join(c for c, b in (("S", 2), ("A", 16), ("F", 1), ("R", 4), ("P", 8)) if fl & b)
        app = _PORT_NAMES.get(dp) or _PORT_NAMES.get(sp) or "TCP"
        return "%s:%d" % (s, sp), "%s:%d" % (d, dp), app, vlan + "TCP [%s]" % flags
    if proto == 17 and len(p) >= 8:
        sp, dp, ln = struct.unpack("!HHH", p[0:6])
        app = _PORT_NAMES.get(dp) or _PORT_NAMES.get(sp) or "UDP"
        return "%s:%d" % (s, sp), "%s:%d" % (d, dp), app, vlan + "UDP len %d" % max(ln - 8, 0)
    if proto in (1, 58) and len(p) >= 2:
        names = {(1, 0): "echo reply", (1, 8): "echo request", (1, 3): "unreachable", (1, 11): "time exceeded",
                 (58, 128): "echo request", (58, 129): "echo reply", (58, 133): "router solicit",
                 (58, 134): "router advert", (58, 135): "neighbor solicit", (58, 136): "neighbor advert"}
        return s, d, "ICMP" if proto == 1 else "ICMPv6", vlan + names.get((proto, p[0]), "type %d" % p[0])
    other = {2: "IGMP", 89: "OSPF", 112: "VRRP", 103: "PIM", 47: "GRE", 50: "ESP"}
    return s, d, other.get(proto, "IP proto %d" % proto), (vlan + extra).strip()


class Capture:
    """One packet capture at a time; see the limits above."""

    def __init__(self, folder, listen_port, demo=False):
        self.folder, self.listen_port, self.demo = folder, listen_port, demo
        self.lock = threading.Lock()
        self.job = None
        self.lines = collections.deque(maxlen=2000)
        self.stats = HostStats()

    # ---- files
    def file(self):
        p = os.path.join(self.folder, "capture.pcap")
        try:
            st = os.stat(p)
        except OSError:
            return None
        if time.time() - st.st_mtime > CAPTURE_KEEP_SEC and not (self.job and self.job.get("running")):
            self.delete()
            return None
        return {"path": p, "size": st.st_size, "mtime": int(st.st_mtime)}

    def delete(self):
        if self.job and self.job.get("running"):
            raise ValueError("stop the capture first")
        try:
            os.remove(os.path.join(self.folder, "capture.pcap"))
        except OSError:
            pass

    def status(self, since=0):
        j = {k: v for k, v in (self.job or {}).items() if k not in ("pw", "proc") and not k.startswith("_")}
        f = self.file()
        lines = [x for x in list(self.lines) if x["n"] > since][-400:]
        return {"job": j or None, "lines": lines, "file": {"size": f["size"], "mtime": f["mtime"]} if f else None,
                "maxSources": CAPTURE_MAX_SOURCES,
                "limits": {"sec": CAPTURE_MAX_SEC, "packets": CAPTURE_MAX_PKTS, "mb": CAPTURE_MAX_BYTES >> 20,
                           "keepMin": CAPTURE_KEEP_SEC // 60}}

    # ---- start / stop
    def start(self, backend, user, password, req, ports, mgmt):
        mode = req.get("mode")
        if mode not in ("cpu", "port"):
            raise ValueError("mode is cpu or port")
        dur = int(req.get("seconds") or 60)
        cnt = int(req.get("packets") or 10000)
        snap = int(req.get("snaplen") or 128)
        if not 5 <= dur <= CAPTURE_MAX_SEC:
            raise ValueError("duration: 5-%d seconds" % CAPTURE_MAX_SEC)
        if not 1 <= cnt <= CAPTURE_MAX_PKTS:
            raise ValueError("packets: 1-%d" % CAPTURE_MAX_PKTS)
        if not 64 <= snap <= 9216:
            raise ValueError("bytes per packet: 64-9216")
        flt = " ".join(str(req.get("filter") or "").split())
        if not _BPF_RE.match(flt) or flt.startswith("-"):
            # a leading '-' would be read by tcpdump as an option (-w FILE, -F FILE, ...)
            raise ValueError("filter: tcpdump filter syntax only (letters, digits, spaces, . : / ( ) ! & | = < > [ ] -)")
        intf = str(req.get("interface") or "")
        direction = req.get("direction") or "rx"
        acl = str(req.get("acl") or "").strip()
        srcs = []
        if mode == "port":
            # one or more source ports: 'Ethernet1-4, Et10' (all copied into one capture)
            srcs = expand_ports(intf, [p for p in ports if p.startswith("Ethernet")])
            if not srcs:
                raise ValueError("choose one or more Ethernet ports of this switch, e.g. Et1-4, Et10")
            if len(srcs) > CAPTURE_MAX_SOURCES:
                raise ValueError("at most %d source ports in one capture" % CAPTURE_MAX_SOURCES)
            intf = ", ".join(srcs)
            if direction not in ("rx", "tx", "both"):
                raise ValueError("direction is rx, tx or both")
            if acl and not _ACL_NAME_RE.match(acl):
                raise ValueError("invalid ACL name")
            kif = None
        else:
            kif = capture_kernel_if(intf)
            # never capture EOSView's own web traffic (it would capture itself, packet by packet):
            # the browser may reach EOSView through any interface, not only Management
            own = "not (tcp port %d)" % self.listen_port
            flt = "(%s) and %s" % (flt, own) if flt else own
            if kif == "any":
                own = "not (host 127.0.0.1 or host ::1)"     # eAPI calls of EOSView on loopback
                flt = "%s and %s" % (flt, own)
            if not self.demo and kif != "any" and not os.path.exists("/sys/class/net/" + kif):
                raise ValueError("%s has no Linux interface (is it configured and up?)" % intf)
        with self.lock:
            if self.job and self.job.get("running"):
                raise ValueError("a capture is already running (by %s): stop it first" % self.job["user"])
            try:
                os.makedirs(self.folder, exist_ok=True)
                st = os.statvfs(self.folder)
                if st.f_bavail * st.f_frsize < CAPTURE_MIN_FREE + CAPTURE_MAX_BYTES:
                    raise ValueError("not enough free flash for a capture (needs %d MB)" %
                                     ((CAPTURE_MIN_FREE + CAPTURE_MAX_BYTES) >> 20))
            except OSError as e:
                raise ValueError("capture folder: %s" % e)
            self.job = {"user": user, "pw": password, "mode": mode, "interface": intf or "all", "direction": direction,
                        "acl": acl, "filter": flt, "seconds": dur, "packets": cnt, "snaplen": snap,
                        "started": time.time(), "running": True, "count": 0, "bytes": 0, "stopReason": "",
                        "error": "", "device": kif, "session": CAPTURE_SESSION if mode == "port" else ""}
            self.lines.clear()
            self.delete_file_quiet()
        try:
            if mode == "port":
                kif = "mirror0" if self.demo else self._mirror_on(backend, user, password, srcs, direction, acl)
                self.job["device"] = kif
            if not self.demo:
                self._check_filter(kif, flt)
        except (ValueError, EapiError) as e:
            self._mirror_off(backend)
            self.job.update(running=False, error=str(e))
            raise ValueError(str(e))
        threading.Thread(target=self._run, args=(backend,), daemon=True).start()
        sys.stderr.write("eosview capture started by %s: %s %s %s\n" % (user, mode, intf or "all", flt))
        return self.status()

    def delete_file_quiet(self):
        try:
            os.remove(os.path.join(self.folder, "capture.pcap"))
        except OSError:
            pass

    def stop(self, reason="stopped by the user"):
        j = self.job
        if not j or not j.get("running"):
            raise ValueError("no capture is running")
        j["stopReason"] = reason
        j["stopRequested"] = True
        p = j.get("proc")
        if p:
            try:
                p.terminate()
            except OSError:
                pass

    def _mirror_on(self, backend, user, password, srcs, direction, acl):
        try:
            rc = parse_recirc(backend.sys_read())
        except EapiError:
            rc = None
        src = ["monitor session %s source %s %s%s" % (CAPTURE_SESSION, i, direction, " ip access-group " + acl if acl else "")
               for i in srcs]
        # EOS refuses 'no monitor session X' when X does not exist: remove a leftover only
        exists = re.search(r"(?m)^\s*Session %s(\s|$)" % re.escape(CAPTURE_SESSION),
                           backend.show_text("show monitor session") or "")
        backend.configure(user, password, (["no monitor session " + CAPTURE_SESSION] if exists else []) +
                          src + ["monitor session %s destination cpu" % CAPTURE_SESSION])
        txt = ""
        # EOS first shows "Programmed in HW: No" / "Unknown" and programs the session a few
        # seconds later (720XP through the recirculation channel: 1-11 s seen on a 720XP), so keep
        # polling (once a second, a cheap show command) instead of giving up at the first "No".
        for _ in range(MIRROR_WAIT_S):
            time.sleep(1)
            txt = backend.show_text("show monitor session") or ""
            prog, dev = parse_monitor_text(txt, CAPTURE_SESSION)
            if dev:
                return dev
        # show what EOS reports for the session, so the reason is visible
        blk, on = [], False
        for l in txt.splitlines():
            if re.match(r"^\s*Session \S+", l):
                on = bool(re.match(r"^\s*Session %s(\s|$)" % re.escape(CAPTURE_SESSION), l))
            if on and l.strip() and len(blk) < 20:
                blk.append(l.strip()[:120])
        joined = " ".join(blk)
        # another session already mirroring to the CPU (for example one made in the CLI)
        others, cur = [], None
        for l in txt.splitlines():
            m = re.match(r"^\s*Session (\S+)", l)
            if m:
                cur = m.group(1)
            elif cur and cur != CAPTURE_SESSION and re.match(r"^\s*Cpu\s*:\s*active", l):
                others.append(cur)
        down = re.findall(r"(\S+) \(link down\)", joined)
        if others:
            why = (": the monitor session %s already sends traffic to the CPU; the switch may program only one "
                   "mirror-to-CPU session at a time. Remove it (Global Config > Port mirroring, or "
                   "'no monitor session %s') and start again" % (others[0], others[0]))
        elif down:
            why = (": the source port%s %s %s down (no link). A mirror session is programmed only "
                   "for ports that are up: connect the port or pick a port with a link"
                   % ("s" if len(down) > 1 else "", ", ".join(down[:8]), "are" if len(down) > 1 else "is"))
        elif rc is not None and not rc["ready"]:
            why = (": mirror to the CPU may need a recirculation channel with the cpu-mirror feature on this switch, "
                   "and none is configured (see the note above the form)")
        elif direction != "rx":
            why = (": sending %s traffic to the CPU needs a recirculation channel, which this switch does not "
                   "may not have set up. Try direction rx (incoming traffic only), or use port mirroring to an "
                   "analyzer port" % ("egress (tx)" if direction == "tx" else "both directions of"))
        elif re.search(r"Unknown:", joined):
            why = (": EOS lists the source port as Unknown and the CPU destination as not active, so this "
                   "switch did not accept the port as a mirror source to the CPU. Capture the control plane "
                   "instead, or use port mirroring to an analyzer port")
        else:
            why = ": hardware mirror resources may be in use"
        raise ValueError("the switch did not program the mirror session in hardware (direction %s)%s%s" % (
            direction, why, ". EOS reports: " + " | ".join(blk) if blk else ""))

    def _mirror_off(self, backend):
        j = self.job or {}
        if j.get("mode") != "port" or j.get("mirrorRemoved") or self.demo:
            return
        try:
            backend.configure(j["user"], j["pw"], ["no monitor session " + CAPTURE_SESSION])
            j["mirrorRemoved"] = True
        except EapiError as e:
            if "does not exist" in str(e):
                j["mirrorRemoved"] = True
                return
            j["error"] = (j.get("error") + "; " if j.get("error") else "") + \
                "could not remove 'monitor session %s': %s (remove it by hand)" % (CAPTURE_SESSION, e)

    def _check_filter(self, kif, flt):
        if not flt:
            return
        try:
            r = subprocess.run([_tcpdump(), "-d", "-i", kif, "--", flt], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=10)
        except (OSError, subprocess.SubprocessError) as e:
            raise ValueError("tcpdump not available: %s" % e)
        if r.returncode:
            raise ValueError("filter: " + r.stderr.decode(errors="replace").strip().splitlines()[-1][:200])

    def _run(self, backend):
        j = self.job
        path = os.path.join(self.folder, "capture.pcap")
        try:
            if self.demo:
                gen = threading.Thread(target=self._demo_writer, args=(path, j), daemon=True)
                j["_gen"] = gen
                gen.start()
            else:
                cmd = ["timeout", str(j["seconds"])]
                if shutil.which("ionice"):
                    cmd = ["ionice", "-c", "3"] + cmd
                cmd = ["nice", "-n", "19"] + cmd + [_tcpdump(), "-i", j["device"], "-n", "-U", "-Z", "root", "-s", str(j["snaplen"]),
                                                    "-c", str(j["packets"]), "-w", path] + (["--", j["filter"]] if j["filter"] else [])
                j["proc"] = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            self._follow(path, j)
            p = j.get("proc")
            if p:
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
                err = p.stderr.read().decode(errors="replace") if p.stderr else ""
                bad = [l for l in err.splitlines() if "error" in l.lower() or "permission" in l.lower()
                       or "no such device" in l.lower()]
                if bad and not j["count"]:
                    j["error"] = bad[-1][:300]
        except (OSError, ValueError) as e:
            j["error"] = str(e)[:300]
        finally:
            self._mirror_off(backend)
            j.pop("pw", None)
            j["running"] = False
            j["ended"] = time.time()
            if not j.get("stopReason"):
                j["stopReason"] = "packet limit reached" if j["count"] >= j["packets"] else "time limit reached"
            sys.stderr.write("eosview capture ended: %d packets, %s\n" % (j["count"], j["stopReason"]))

    def _follow(self, path, j):
        """Read the pcap file while it grows: live lines, size and CPU guards."""
        f, link, swap, buf, hot, opened, last = None, None, None, b"", 0, False, False
        t_end = j["started"] + j["seconds"] + 5
        last_cpu = 0
        while True:
            p = j.get("proc")
            if p:
                alive = p.poll() is None
            elif j.get("_gen"):
                alive = j["_gen"].is_alive()
            else:
                alive = time.time() < t_end
            if not opened and os.path.exists(path):
                f, opened = open(path, "rb"), True
            if f:
                buf += f.read(1 << 20)
                if link is None and len(buf) >= 24:
                    magic = buf[:4]
                    swap = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
                    link = struct.unpack(swap + "I", buf[20:24])[0]
                    j["nano"] = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
                    buf = buf[24:]
                while link is not None and len(buf) >= 16:
                    ts, tu, incl, orig = struct.unpack(swap + "IIII", buf[:16])
                    if len(buf) < 16 + incl:
                        break
                    data, buf = buf[16:16 + incl], buf[16 + incl:]
                    j["count"] += 1
                    j["bytes"] += orig
                    t = ts + tu / (1e9 if j.get("nano") else 1e6)
                    s, d, proto, info = pcap_summary(data, link)
                    self.lines.append({"n": j["count"], "t": round(t - j["started"], 3), "src": s, "dst": d,
                                       "proto": proto, "len": orig, "info": info})
                if os.path.getsize(path) > CAPTURE_MAX_BYTES:
                    self._halt(j, "file size limit (%d MB) reached" % (CAPTURE_MAX_BYTES >> 20))
            if time.time() - last_cpu >= 2:
                last_cpu = time.time()
                cpu = (self.stats.sample() or {}).get("cpu")
                hot = hot + 1 if cpu is not None and cpu > CAPTURE_CPU_STOP else 0
                if hot >= 3:
                    self._halt(j, "stopped to protect the switch: CPU above %d%%" % CAPTURE_CPU_STOP)
            if last:
                break
            if not alive:
                last = True             # one more pass reads what was written at the end
                continue
            time.sleep(0.5)
        if f:
            f.close()

    def _halt(self, j, reason):
        if not j.get("stopRequested"):
            j["stopReason"] = reason
            j["stopRequested"] = True
            p = j.get("proc")
            if p:
                try:
                    p.terminate()
                except OSError:
                    pass

    def _demo_writer(self, path, j):
        """Demo: write a growing pcap with typical campus traffic."""
        import random
        rnd = random.Random(7)
        hosts = ["10.20.1.%d" % i for i in range(10, 30)]

        def eth(src, dst, et, payload, vlan=None):
            h = bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", ""))
            if vlan:
                h += struct.pack("!HH", 0x8100, vlan)
            return h + struct.pack("!H", et) + payload

        def ip4(s, d, proto, l4):
            return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0,
                               socket.inet_aton(s), socket.inet_aton(d)) + l4
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, j["snaplen"], 1))
            f.flush()
            n = 0
            while not j.get("stopRequested") and time.time() < j["started"] + j["seconds"] and n < j["packets"]:
                k = rnd.random()
                a, b = rnd.choice(hosts), rnd.choice(hosts)
                ma, mb = "00:1c:73:%02x:%02x:%02x" % (1, 2, rnd.randint(1, 250)), "00:50:56:%02x:%02x:%02x" % (3, 4, rnd.randint(1, 250))
                vl = 10 if j["mode"] == "port" else None
                if k < 0.15:
                    pk = eth(ma, "ff:ff:ff:ff:ff:ff", 0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x800, 6, 4, 1,
                             bytes.fromhex(ma.replace(":", "")), socket.inet_aton(a), b"\0" * 6, socket.inet_aton(b)), vl)
                elif k < 0.2:
                    pk = eth(ma, "01:80:c2:00:00:0e", 0x88cc, b"\x02\x07\x04" + b"\0" * 40)
                elif k < 0.35:
                    pk = eth(ma, mb, 0x0800, ip4(a, "10.20.0.53", 17, struct.pack("!HHHH", rnd.randint(1024, 65000), 53, 40, 0) + b"\0" * 32), vl)
                elif k < 0.45:
                    pk = eth(ma, mb, 0x0800, ip4(a, b, 1, struct.pack("!BBHHH", 8, 0, 0, 1, n) + b"\0" * 32), vl)
                else:
                    pk = eth(ma, mb, 0x0800, ip4(a, "10.30.0.80", 6, struct.pack("!HHIIBBHHH", rnd.randint(1024, 65000), 443, n, 0, 0x50,
                                                                                    0x18 if k > 0.6 else 0x02, 64240, 0, 0) + b"\0" * 64), vl)
                pk = pk[:j["snaplen"]]
                t = time.time()
                f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(pk), len(pk)) + pk)
                f.flush()
                n += 1
                time.sleep(rnd.uniform(0.02, 0.15))


class History:
    """Changes made through EOSView: who, when, what. Kept in memory and appended to a
    small JSON-lines file on flash (trimmed to the last MAX entries on start)."""
    MAX = 1000
    DETAIL = 1000          # characters kept per entry -> file stays below ~1.5 MB

    def __init__(self, path):
        self.path = path
        self.appended = 0
        self.lock = threading.Lock()
        self.items = []
        try:
            if os.path.getsize(path) > 8 << 20:      # damaged / foreign file: start over
                os.remove(path)
            with open(path) as f:
                keep = collections.deque(maxlen=self.MAX)
                for line in f:
                    try:
                        keep.append(json.loads(line[:4096]))
                    except ValueError:
                        pass
            self.items = list(keep)
            with open(path, "w") as f:
                f.writelines(json.dumps(i) + "\n" for i in self.items)
        except OSError:
            pass

    def add(self, user, action, detail=""):
        e = {"t": int(time.time()), "user": str(user)[:64], "action": action,
             "detail": str(detail)[:self.DETAIL]}
        with self.lock:
            self.items.append(e)
            del self.items[:-self.MAX]
            self.appended += 1
            try:
                if self.appended >= self.MAX // 4:      # compact: file never exceeds 1.25 x MAX lines
                    self.appended = 0
                    tmp = self.path + ".tmp"
                    with open(tmp, "w") as f:
                        f.writelines(json.dumps(i) + "\n" for i in self.items)
                    os.replace(tmp, self.path)
                else:
                    with open(self.path, "a") as f:
                        f.write(json.dumps(e) + "\n")
            except OSError:
                pass

    def list(self):
        with self.lock:
            return list(reversed(self.items))


class Handler(BaseHTTPRequestHandler):
    server_version = "EOSView"
    sys_version = ""              # no EOSView / Python version before sign-in
    backend = None
    templates = None
    sessions = None
    throttle = None
    cache = {"t": 0, "slow_t": 0, "forced_t": 0, "data": None, "dirty": True}
    settings = None
    history = None
    rate = None                   # per-client request limit (RateLimiter)
    err_hist = ErrorHistory()
    heavy = Throttled(5)          # MAC/ARP tables, logs
    swag_cache = Throttled(60)    # SWAG topology (LLDP detail + swag shows): once a minute
    mss_cache = Throttled(4)      # traffic-policies: all MSS tabs share one read

    def mss_eos(self, system):
        return "4.36.2F" if isinstance(self.backend, DemoBackend) else system.get("eos", "")
    slow_cache = Throttled(60)    # SSU readiness
    proc_cache = Throttled(10)    # top processes (/proc scan)
    proc_top = ProcTop()
    cable_lock = threading.Lock()
    cable_t = 0
    timeout = 30                  # seconds of client silence before a connection is dropped
    software = None
    mgmt_pending = None      # {"session", "ip", "old", "until", "user"}
    mss_pending = None       # {"session", "until", "user", "minutes"}
    sys_pending = None       # System page change waiting for Confirm (same shape)
    # one change with a commit timer at a time: "is a change waiting?" and "start a change"
    # must not interleave when two browsers apply at the same moment
    change_lock = threading.Lock()
    support = None           # SupportBundles, set in main()
    sys_cache = Throttled(4)
    banner_cache = Throttled(60)
    auth_cache = Throttled(15)
    SLOW_INTERVAL = 60
    MIN_FORCED_GAP = 5
    cache_lock = threading.Lock()
    secure_cookie = True
    _gz_pages = {}                # id(page constant) -> gzip bytes

    def log_request(self, code="-", size="-"):
        # no access log: every poll would add a line to the agent log
        try:
            if int(code) >= 500:
                self.log_message('"%s" %s', self.requestline, code)
        except (TypeError, ValueError):
            pass

    def log_message(self, fmt, *args):
        sys.stderr.write("eosview %s %s\n" % (self.client_address[0], fmt % args))

    # -- helpers -----------------------------------------------------------
    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        page = body if ctype == "text/html" else None
        if isinstance(body, str):
            body = body.encode()
        gz = False
        if len(body) > 1024 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
            # pages: compressed once and kept; data: fastest level (well under 1 ms of CPU),
            # 5-10 times fewer bytes on the wire
            if page is not None:
                z = self._gz_pages.get(id(page))
                if z is None:
                    z = self._gz_pages[id(page)] = gzip.compress(body, 9)
                body = z
            else:
                body = gzip.compress(body, 1)
            gz = True
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        if gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-EOSView", "1")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _addrlock_status(self):
        """'show address locking' summary (optional: None when the switch does not know it)."""
        try:
            return addrlock_status(self.sys_cache.get("addrlock", lambda: self.backend.show_text("show address locking")))
        except (EapiError, ValueError):
            return None

    def _ntp_status(self):
        """NTP sync state (optional: None when unavailable)."""
        try:
            return self.sys_cache.get("ntp", self.backend.ntp_status)
        except EapiError:
            return None

    def _pc_status(self):
        """Port-channel member state (optional: {} when unavailable)."""
        try:
            return self.sys_cache.get("pcstat", self.backend.pc_status) or {}
        except EapiError:
            return {}

    def _mlag_status(self):
        """Short 'show mlag' summary (optional: None when unavailable)."""
        try:
            j = self.sys_cache.get("mlag", self.backend.mlag_status) or {}
        except EapiError:
            return None
        keys = ("state", "negStatus", "peerLinkStatus", "localIntfStatus", "configSanity", "domainId", "peerAddress")
        out = {k: j.get(k) for k in keys if k in j}
        pc = j.get("mlagPorts") or {}
        if isinstance(pc, dict):
            out["ports"] = {k: pc.get(k) for k in ("Disabled", "Configured", "Inactive", "Active-partial", "Active-full")
                            if k in pc}
        return out

    def _send_file_as(self, fp, name):
        self._dl_name = name
        try:
            return self._send_file(fp)
        finally:
            self._dl_name = None

    def _send_file(self, fp):
        """Stream a file from flash as a download (support bundles), 64 KB at a time."""
        try:
            size = os.path.getsize(fp)
            f = open(fp, "rb")
        except OSError as e:
            return self._send(404, {"error": str(e)})
        with f:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", 'attachment; filename="%s"' %
                             re.sub(r'[^A-Za-z0-9._-]', "_", getattr(self, "_dl_name", None) or os.path.basename(fp)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _cookie(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "eosview":
                return v
        return None

    def _session(self):
        return self.sessions.get(self._cookie())

    def _json_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0:          # read(-1) would read until the client closes: never
            self.close_connection = True
            raise ValueError("invalid Content-Length")
        if n > 65536:
            self.close_connection = True       # the body stays unread
            raise ValueError("request too large")
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise ValueError("invalid JSON")
        if not isinstance(body, dict):
            raise ValueError("invalid JSON: an object is expected")
        return body

    def _hw_models(self):
        """Hardware models an EOS image must suit: every stack member, or the switch itself."""
        st = self._state()
        return list((st.get("memberModels") or {}).values()) or [(st.get("system") or {}).get("model", "")]

    def _state(self, force=False):
        """One shared cache for all browsers: N open tabs cost the same as one.
        The fast tier is fetched at most once per poll interval, the slow tier once
        per SLOW_INTERVAL, after a config change, or on a (rate-limited) refresh."""
        with self.cache_lock:
            now = time.time()
            c = self.cache
            ttl = max(self.settings.data["pollInterval"], 3) - 0.5
            if force and now - c["forced_t"] < self.MIN_FORCED_GAP:
                force = False                      # refresh pressed too often
            if c["data"] and not force and not c["dirty"] and now - c["t"] < ttl:
                return c["data"]
            full = force or c["dirty"] or now - c["slow_t"] > self.SLOW_INTERVAL
            data = self.backend.snapshot(full=full)
            data["template"] = self.templates.select(data["system"]["model"], data["ports"])
            if data.get("members"):
                mm = data.get("memberModels") or {}
                data["memberTemplates"] = {
                    str(m): self.templates.select(mm.get(str(m), ""), [dict(p, member=0) for p in data["ports"]
                                                                       if p.get("member") == m])
                    for m in data["members"]}
            self.err_hist.annotate(data["ports"], now)
            if data.get("members") and not data.get("modular"):
                try:
                    sraw = self.swag_cache.get("swag", self.backend.swag_read)
                    data["swag"] = swag_topology(sraw, data["ports"], data["system"].get("hostname"),
                                                 data["members"])
                except Exception as e:            # never break the main page for this
                    sys.stderr.write("eosview swag: %s\n" % e)
            data["health"] = self.backend.health()
            c.update(t=now, data=data, dirty=False)
            if full:
                c["slow_t"] = now
            if force:
                c["forced_t"] = now
            return data

    def _invalidate(self):
        with self.cache_lock:
            self.cache["dirty"] = True
        with self.heavy.lock:
            self.heavy.val.pop("diff", None)       # the unsaved diff changed too

    # -- routes ------------------------------------------------------------
    def _rate_ok(self):
        if self.rate.allow(self.client_address[0]):
            return True
        self.close_connection = True
        self._send(429, {"error": "too many requests, slow down"})
        return False

    def do_GET(self):
        self._guard(self._do_get)

    def do_POST(self):
        self._guard(self._do_post)

    def _guard(self, fn):
        """An unexpected error answers 500 with its text (shown in the GUI banner) instead of
        dropping the connection, which the browser only reports as 'Failed to fetch'."""
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError, socket.timeout, ssl.SSLError) as e:
            self.close_connection = True
            sys.stderr.write("eosview: connection lost on %s: %s %s\n"
                             % (self.path.split("?")[0], type(e).__name__, e))
        except Exception as e:
            import traceback
            tb = traceback.format_exc().strip().splitlines()
            sys.stderr.write("eosview: internal error on %s: %s\n" % (self.path.split("?")[0], " | ".join(tb[-6:])))
            try:
                self._send(500, {"error": "EOSView internal error (%s: %s) at %s" % (
                    type(e).__name__, e, tb[-3].strip() if len(tb) >= 3 else "")})
            except Exception:
                self.close_connection = True

    def _do_get(self):
        if not self._rate_ok():
            return
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._send(200, INDEX_HTML, "text/html")
        if path == "/mss":
            return self._send(200, MSS_HTML, "text/html")
        if path == "/system":
            return self._send(200, SYS_HTML, "text/html")
        if path == "/api/dot1x/status":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            what = (q.get("what") or ["all"])[0]
            cmd = {"all": "show dot1x all", "hosts": "show dot1x hosts", "details": "show dot1x all details",
                   "statistics": "show dot1x all statistics"}.get(what)
            if what == "mac":
                mac = (q.get("mac") or [""])[0].strip().lower()
                if not re.match(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^([0-9a-f]{4}\.){2}[0-9a-f]{4}$", mac):
                    return self._send(400, {"error": "enter a MAC address, e.g. 00:1c:73:aa:bb:cc"})
                cmd = "show dot1x hosts mac %s detail" % mac
            if not cmd:
                return self._send(400, {"error": "unknown view"})
            try:
                out = self.sys_cache.get("d1x:" + cmd, lambda: self.backend.show_text(cmd))
            except EapiError as e:
                return self._send(502, {"error": str(e)})
            return self._send(200, {"output": out})
        if path == "/api/addrlock/status":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            cmd = {"summary": "show address locking", "table": "show address locking table ipv4",
                   "counters": "show address locking counters",
                   "detail": "show address locking counters detail"}.get((q.get("what") or ["summary"])[0])
            if not cmd:
                return self._send(400, {"error": "unknown view"})
            try:
                out = self.sys_cache.get("al:" + cmd, lambda: self.backend.show_text(cmd))
            except EapiError as e:
                return self._send(502, {"error": str(e)})
            return self._send(200, {"output": out})
        if path == "/capture":
            return self._send(200, CAP_HTML, "text/html")
        if path == "/view":
            return self._send(200, VIEW_HTML, "text/html")
        if path in ("/api/capture", "/api/capture/download"):
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "packet capture needs privilege 15"})
            cap = type(self).capture
            if path == "/api/capture/download":
                f = cap.file()
                if not f:
                    return self._send(404, {"error": "no capture file (it is deleted after %d minutes)" % (CAPTURE_KEEP_SEC // 60)})
                return self._send_file_as(f["path"], "eosview-%s-%s.pcap" % (
                    re.sub(r"[^A-Za-z0-9-]", "", self._state()["system"].get("hostname", "switch"))[:40] or "switch",
                    time.strftime("%Y%m%d-%H%M%S", time.localtime(f["mtime"]))))
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                since = int((q.get("since") or ["0"])[0])
            except ValueError:
                since = 0
            out = cap.status(since)
            if "full=1" in self.path:
                st = self._state()
                out["ports"] = [p.get("name") for p in st.get("ports") or [] if str(p.get("name", "")).startswith("Ethernet")]
                out["mgmt"] = (st.get("mgmtInfo") or {}).get("name", "")
                try:
                    txt = self.backend.sys_read()
                    out["svis"] = re.findall(r"^interface (Vlan\d+)$", txt, re.M)
                    out["acls"] = sorted(set(re.findall(r"^ip access-list (?:standard )?(\S+)$", txt, re.M)))
                    out["leftover"] = next((n for n in CAPTURE_SESSIONS if n != CAPTURE_SESSION and ("monitor session %s " % n) in txt), "") or (
                        ("monitor session %s " % CAPTURE_SESSION) in txt and not (cap.job or {}).get("running"))
                    out["recirc"] = parse_recirc(txt)
                except EapiError:
                    out["acls"], out["leftover"], out["svis"], out["recirc"] = [], False, [], None
                out["recircNeeded"] = recirc_cpu_needed((st.get("system") or {}).get("model", ""))
                out["portState"] = {p["name"]: {"status": p.get("status", ""), "desc": p.get("description", ""),
                                                "mode": p.get("mode", "")}
                                    for p in st.get("ports") or [] if str(p.get("name", "")).startswith("Ethernet")}
                out["listenPort"] = cap.listen_port
            return self._send(200, out)
        if path in ("/api/support", "/api/support/download"):
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "support bundles need privilege 15"})
            sb = type(self).support
            if path == "/api/support":
                return self._send(200, {"files": sb.files(), "job": sb.job, "free": sb.free(),
                                        "minFree": SUPPORT_MIN_FREE})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                fp = sb.path((q.get("name") or [""])[0])
            except ValueError as e:
                return self._send(404, {"error": str(e)})
            return self._send_file(fp)
        if path == "/api/system":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            st = self._state()
            try:
                text = self.sys_cache.get("run", self.backend.sys_read)
            except EapiError as e:
                return self._send(502, {"error": str(e)})
            cls = type(self)
            p = cls.sys_pending
            if p and p["until"] <= time.time():
                cls.sys_pending = p = None
            try:
                vrfs = self.mss_cache.get("vrfs", self.backend.vrf_names)
            except EapiError:
                vrfs = []
            return self._send(200, {"config": sys_public(parse_sys(text)), "me": s["user"], "privilege": s.get("priv"),
                                    "portList": [{"name": p.get("name"), "status": p.get("status", ""),
                                                  "desc": p.get("description", ""), "lag": p.get("lag") or ""}
                                                 for p in st.get("ports") or [] if str(p.get("name", "")).startswith("Ethernet")][:600],
                                    "hostname": st["system"].get("hostname", ""), "model": st["system"].get("model", ""),
                                    "eos": st["system"].get("eos", ""), "version": VERSION,
                                    "vrfs": vrfs or ["default"], "mgmtVrf": (st.get("mgmtInfo") or {}).get("vrf") or "default",
                                    "unsaved": st["system"].get("unsaved"),
                                    "mlagStatus": self._mlag_status(),
                                    "addrLock": dict(parse_addrlock(text), status=self._addrlock_status()),
                                    "aclList": parse_acls(text),
                                    "portChannels": re.findall(r"(?m)^interface (Port-Channel\d+)$", text),
                                    "pcStatus": self._pc_status(),
                                    "ntpStatus": self._ntp_status(),
                                    "lldpPorts": {p["name"]: (p.get("lldp") or [{}])[0].get("device", "")
                                                  for p in st.get("ports") or [] if p.get("lldp")},
                                    "ethPorts": [p.get("name") for p in st.get("ports") or []
                                                 if str(p.get("name", "")).startswith("Ethernet")],
                                    "vlans": [{"id": v.get("id"), "name": v.get("name", ""),
                                               "ports": len(v.get("ports") or [])} for v in st.get("vlans") or []],
                                    "pending": dict(p, left=int(p["until"] - time.time())) if p else None})
        if path == "/api/mss":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            st = self._state()
            system = st["system"]
            ok, why = mss_support_state(st, self.mss_eos(system))
            info = {"enabled": True, "supported": ok, "why": why,      # the MSS tab is always shown
                    "hostname": system.get("hostname", ""),
                    "model": system.get("model", "") + (" (%s)" % ", ".join(sorted(set(
                        (st.get("memberModels") or {}).values()))) if st.get("memberModels") else ""),
                    "eos": system.get("eos", ""), "pollInterval": self.settings.data["pollInterval"],
                    "privilege": s.get("priv"), "minEos": ".".join(map(str, MSS_MIN_EOS)),
                    "unsaved": system.get("unsaved")}
            if not info["enabled"] or not ok or "probe=1" in self.path:
                return self._send(200, info)
            try:
                text, st = self.mss_cache.get("mss", self.backend.mss_read)
            except EapiError as e:
                return self._send(502, {"error": str(e)})
            info.update(mss_view(text, st))
            info["strata"] = mss_strata(self._state())
            info["transforms"] = mss_has_transforms(text)
            # added by EOSView after the last boot: active only after a reload
            ta = self.settings.data.get("mssTransformsAt") or 0
            info["transformsNeedReload"] = bool(info["transforms"] and ta and
                                                time.time() - (system.get("uptime") or 0) < ta)
            info["errors"] = self.mss_cache.get("errors", self.backend.mss_errors)
            info["fsLive"] = self.mss_cache.get("fslive", self.backend.mss_fieldsets_live)
            ook, owhy = mss_override_support(self._state(), self.mss_eos(system))
            info["overrideSupport"] = {"ok": ook, "why": owhy}
            try:
                info["overrides"] = self.mss_cache.get("overrides", self.backend.mss_overrides) if ook else []
            except EapiError:
                info["overrides"] = []
            try:
                info["routingVrfs"] = self.mss_cache.get("iprouting", self.backend.ip_routing)
                info["ipRouting"] = bool(info["routingVrfs"])
            except EapiError:
                info["ipRouting"] = info["routingVrfs"] = None
            try:
                info["vrfs"] = self.mss_cache.get("vrfs", self.backend.vrf_names)
            except EapiError:
                info["vrfs"] = []
            p = type(self).mss_pending
            if p and p["until"] <= time.time():
                type(self).mss_pending = p = None
            info["pending"] = dict(p, left=int(p["until"] - time.time())) if p else None
            return self._send(200, info)
        if path == "/api/banner":
            # shown on the sign-in page, before sign-in (like the SSH login banner);
            # cached so that unauthenticated requests cost at most one read a minute
            try:
                b = type(self).banner_cache.get("b", self.backend.login_banner)
            except EapiError:
                b = ""
            return self._send(200, {"banner": (b or "")[:2000]})
        if path == "/api/ping":
            # unauthenticated liveness for the reload progress screen: only a random id of
            # this EOSView process (changes when the switch restarted), nothing about the switch
            down = getattr(self.backend, "demo_down_until", 0)
            if down and time.time() < down:
                return self._send(503, {"error": "demo: switch restarting"})
            return self._send(200, {"id": PROCESS_ID + str(getattr(self.backend, "demo_reloads", 0))})
        if path == "/api/auth-status":
            # before sign-in: can anyone sign in at all (eAPI that checks passwords)? A
            # positive answer is cached 5 min by the backend, a negative one 15 s here, so
            # unauthenticated page loads cost at most one localhost probe per 15 s.
            try:
                st = type(self).auth_cache.get("s", self.backend.auth_status)
            except Exception:
                st = {"ok": True}       # unknown: let the sign-in form decide
            return self._send(200, st)
        if path == "/api/session":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            # switch identity for the shared page header: the cached snapshot when there
            # is one (no extra eAPI call), otherwise one regular poll
            try:
                snap = self.cache.get("data") or self._state()
            except Exception:
                snap = {}
            sysi = snap.get("system") or {}
            msn = snap.get("memberSerials") or {}
            serial = sysi.get("serial", "")
            if msn:      # Switch Aggregation Group: the group id is not a serial number
                ks = sorted(msn, key=lambda k: int(k) if str(k).isdigit() else 0)
                serial = msn[ks[0]] + (" +%d" % (len(ks) - 1) if len(ks) > 1 else "")
            return self._send(200, {"user": s["user"], "privilege": s["priv"], "csrf": s["csrf"],
                                    "version": VERSION, "cvp": cvp_managed(),
                                    "mss": True,
                                    "hostname": sysi.get("hostname", ""), "model": sysi.get("model", ""),
                                    "eos": sysi.get("eos", ""), "serial": serial,
                                    "unsaved": sysi.get("unsaved")})
        if path == "/api/port":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            name = (q.get("name") or [""])[0]
            if not _IFNAME_RE.match(name):
                return self._send(400, {"error": "invalid interface name"})
            try:
                text = self.backend.port_config(name)
            except EapiError as e:
                return self._send(502, {"error": str(e)})
            # EOSView reads with its own access: a user below privilege 15 could not run
            # 'show running-config' on the CLI, so never show such a user a key
            shown = text if (s.get("priv") or 0) >= 15 else redact(text)
            return self._send(200, {"name": name, "config": shown, "parsed": parse_intf_config(text),
                                    "vrfs": self.mss_cache.get("vrfs", self.backend.vrf_names)})
        if path in ("/api/search", "/api/logs", "/api/history", "/api/macs", "/api/arp", "/api/diff", "/api/processes", "/api/eosview/update-log"):
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                if path == "/api/macs":
                    port = (q.get("port") or [""])[0]
                    if port and not re.match(r"^[A-Za-z]+[0-9/.]+$", port):
                        return self._send(400, {"error": "bad port"})
                    macs, arp = (self.heavy.get("mac:" + port, lambda: self.backend.mac_arp(port)) if port
                                 else self.heavy.get("mac", self.backend.mac_arp))
                    ips = {}
                    for a in arp:
                        ips.setdefault(_mac_hex(a["mac"]), []).append(a["ip"])
                    sel = [m for m in macs if not port or m["port"] == port]
                    sel.sort(key=lambda m: (port_sort_key(m["port"]), m["vlan"] or 0))
                    total = len(sel)
                    rows = [dict(m, ip=", ".join(ips.get(_mac_hex(m["mac"]), []))) for m in sel[:MAC_SEND_MAX]]
                    out = {"items": rows, "total": total}
                    # address locking table: only when the feature is configured on the switch
                    st = self._addrlock_status()
                    locked = None
                    if st and st.get("line") and "not configured" not in st["line"]:
                        try:
                            locked = self.heavy.get("altable", lambda: self.backend.show_text(
                                "show address locking table ipv4"))[:256 * 1024]
                        except EapiError:
                            locked = None
                    if port:
                        if locked:      # header lines + the rows of this port (EOS prints short names)
                            sh = re.sub(r"^Ethernet", "Et", port)
                            ls = locked.splitlines()
                            hit = [l for l in ls if re.search(r"(^|\s)%s(\s|$)" % re.escape(sh), l)]
                            head = [l for l in ls[:4] if "Address" in l or set(l.strip()) <= set("-— ")]
                            out["locked"] = "\n".join(head + hit) if hit else ""
                        else:
                            out["locked"] = locked
                    else:
                        arp_sorted = sorted(arp, key=lambda a: tuple(int(x) if x.isdigit() else 0
                                                                     for x in a["ip"].split(".")))
                        out.update(arp=arp_sorted[:MAC_SEND_MAX], arpTotal=len(arp), locked=locked)
                    return self._send(200, out)
                if path == "/api/arp":
                    # ARP of one VRF or of all VRFs (View > ARP table); 5 s cache like the MAC table
                    vrf = (q.get("vrf") or ["all"])[0] or "all"
                    if not re.match(r"^[A-Za-z0-9_.:-]{1,100}$", vrf):
                        return self._send(400, {"error": "bad VRF name"})
                    vrfs = self.heavy.get("vrfnames", self.backend.vrf_names) or []
                    note = ""
                    try:
                        arp = self.heavy.get("arp:" + vrf, lambda: self.backend.arp_vrf(vrf))
                    except EapiError as e:
                        if vrf != "all" or "too large" in str(e):
                            raise
                        arp = self.heavy.get("arp:default", lambda: self.backend.arp_vrf("default"))
                        vrf, note = "default", "This EOS release did not answer for all VRFs; showing the default VRF."
                    arp = sorted(arp, key=lambda a: (a["vrf"], tuple(int(x) if x.isdigit() else 0
                                                                    for x in a["ip"].split("."))))
                    return self._send(200, {"arp": arp[:MAC_SEND_MAX], "arpTotal": len(arp), "vrf": vrf,
                                            "vrfs": sorted(set(vrfs) | {"default"}), "note": note})
                if path == "/api/history":
                    return self._send(200, {"items": self.history.list()[:500]})
                if path == "/api/diff":
                    text = self.heavy.get("diff", self.backend.config_diff)
                    return self._send(200, {"text": text if (s.get("priv") or 0) >= 15 else redact(text or "")})
                if path == "/api/eosview/update-log":
                    if (s.get("priv") or 0) < 15:
                        return self._send(403, {"error": "privilege 15 required"})
                    try:
                        with open(self._self_paths()[2]) as f:
                            return self._send(200, {"text": f.read(64 * 1024)})
                    except OSError:
                        return self._send(200, {"text": ""})
                if path == "/api/processes":
                    r = dict(self.proc_cache.get("top", self.proc_top.sample))
                    ag = self.slow_cache.get("agents", self.backend.agents)
                    short = {a[:15]: a for a in ag}     # /proc comm is cut at 15 characters
                    for k in ("cpu", "mem"):
                        r[k] = [dict(p, agent=short.get(p["name"]),
                                     blocked=short.get(p["name"]) in AGENT_NO_RESTART) for p in r[k]]
                    r["canRestart"] = (s.get("priv") or 0) >= 15
                    return self._send(200, r)
                if path == "/api/logs":
                    n = max(50, min(2000, int((q.get("lines") or ["500"])[0])))
                    return self._send(200, {"text": self.heavy.get("logs%d" % n, lambda: self.backend.logs(n))})
                return self._send(200, search_mac_ip((q.get("q") or [""])[0], *self.heavy.get("mac", self.backend.mac_arp)))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except EapiError as e:
                return self._send(502, {"error": str(e)})
        if path == "/api/software/precheck":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "software upgrade requires privilege 15"})
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                self.software.precheck((q.get("name") or [""])[0], int((q.get("size") or ["0"])[0]))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"ok": True})
        if path == "/api/software":
            s = self._session()
            if not s:
                return self._send(401, {"error": "login required"})
            try:
                boot = self.backend.boot_image()
            except EapiError as e:
                boot = ""
            sw = self.software
            system = self._state()["system"]
            return self._send(200, {
                "eos": system["eos"], "arch": system.get("arch", ""), "boot": boot,
                "images": sw.images(system.get("arch", ""), self._hw_models(), system.get("memTotalKB", 0)),
                "archNeed": arch_need(self._hw_models(), "", system.get("memTotalKB", 0), system.get("arch", "")),
                "space": sw.space(), "reserve": UPLOAD_RESERVE, "cvp": cvp_managed(),
                "uploading": sw.uploading, "privilege": s.get("priv"),
                "ssu": self.slow_cache.get("ssu", self.backend.ssu_check),
            })
        if path == "/api/state":
            if not self._session():
                return self._send(401, {"error": "login required"})
            force = "refresh=1" in self.path
            try:
                data = self._state(force)
                p = type(self).mgmt_pending
                if p and p["until"] <= time.time():      # timer ran out: EOS rolled it back
                    type(self).mgmt_pending = p = None
                    if hasattr(self.backend, "demo_mgmt_rollback"):
                        self.backend.demo_mgmt_rollback()
                    self._invalidate()
                    data = self._state(True)
                out = dict(data, settings=self.settings.data, age=round(time.time() - self.cache["t"], 1),
                           mgmtPending=dict(p, left=int(p["until"] - time.time())) if p else None)
                return self._send(200, out)
            except EapiError as e:
                return self._send(502, {"error": str(e)})
        return self._send(404, {"error": "not found"})

    def _sw_session(self):
        s = self._session()
        if not s:
            self._send(401, {"error": "login required"})
            return None
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
            self._send(403, {"error": "bad CSRF token"})
            return None
        if (s.get("priv") or 0) < 15:
            self._send(403, {"error": "software upgrade requires privilege 15"})
            return None
        return s

    def _upload(self):
        s = self._sw_session()
        if not s:
            return
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                raise ValueError("empty upload")
            # a slow link may pause longer than the normal 30 s; one upload at most, so bounded
            self.connection.settimeout(UPLOAD_IDLE_TIMEOUT)
            res = self.software.upload(self.rfile, (q.get("name") or [""])[0], length, s["user"])
            res["match"] = match_checksum(res, (q.get("expected") or [""])[0])
            self.history.add(s["user"], "Upload image", "%s (%d MB, md5 %s)" % (res["name"], res["size"] >> 20, res["md5"]))
        except ValueError as e:
            self.close_connection = True       # body may be unread
            return self._send(400, {"error": str(e)})
        except ConnectionResetError as e:      # the browser is gone: nothing to answer
            self.close_connection = True
            sys.stderr.write("eosview: %s\n" % e)
            return
        except OSError as e:
            self.close_connection = True
            return self._send(500, {"error": "write to flash failed: %s" % e})
        return self._send(200, res)

    # ---- Update EOSView from the GUI -------------------------------------------------
    # The new file is checked (a EOSView file, compiles, bounded size), kept as
    # <installed>.new, and on Install a detached process runs the same 'update' as the CLI:
    # .bak copy, atomic replace, daemon restart, health check, automatic rollback.
    SELF_MAX = 4 << 20

    def _self_paths(self):
        cur = os.path.realpath(__file__)
        return cur, cur + ".new", os.path.join(os.path.dirname(self.settings.path) or ".", "update.log")

    def _self_upload(self):
        s = self._sw_session()
        if not s:
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if not 0 < length <= self.SELF_MAX:
            self.close_connection = True
            return self._send(400, {"error": "the file must be eosview.py (at most %d MB)" % (self.SELF_MAX >> 20)})
        data = self.rfile.read(length)
        try:
            text = data.decode("utf-8")
            m = re.search(r'(?m)^VERSION = "(\d+\.\d+\.\d+)"\s*$', text)
            if not m or not ("EOSView for Arista EOS" in text or "PortGUI for Arista EOS" in text) \
                    or 'INDEX_HTML = r\'\'\'' not in text:
                raise ValueError("this is not a built EOSView file (dist/eosview.py)")
            compile(text, "eosview.py.new", "exec")
        except UnicodeDecodeError:
            return self._send(400, {"error": "this is not a EOSView file (not text)"})
        except SyntaxError as e:
            return self._send(400, {"error": "the file has a Python error (line %s): it would not start" % e.lineno})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        new = m.group(1)
        cur, path, _ = self._self_paths()
        if not isinstance(self.backend, DemoBackend):
            try:
                tmp = path + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.chmod(tmp, 0o755)
                os.replace(tmp, path)
            except OSError as e:
                return self._send(500, {"error": "write to flash failed: %s" % e})
        vt = lambda v: tuple(int(x) for x in v.split("."))
        self.history.add(s["user"], "Upload EOSView", "EOSView %s (%d KB)" % (new, length >> 10))
        return self._send(200, {"current": VERSION, "new": new, "size": length,
                                "downgrade": vt(new) < vt(VERSION), "same": new == VERSION})

    def _self_install(self, s):
        cur, path, log = self._self_paths()
        if isinstance(self.backend, DemoBackend):
            # demo: no daemon to restart; look unreachable for a while like a real restart
            self.backend.demo_reloads = getattr(self.backend, "demo_reloads", 0) + 1
            self.backend.demo_down_until = time.time() + 8
            self.history.add(s["user"], "Update EOSView", "demo: install simulated")
            return self._send(200, {"ok": True, "demo": True})
        if not os.path.exists(path):
            return self._send(400, {"error": "upload the new eosview.py first"})
        try:
            with open(log, "w") as f:                       # one run only: bounded size
                f.write("EOSView update started %s by %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), s["user"]))
            lf = open(log, "a")
            # own session: the daemon restart stops this process, not the updater
            subprocess.Popen([sys.executable, path, "update", "--target", cur], stdin=subprocess.DEVNULL,
                             stdout=lf, stderr=subprocess.STDOUT, close_fds=True, start_new_session=True,
                             cwd=os.path.dirname(cur) or "/")
            lf.close()
        except OSError as e:
            return self._send(500, {"error": "could not start the update: %s" % e})
        self.history.add(s["user"], "Update EOSView", "install %s (previous kept as .bak)" % os.path.basename(path))
        sys.stderr.write("eosview self-update requested by %s\n" % s["user"])
        return self._send(200, {"ok": True})

    def _sessions_in_use(self):
        """EOSView configuration sessions still waiting for Confirm: never cleaned up."""
        cls = type(self)
        return tuple(p["session"] for p in (cls.mss_pending, getattr(cls, "mgmt_pending", None),
                                            getattr(cls, "sys_pending", None))
                     if p and p.get("until", 0) > time.time())

    def _sys_post(self, path, s, body):
        """System page: preview / apply (configuration session + commit timer) / confirm."""
        if (s.get("priv") or 0) < 15:
            return self._send(403, {"error": "changing system settings requires privilege 15"})
        cls = type(self)
        p = cls.sys_pending
        if p and p["until"] <= time.time():
            cls.sys_pending = p = None
        try:
            if path == "/api/system/confirm":
                if not p:
                    raise ValueError("nothing to confirm (already confirmed, or the timer ran out and EOS rolled it back)")
                self.backend.sys_confirm(s["user"], s["pw"], p["session"])
                cls.sys_pending = None
                self.history.add(s["user"], "System change confirmed", p.get("summary", p["session"]))
                with self.sys_cache.lock:
                    self.sys_cache.val.clear()
                    self.banner_cache.val.clear()
                self._invalidate()
                return self._send(200, {"ok": True})
            if p or cls.mss_pending:
                raise ValueError("another change is waiting for confirmation: confirm it first, or wait for the rollback")
            text = self.backend.sys_read()
            cur = parse_sys(text)
            cur["_addrlock"] = parse_addrlock(text)
            cur["_acls"] = parse_acls(text)
            data = dict(body.get("data") or {}) if isinstance(body.get("data"), dict) else {}
            data["_mgmtVrf"] = (self._state().get("mgmtInfo") or {}).get("vrf")
            data["_ports"] = [p.get("name") for p in self._state().get("ports") or []]
            data["_mgmtIf"] = (self._state().get("mgmtInfo") or {}).get("name")
            data["_eos"] = self._state()["system"].get("eos", "")
            data["_pcs"] = re.findall(r"(?m)^interface (Port-Channel\d+)$", text)
            data["_vlans"] = [v.get("id") for v in self._state().get("vlans") or []]
            cmds, summary = sys_change(cur, str(body.get("section", "")), data, s["user"])
            if not cmds:
                raise ValueError("nothing to change: the switch is already configured like this")
            if path == "/api/system/preview":
                return self._send(200, {"diff": self.backend.sys_preview(s["user"], s["pw"], cmds, None,
                                                                         keep=self._sessions_in_use()),
                                        "summary": summary})
            minutes = body.get("minutes")
            minutes = 5 if minutes is None else int(minutes)
            if minutes != 0 and not 2 <= minutes <= 30:
                raise ValueError("confirmation time is 2-30 minutes (or 0 for no rollback)")
            session = "eosview-sys-%d-%s" % (int(time.time()), secrets.token_hex(3))
            self.backend.sys_apply(s["user"], s["pw"], cmds, session, minutes, None, keep=self._sessions_in_use())
            if minutes:
                cls.sys_pending = {"session": session, "until": time.time() + minutes * 60, "user": s["user"],
                                   "minutes": minutes, "summary": summary}
            sys.stderr.write("eosview system change by %s: %s\n" % (s["user"], summary))
            self.history.add(s["user"], "System change", "%s\n(%s)" % (
                summary, "rollback in %d min unless confirmed" % minutes if minutes else "applied without rollback"))
            with self.sys_cache.lock:
                self.sys_cache.val.clear()
                self.banner_cache.val.clear()
            self._invalidate()
            return self._send(200, {"ok": True})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except EapiError as e:      # never echo a RADIUS key back
            msg = re.sub(r"(\bkey [07] )\S+", r"\1****", str(e))
            msg = re.sub(r"(snmp-server (?:community|host) .*?)\S+(\s+r[ow]\b|$)", r"\1****\2", msg)
            msg = re.sub(r"\b(auth \S+|priv \S+) \S+", r"\1 ****", msg)
            return self._send(400, {"error": msg})

    def _mss_post(self, path, s, body):
        """MSS changes: preview (diff in a throw-away session), apply (configuration session
        with a commit timer: EOS rolls it back unless confirmed), confirm."""
        if (s.get("priv") or 0) < 15:
            return self._send(403, {"error": "changing traffic policies requires privilege 15"})
        st = self._state()
        system = st["system"]
        ok, why = mss_support_state(st, self.mss_eos(system))
        if not ok:
            return self._send(403, {"error": "MSS is not supported here" + (": " + why if why else "")})
        cls = type(self)
        p = cls.mss_pending
        if p and p["until"] <= time.time():
            cls.mss_pending = p = None
        try:
            if path == "/api/mss/parse":    # show unapplied edits in the tables; nothing reaches the switch
                text = str(body.get("text", ""))
                if len(text) > MSS_EDIT_MAX:
                    raise ValueError("configuration too large")
                return self._send(200, mss_view(text, None))
            if path == "/api/mss/confirm":
                if not p:
                    raise ValueError("nothing to confirm (already confirmed, or the timer ran out and EOS rolled it back)")
                self.backend.mss_confirm(s["user"], s["pw"], p["session"])
                cls.mss_pending = None
                sys.stderr.write("eosview MSS change confirmed by %s\n" % s["user"])
                self.history.add(s["user"], "MSS change confirmed", p["session"])
                with self.mss_cache.lock:
                    self.mss_cache.val.clear()
                self._invalidate()
                return self._send(200, {"ok": True})
            if p:
                raise ValueError("a change is waiting for confirmation (%d s left): confirm it first, "
                                 "or wait for the automatic rollback" % (p["until"] - time.time()))
            sp = cls.sys_pending
            if path != "/api/mss/parse" and sp and sp["until"] > time.time():
                raise ValueError("a Global Config change is waiting for confirmation: confirm it first, "
                                 "or wait for the automatic rollback")
            if path.startswith("/api/mss/override/"):
                ook, owhy = mss_override_support(st, self.mss_eos(system))
                if not ook:
                    raise ValueError(owhy)
                ifaces = override_ifaces(body.get("interfaces"))
                pol = str(body.get("policy") or "")
                if pol:
                    known = {p["name"] for p in mss_view(self.backend.mss_read()[0], None)["policies"]}
                    if pol not in known:
                        raise ValueError("policy %s does not exist on the switch: apply it first" % pol[:60])
                cmds = override_cmds(ifaces, pol)
                if path == "/api/mss/override/preview":
                    return self._send(200, {"diff": self.backend.mss_preview(s["user"], s["pw"], cmds, None,
                                                                             keep=self._sessions_in_use())})
                if path != "/api/mss/override/apply":
                    return self._send(404, {"error": "not found"})
                minutes = body.get("minutes")
                minutes = 5 if minutes is None else int(minutes)
                if minutes != 0 and not 2 <= minutes <= 30:
                    raise ValueError("confirmation time is 2-30 minutes (or 0 for no rollback)")
                session = "eosview-mss-%d-%s" % (int(time.time()), secrets.token_hex(3))
                self.backend.mss_apply(s["user"], s["pw"], cmds, session, minutes, None, keep=self._sessions_in_use())
                if minutes:
                    cls.mss_pending = {"session": session, "until": time.time() + minutes * 60,
                                       "user": s["user"], "minutes": minutes}
                what = ("override with %s" % pol) if pol else "remove override"
                sys.stderr.write("eosview MSS interface %s on %d interface(s) by %s\n" % (what, len(ifaces), s["user"]))
                self.history.add(s["user"], "MSS interface override", "%s: %s\n%s" % (
                    what, ", ".join(ifaces)[:1500],
                    "rollback in %d min unless confirmed" % minutes if minutes else "applied without rollback"))
                with self.mss_cache.lock:
                    self.mss_cache.val.clear()
                self._invalidate()
                return self._send(200, {"ok": True})
            text = str(body.get("text", ""))
            # always compare with the live section, never with what the browser loaded
            live = self.backend.mss_read()[0]
            cmds = mss_section_cmds(text, live)
            if not cmds:
                raise ValueError("nothing to change: the text is the same as the running configuration")
            if path == "/api/mss/apply":
                # Safety net: let EOS compute the diff first and refuse when it would remove or
                # change a block the user did not touch.
                touched = mss_touched_blocks(text, live)
                diff = self.backend.mss_preview(s["user"], s["pw"], cmds, text, keep=self._sessions_in_use())
                # '!' separator / comment lines between blocks are not blocks: removing a
                # field-set also removes the '!' after it in EOS's diff
                bad = sorted({l[1:].strip() for l in diff.splitlines()
                              if l.startswith("-   ") and not l.startswith("-    ")
                              and not l[1:].strip().startswith("!")} - touched)
                if bad:
                    raise ValueError("refused for safety: EOS would also change blocks you did not edit (%s). "
                                     "Nothing was applied." % ", ".join(bad[:5]))
            if path == "/api/mss/preview":
                return self._send(200, {"diff": self.backend.mss_preview(s["user"], s["pw"], cmds, text, keep=self._sessions_in_use())})
            minutes = body.get("minutes")
            minutes = 5 if minutes is None else int(minutes)
            if minutes != 0 and not 2 <= minutes <= 30:
                raise ValueError("confirmation time is 2-30 minutes (or 0 for no rollback)")
            session = "eosview-mss-%d-%s" % (int(time.time()), secrets.token_hex(3))
            try:
                running = self.backend.mss_read()[0]
            except EapiError:
                running = None
            new_t = running is not None and mss_has_transforms(text) and not mss_has_transforms(running)
            if new_t and mss_strata(self._state()):
                old_b = set(mss_bindings(running))
                if any(b not in old_b for b in mss_bindings(text)):
                    raise ValueError(
                        "the transforms line only takes effect after the switch is reloaded: apply it on its "
                        "own first, save the configuration and reload the switch, then apply the policy to the VRF")
            self.backend.mss_apply(s["user"], s["pw"], cmds, session, minutes, text, keep=self._sessions_in_use())
            if new_t:
                self.settings.update({"mssTransformsAt": time.time()})
            if minutes:
                cls.mss_pending = {"session": session, "until": time.time() + minutes * 60,
                                   "user": s["user"], "minutes": minutes}
            sys.stderr.write("eosview MSS change by %s (%s)\n" % (
                s["user"], "commit timer %d min" % minutes if minutes else "no rollback"))
            self.history.add(s["user"], "MSS change", "%s\n(%s)\n%s" % (
                session, "rollback in %d min unless confirmed" % minutes if minutes else "applied without rollback",
                str(body.get("summary", ""))[:2000]))
            with self.mss_cache.lock:
                self.mss_cache.val.clear()
            self._invalidate()
            return self._send(200, {"ok": True})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except EapiError as e:
            return self._send(400, {"error": str(e)})

    def _do_post(self):
        if not self._rate_ok():
            return
        path = self.path.split("?")[0]
        if path == "/api/software/upload":
            return self._upload()
        if path == "/api/eosview/upload":
            return self._self_upload()
        try:
            body = self._json_body()
        except ValueError as e:
            return self._send(400, {"error": str(e)})

        if path == "/api/login":
            ip = self.client_address[0]
            if not self.throttle.check(ip):
                return self._send(429, {"error": "too many failed logins, wait 5 minutes"})
            user = str(body.get("user", ""))[:64]
            pw = str(body.get("password", ""))[:128]
            try:
                info = self.backend.login(user, pw)
            except AuthUnavailable as e:
                type(self).auth_cache.val.clear()      # the sign-in page shows why at once
                return self._send(503, {"error": str(e), "authUnavailable": True})
            except EapiError as e:
                self.throttle.fail(ip)
                return self._send(401, {"error": str(e)})
            tok = self.sessions.create(user, pw, info["privilege"])
            flags = "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if self.secure_cookie else "")
            return self._send(200, {"ok": True}, extra={"Set-Cookie": "eosview=%s; %s" % (tok, flags)})

        s = self._session()
        if not s:
            return self._send(401, {"error": "login required"})
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), s["csrf"]):
            return self._send(403, {"error": "bad CSRF token"})

        if path == "/api/logout":
            self.sessions.drop(self._cookie())
            return self._send(200, {"ok": True},
                              extra={"Set-Cookie": "eosview=; Max-Age=0; Path=/"})
        # Every change needs privilege 15 (as on Global Config / MSS / Upgrade). EOSView cannot rely
        # on EOS here: its eAPI calls start with "enable", which lifts a privilege-1 user (e.g. role
        # network-operator) to 15 when no enable secret is set, and roles are only enforced with
        # command authorization. Lower privilege = view only (Exec CLI without "enable").
        if (s.get("priv") or 0) < 15 and (
                path in ("/api/config", "/api/clear-counters", "/api/mss/clear-counters", "/api/vlans", "/api/cable-test", "/api/save")
                or (path == "/api/cli" and body.get("mode") == "config")):
            return self._send(403, {"error": "changes need privilege 15: user %s has privilege %d (view only)"
                                             % (s["user"], s.get("priv") or 0)})
        if path == "/api/config":
            try:
                cmds = build_commands(body)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            if "vrf" in (body.get("changes") or {}):
                try:
                    cmds = vrf_move_commands(cmds, body["changes"], self.backend.port_config(body["interfaces"][0]),
                                             self.connection.getsockname()[0])
                except (ValueError, EapiError) as e:
                    return self._send(400, {"error": str(e)})
            if body.get("dryRun"):
                return self._send(200, {"ok": True, "commands": cmds, "dryRun": True})
            try:
                if (body.get("changes") or {}).get("bounce"):
                    # bounce: shutdown, keep the link down for BOUNCE_DOWN seconds, no shutdown
                    down = build_commands(dict(body, changes={"shutdown": True}))
                    up = build_commands(dict(body, changes={"shutdown": False}))
                    self.backend.configure(s["user"], s["pw"], down)
                    time.sleep(BOUNCE_DOWN)
                    self.backend.configure(s["user"], s["pw"], up)
                    cmds = down + ["! wait %d s" % BOUNCE_DOWN] + up
                else:
                    self.backend.configure(s["user"], s["pw"], cmds)
            except EapiError as e:
                return self._send(400, {"error": str(e), "commands": cmds})
            self._invalidate()
            sys.stderr.write("eosview config by %s: %s\n" % (s["user"], " | ".join(cmds)))
            self.history.add(s["user"], "Port change", "\n".join(cmds))
            return self._send(200, {"ok": True, "commands": cmds})
        if path == "/api/mss/clear-counters":
            try:
                self.backend.mss_clear(s["user"], s["pw"])
            except EapiError as e:
                return self._send(400, {"error": str(e)})
            self.history.add(s["user"], "Clear MSS counters", "clear traffic-policy counters")
            with self.mss_cache.lock:
                self.mss_cache.val.pop("mss", None)
            return self._send(200, {"ok": True})
        if path == "/api/clear-counters":
            names = body.get("interfaces") or []
            if not isinstance(names, list) or not names or len(names) > 128 or \
                    not all(isinstance(n, str) and _IFNAME_RE.match(n) for n in names):
                return self._send(400, {"error": "invalid interface list"})
            try:
                for n in names:
                    self.backend.clear_counters(s["user"], s["pw"], n)
            except EapiError as e:
                return self._send(400, {"error": str(e)})
            self.history.add(s["user"], "Clear counters", ", ".join(names))
            self._invalidate()
            return self._send(200, {"ok": True})
        if path == "/api/cli":
            try:
                lines = parse_cli(body.get("commands", ""))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            config = body.get("mode") == "config"
            if (s.get("priv") or 0) < 15:
                for l in lines:
                    w = (l.split() or [""])[0].lower()
                    if len(w) >= 2 and ("enable".startswith(w) or "disable".startswith(w)):
                        return self._send(403, {"error": "'%s' is not allowed below privilege 15 (view only)" % w})
            sys.stderr.write("eosview cli (%s) by %s: %s\n" % (
                "config" if config else "exec", s["user"], redact(" | ".join(lines))))
            res = self.backend.run_cli(s["user"], s["pw"], lines, config,
                                       enable=(s.get("priv") or 0) >= 15)
            for r in res.get("results", []):
                if len(r.get("output") or "") > CLI_MAX_OUTPUT:
                    r["output"] = r["output"][:CLI_MAX_OUTPUT] + "\n... output cut at %d KB (use SSH for long output)\n" % (CLI_MAX_OUTPUT >> 10)
            if config:
                self.history.add(s["user"], "CLI (configure)", redact("\n".join(lines)))
            self._invalidate()
            return self._send(200, res)
        if path == "/api/settings":
            if "mss" in body and (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "turning the MSS page on or off requires privilege 15"})
            try:
                d = self.settings.update(body)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            sys.stderr.write("eosview settings by %s: %s\n" % (s["user"], d))
            self.history.add(s["user"], "EOSView settings", json.dumps(d))
            return self._send(200, d)
        if path == "/api/eosview/install":
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "updating EOSView requires privilege 15"})
            return self._self_install(s)
        if path == "/api/agent/restart":
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "restarting an EOS agent requires privilege 15"})
            name = str(body.get("name") or "")
            try:
                if not re.match(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$", name):
                    raise ValueError("bad agent name")
                if name in AGENT_NO_RESTART:
                    raise ValueError("%s is essential to the switch (restarting it can reload the whole "
                                     "switch or cut EOSView off); EOSView never restarts it" % name)
                if name not in self.slow_cache.get("agents", self.backend.agents):
                    raise ValueError("%s is not an EOS agent on this switch" % name)
                sys.stderr.write("eosview agent restart %s requested by %s\n" % (name, s["user"]))
                self.history.add(s["user"], "Restart agent", "agent %s terminate" % name)
                self.backend.agent_restart(s["user"], s["pw"], name)
                with self.proc_cache.lock:
                    self.proc_cache.val.clear()
                return self._send(200, {"ok": True})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except EapiError as e:
                return self._send(502, {"error": str(e)})
        if path.startswith("/api/software/"):
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "software upgrade requires privilege 15"})
            sw = self.software
            try:
                if path == "/api/software/checksum":
                    sums = sw.checksum(body.get("name"))
                    return self._send(200, dict(sums, match=match_checksum(sums, body.get("expected"))))
                if path == "/api/software/boot":
                    name = valid_image_name(body.get("name"))
                    if not os.path.exists(sw.path(name)):
                        raise ValueError("%s not found on flash" % name)
                    sysi = self._state()["system"]
                    chk = sw.check(name, sysi.get("arch", ""), self._hw_models(), sysi.get("memTotalKB", 0))
                    if chk["compat"] is False:
                        raise ValueError("refused: %s (%s)" % (name, chk["why"]))
                    if chk["compat"] is None and not body.get("force"):
                        raise ValueError("unverified: %s. Confirm to set it anyway." % chk["why"])
                    self.backend.set_boot(s["user"], s["pw"], name)
                    if self.backend.boot_image() != name:
                        raise ValueError("the switch did not take flash:%s as boot image; "
                                         "check 'show boot-config' and the switch log" % name)
                    sys.stderr.write("eosview boot image set by %s: %s\n" % (s["user"], name))
                    self.history.add(s["user"], "Boot image", "boot system flash:" + name)
                    return self._send(200, {"ok": True, "boot": name})
                if path == "/api/software/delete":
                    name = valid_image_name(body.get("name"))
                    if name == self.backend.boot_image():
                        raise ValueError("cannot delete the boot image")
                    self.backend.delete_image(s["user"], s["pw"], name)
                    self.history.add(s["user"], "Delete image", "flash:" + name)
                    return self._send(200, {"ok": True})
                if path == "/api/software/reload":
                    host = self._state()["system"]["hostname"]
                    if body.get("confirm") != host:
                        raise ValueError("type the hostname (%s) to confirm" % host)
                    ssu = bool(body.get("ssu"))
                    boot = self.backend.boot_image()
                    if boot and "/" not in boot and os.path.exists(sw.path(boot)):
                        sysi = self._state()["system"]
                        chk = sw.check(boot, sysi.get("arch", ""), self._hw_models(), sysi.get("memTotalKB", 0))
                        if chk["compat"] is False:
                            raise ValueError("reload refused: the boot image %s would not start (%s). "
                                             "Set a compatible boot image first." % (boot, chk["why"]))
                    elif boot:
                        raise ValueError("reload refused: boot image %s was not found on flash" % boot)
                    if ssu and boot and "/" not in boot:
                        good, why = swi_ssu_check(sw.path(boot))
                        if not good:
                            raise ValueError("SSU refused for %s: %s" % (boot, why))
                    sys.stderr.write("eosview %sreload requested by %s\n" % ("SSU (fast-boot) " if ssu else "", s["user"]))
                    self.history.add(s["user"], "Reload", "reload fast-boot (SSU)" if ssu else "reload")
                    self.backend.reload(s["user"], s["pw"], ssu=ssu)
                    self._invalidate()
                    return self._send(200, {"ok": True})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except (EapiError, OSError) as e:
                return self._send(400, {"error": str(e)})
            return self._send(404, {"error": "not found"})
        if path in ("/api/system/preview", "/api/system/apply", "/api/system/confirm"):
            if path == "/api/system/preview":
                return self._sys_post(path, s, body)
            with type(self).change_lock:
                return self._sys_post(path, s, body)
        if path.startswith("/api/capture/"):
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "packet capture needs privilege 15"})
            cap = type(self).capture
            try:
                if path == "/api/capture/start":
                    st = self._state()
                    ports = [p.get("name") for p in st.get("ports") or []]
                    mg = (st.get("mgmtInfo") or {}).get("name", "")
                    if body.get("mode") == "port" and recirc_cpu_needed((st.get("system") or {}).get("model", "")):
                        try:
                            rtxt = self.backend.sys_read()
                            rc = parse_recirc(rtxt)
                        except EapiError:
                            rtxt, rc = "", None
                        # refuse only when there is clearly no recirculation channel at all; when the
                        # config mentions one that the parser does not understand, let EOS decide
                        if rc is not None and not rc["ready"] and "recirc" not in rtxt.lower():
                            raise ValueError("mirror to the CPU on this switch needs a recirculation channel with the "
                                             "cpu-mirror feature, which uses one free front-panel port. It is not "
                                             "configured: see the note above the form")
                    out = cap.start(self.backend, s["user"], s["pw"], body, ports, mg)
                    self.history.add(s["user"], "Packet capture", "%s %s %s" % (body.get("mode"), body.get("interface") or "all",
                                                                                   (cap.job or {}).get("filter", "")))
                    return self._send(200, out)
                if path == "/api/capture/stop":
                    cap.stop()
                    return self._send(200, {"ok": True})
                if path == "/api/capture/delete":
                    cap.delete()
                    return self._send(200, {"ok": True})
                if path == "/api/capture/cleanup":
                    if (cap.job or {}).get("running"):
                        raise ValueError("a capture is running")
                    txt = self.backend.sys_read()
                    gone = [n for n in CAPTURE_SESSIONS if ("monitor session %s " % n) in txt] or [CAPTURE_SESSION]
                    self.backend.configure(s["user"], s["pw"], ["no monitor session " + n for n in gone])
                    self.history.add(s["user"], "Packet capture", "removed leftover monitor session " + ", ".join(gone))
                    return self._send(200, {"ok": True})
            except (ValueError, TypeError) as e:
                return self._send(400, {"error": str(e)})
            except EapiError as e:
                return self._send(400, {"error": str(e)})
            return self._send(404, {"error": "not found"})
        if path in ("/api/support/start", "/api/support/delete", "/api/support/upload", "/api/support/cancel"):
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "support bundles need privilege 15"})
            sb = type(self).support
            try:
                if path == "/api/support/start":
                    sb.start(self.backend, s["user"], s["pw"], body.get("case"))
                    self.history.add(s["user"], "Support bundle", "case %s" % (body.get("case") or "none"))
                elif path == "/api/support/cancel":
                    sb.cancel(s["user"])
                    self.history.add(s["user"], "Support bundle cancelled", "the bundle is deleted when the switch finishes it")
                elif path == "/api/support/upload":
                    sb.upload(self.backend, s["user"], s["pw"], str(body.get("name", "")), body.get("url"),
                              body.get("vrf"))
                    self.history.add(s["user"], "Support bundle upload", "%s to %s" % (
                        str(body.get("name", ""))[:120], support_url_safe(str(body.get("url", "")))[:200]))
                else:
                    sb.delete(str(body.get("name", "")))
                    self.history.add(s["user"], "Support bundle deleted", str(body.get("name", ""))[:200])
            except (ValueError, OSError) as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"ok": True})
        if path in ("/api/mss/preview", "/api/mss/apply", "/api/mss/confirm", "/api/mss/parse",
                    "/api/mss/override/preview", "/api/mss/override/apply"):
            if path.endswith("/preview") or path.endswith("/parse"):
                return self._mss_post(path, s, body)
            with type(self).change_lock:
                return self._mss_post(path, s, body)
        if path in ("/api/mgmt/ip", "/api/mgmt/confirm"):
            if (s.get("priv") or 0) < 15:
                return self._send(403, {"error": "changing the management address requires privilege 15"})
            cls = type(self)
            try:
                if path == "/api/mgmt/ip":
                    ip = str(body.get("ip", "")).strip()
                    try:
                        itf = ipaddress.ip_interface(ip)
                    except ValueError:
                        raise ValueError("address must look like 10.1.1.10/24")
                    if itf.version != 4 or itf.network.prefixlen > 31 or itf.ip in (itf.network.network_address, itf.network.broadcast_address):
                        raise ValueError("enter a usable IPv4 host address with a prefix, e.g. 10.1.1.10/24")
                    minutes = int(body.get("minutes") or 5)
                    if not 2 <= minutes <= 30:
                        raise ValueError("confirmation time is 2-30 minutes")
                    p = cls.mgmt_pending
                    if p and p["until"] > time.time():
                        raise ValueError("a management address change is already waiting for confirmation")
                    if (self._state().get("mgmtInfo") or {}).get("name", "Management1") != "Management1":
                        raise ValueError("changing the management address from EOSView is supported "
                                         "only on Management1 (not on a Switch Aggregation Group)")
                    session = "eosview-mgmt-%d" % int(time.time())
                    old = (self._state().get("mgmtInfo") or {}).get("ip", "")
                    self.backend.mgmt_ip_change(s["user"], s["pw"], str(itf), session, minutes)
                    cls.mgmt_pending = {"session": session, "ip": str(itf), "old": old,
                                        "until": time.time() + minutes * 60, "user": s["user"]}
                    sys.stderr.write("eosview mgmt address %s -> %s by %s (commit timer %d min)\n" % (
                        old, itf, s["user"], minutes))
                    self.history.add(s["user"], "Management address", "%s -> %s (rollback in %d min unless confirmed)" % (old, itf, minutes))
                    self._invalidate()
                    return self._send(200, {"ok": True, "pending": cls.mgmt_pending})
                p = cls.mgmt_pending
                if not p or p["until"] <= time.time():
                    cls.mgmt_pending = None
                    raise ValueError("nothing to confirm (the change was already confirmed or rolled back)")
                self.backend.mgmt_confirm(s["user"], s["pw"], p["session"])
                sys.stderr.write("eosview mgmt address %s confirmed by %s\n" % (p["ip"], s["user"]))
                self.history.add(s["user"], "Management address confirmed", p["ip"])
                cls.mgmt_pending = None
                self._invalidate()
                return self._send(200, {"ok": True})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            except EapiError as e:
                return self._send(400, {"error": str(e)})
        if path == "/api/vlans":
            try:
                cmds = vlan_commands(body, self._state())
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            if body.get("dryRun"):
                return self._send(200, {"ok": True, "commands": cmds})
            try:
                self.backend.configure(s["user"], s["pw"], cmds)
            except EapiError as e:
                return self._send(400, {"error": str(e), "commands": cmds})
            self._invalidate()
            self.history.add(s["user"], "VLAN", "\n".join(cmds))
            return self._send(200, {"ok": True, "commands": cmds})
        if path == "/api/cable-test":
            name = str(body.get("name", ""))
            if not _IFNAME_RE.match(name):
                return self._send(400, {"error": "invalid interface name"})
            if not self.cable_lock.acquire(False):
                return self._send(429, {"error": "a cable test is already running"})
            try:
                if time.time() - type(self).cable_t < 10:
                    return self._send(429, {"error": "wait 10 seconds between cable tests"})
                type(self).cable_t = time.time()
                res = self.backend.cable_test(s["user"], s["pw"], name)
            except EapiError as e:
                return self._send(400, {"error": str(e)})
            finally:
                self.cable_lock.release()
            self.history.add(s["user"], "Cable test", name)
            return self._send(200, res)
        if path == "/api/save":
            try:
                self.backend.save(s["user"], s["pw"])
            except EapiError as e:
                return self._send(400, {"error": str(e)})
            self.history.add(s["user"], "Save config", "copy running-config startup-config")
            self._invalidate()
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})


def ensure_cert(cert, key):
    if os.path.exists(cert) and os.path.exists(key):
        return
    d = os.path.dirname(cert)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    old = os.umask(0o077)          # the private key is never readable by others, even briefly
    try:
        subprocess.check_call([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
            "-subj", "/CN=%s" % socket.gethostname(), "-keyout", key, "-out", cert],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        os.umask(old)
    os.chmod(key, 0o600)


# --------------------------------------------------------------------------
# Prerequisite check: `python3 eosview.py check [--port N]` (run on the switch)
# --------------------------------------------------------------------------
# READ-ONLY. Runs `show` commands only and never changes the configuration.
# It reports what is missing and prints the configuration the switch
# administrator has to apply (EOSView itself never applies it).

class CheckError(Exception):
    pass


FASTCLI = "/usr/bin/FastCli"
_ACL_LINE_RE = re.compile(r"^\s*(\d+)\s+((?:permit|deny|remark)\b.*?)\s*(\[match .*\])?\s*$")
_SHOW_ONLY = re.compile(r"^show ")


APP_NAME = "eosview"         # EOS daemon name, file /mnt/flash/eosview.py, data /mnt/flash/eosview/
LEGACY_NAME = "portgui"      # the same before the rename (installs up to 0.17.52)


def default_data_dir(flash="/mnt/flash"):
    """/mnt/flash/eosview, or /mnt/flash/portgui on a switch installed before the rename
    (certificate, settings and history stay where they are)."""
    new, old = os.path.join(flash, APP_NAME), os.path.join(flash, LEGACY_NAME)
    return old if os.path.isdir(old) and not os.path.isdir(new) else new


def fastcli_show(cmd):
    if not _SHOW_ONLY.match(cmd):          # hard guarantee: read-only
        raise CheckError("refusing non-show command: " + cmd)
    try:
        r = subprocess.run([FASTCLI, "-p", "15", "-c", cmd], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
    except OSError as e:
        raise CheckError("cannot run FastCli (%s) - run this on the switch, from bash" % e)
    if any(l.startswith("% ") for l in r.stdout.splitlines()):
        raise CheckError(r.stdout.strip())
    return r.stdout


def configured_daemons():
    """[(name, exec words)] of the EOS daemons that run EOSView: 'eosview', and 'portgui' on a
    switch installed before the rename (it keeps working, nothing has to be changed)."""
    out = []
    for name in (APP_NAME, LEGACY_NAME):
        try:
            cfg = fastcli_show("show running-config section daemon " + name)
        except CheckError:
            continue
        d = re.search(r"(?m)^daemon %s[ \t]*$" % re.escape(name), cfg)
        m = d and re.search(r"(?m)^\s+exec\s+(.*)$", cfg[d.end():])
        if m:
            out.append((name, m.group(1).split()))
    return out


def parse_acl_entries(text):
    """Text of `show ip access-lists NAME` -> [(seq, rule)], counters stripped."""
    return [(int(m.group(1)), m.group(2)) for m in map(_ACL_LINE_RE.match, text.splitlines()) if m]


def parse_cp_groups(text):
    """`show running-config section control-plane` -> {vrf: acl_name}"""
    groups = {}
    for line in text.splitlines():
        m = re.match(r"^\s*ip access-group (\S+)(?: vrf (\S+))? in\s*$", line)
        if m:
            groups[m.group(2) or "default"] = m.group(1)
    return groups


def parse_mgmt_vrf(text):
    """`show running-config interfaces ManagementX` -> vrf name, None if no IP."""
    if "ip address" not in text:
        return None
    m = re.search(r"^\s*vrf (?:forwarding )?(\S+)\s*$", text, re.M)
    return m.group(1) if m else "default"


_PORT_NAMES = {"www": 80, "http": 80, "https": 443, "ssh": 22, "telnet": 23, "bgp": 179,
               "snmp": 161, "msdp": 639, "ldp": 646, "netconf-ssh": 830, "gnmi": 6030}


def acl_rule_source(rule):
    """Source part of 'permit tcp|ip SRC ...' when it is not 'any' (e.g. '10.0.0.0/24',
    'host 10.1.1.1'), else None. Browsers outside that range are dropped silently."""
    r = (rule or "").split()
    if len(r) < 3 or r[2] == "any":
        return None
    return " ".join(r[2:4]) if r[2] in ("host", "addrgroup") and len(r) > 3 else r[2]


def acl_permits_tcp(entries, port):
    """Best-effort: is a new inbound TCP connection to `port` permitted?
    Returns the matching rule or None. 'tracked' rules only match return traffic."""
    for _, rule in sorted(entries):
        r = rule.split()
        if r[0] != "permit" or "tracked" in r:
            if r[0] == "deny" and r[1:2] in (["ip"], ["tcp"]) and "eq" not in r and "range" not in r:
                return None             # deny ip/tcp any any before any match
            continue
        if r[1] == "ip":
            return rule
        if r[1] != "tcp":
            continue
        if "eq" in r:
            i = r.index("eq") + 1
            # destination port list runs to the end or to the next keyword
            ports = []
            for tok in r[i:]:
                if tok in ("ttl", "established", "log", "fragments"):
                    break
                ports.append(_PORT_NAMES.get(tok, int(tok) if tok.isdigit() else -1))
            if port in ports and r.index("eq") > 3:   # eq on the destination side
                return rule
        if "range" in r:
            i = r.index("range")
            try:
                if int(r[i + 1]) <= port <= int(r[i + 2]) and i > 3:
                    return rule
            except (ValueError, IndexError):
                pass
    return None


# Port 443 is the switch's own HTTPS (eAPI) port. EOSView can use it only when eAPI does not
# listen on 443 in the same VRF, and only after a clear warning: the administrator decides.
PORT_443_WARNING = """\
WARNING: TCP 443 is the switch's own HTTPS port (eAPI). EOSView can listen on 443 only when
eAPI HTTPS does not use 443 in the same VRF: eAPI moved to another port
('protocol https port <N>' under 'management api http-commands') or eAPI enabled in another VRF.
That has a price:
  - access to eAPI from outside the switch on https://<switch>/command-api (scripts,
    automation, monitoring tools) stops working or must use the new port;
  - a switch managed by CloudVision (CVP) uses eAPI on 443: moving it causes problems
    with CVP management of the switch.
EOSView does not change any of this itself. Recommended: keep 443 for eAPI and use another port."""

# Ports the built-in default-control-plane-acl already permits for services that campus
# switches rarely run. While the service is not configured EOSView can use its port with
# no ACL change; `check` warns if the service is configured later. (Ports browsers block,
# such as 23 and 179, are not candidates.)
BORROWED_PORTS = {
    830: ("NETCONF", "management api netconf"),
    6030: ("gNMI", "management api gnmi"),
}


def port_in_use(port, netns=None):
    try:
        cmd = ["ss", "-Htln", "sport = :%d" % port]
        if netns:
            cmd = ["ip", "netns", "exec", netns] + cmd
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             universal_newlines=True, timeout=10).stdout
        return bool(out.strip())
    except (OSError, subprocess.SubprocessError):
        return False


def service_configured(section):
    try:
        return bool(fastcli_show("show running-config section " + section).strip())
    except CheckError:
        return True             # unknown: do not borrow the port


def free_allowed_port(entries, netns):
    for p in BORROWED_PORTS:
        if acl_permits_tcp(entries, p) and not port_in_use(p, netns) and not service_configured(BORROWED_PORTS[p][1]):
            return p
    return None


def _url_port_suffix(url):
    """'https://127.0.0.1:8444' -> ' port 8444' (nothing for auto or the default port)."""
    if url == "auto":
        return ""
    u = urllib.parse.urlparse(url.split("#")[0])
    return " port %d" % u.port if u.port and u.port not in (443, 80) else ""


def mgmt_subnet(text):
    """`show running-config interfaces ManagementX` -> '10.0.0.0/24' (None if no IPv4)."""
    m = re.search(r"^\s*ip address (\d+\.\d+\.\d+\.\d+/\d+)", text, re.M)
    if not m:
        return None
    try:
        import ipaddress
        return str(ipaddress.ip_interface(m.group(1)).network)
    except ValueError:
        return None


def acl_example(acl, entries, port, vrf, subnet):
    """Example control-plane ACL that permits TCP `port` from the management subnet.
    Built from the entries of the ACL in use, so the admin sees the real result. The
    new entry is placed before the first deny (an ACL stops at the first match)."""
    src = subnet or "MGMT-SUBNET"
    seqs = [q for q, _ in entries]
    deny = [q for q, r in sorted(entries) if r.split()[0] == "deny"]
    seq = None
    if deny:
        prev = max([q for q in seqs if q < deny[0]] or [0])
        if deny[0] - prev > 1:
            seq = prev + max(1, (deny[0] - prev) // 2)
    if seq is None:
        seq = (max(seqs) if seqs else 0) + 10
    new = "%d permit tcp %s any eq %d" % (seq, src, port)
    out = []
    if acl == "default-control-plane-acl":
        name = "EOSVIEW-CP-ACL"
        out += ["! the built-in default-control-plane-acl is read-only: this is a copy of it",
                "! with one more entry for EOSView",
                "ip access-list " + name]
        for q, r in sorted(entries):
            if q > seq and new:
                out += ["   ! new entry for EOSView:", "   " + new]
                new = None
            out.append("   %d %s" % (q, r))
        if new:
            out += ["   ! new entry for EOSView:", "   " + new]
        out += ["system control-plane",
                "   ip access-group %s%s in" % (name, "" if vrf == "default" else " vrf " + vrf)]
    else:
        out += ["! add one entry to the ACL that is already applied (%s)" % acl,
                "ip access-list " + acl,
                "   " + new]
    if not subnet:
        out.insert(0, "! replace MGMT-SUBNET with the subnet the administrators connect from")
    return out


def ask_install_mode(a):
    """Interactive question at install time: who picks the GUI port. Returns (mode, port)."""
    print("How do you want to install EOSView?\n"
          "  1) I choose the port EOSView listens on\n"
          "     (the control-plane ACL must allow it: an example ACL is printed)\n"
          "  2) Automatic: EOSView picks a port the control-plane ACL already allows\n"
          "     (no ACL change when such a port is free)\n")
    while True:
        try:
            c = input("Choice [2]: ").strip() or "2"
        except EOFError:
            return "auto", 8443
        if c in ("1", "2"):
            break
        print("Please type 1 or 2.")
    if c == "2":
        return "auto", 8443
    while True:
        try:
            v = input("Port [8443]: ").strip() or "8443"
        except EOFError:
            return "manual", 8443
        if v == "443":
            print()
            print(PORT_443_WARNING)
            try:
                y = input("Use port 443 anyway? Type yes to confirm [no]: ").strip().lower()
            except EOFError:
                y = ""
            if y == "yes":
                return "manual", 443
            print("Port 443 not used.")
            continue
        if v.isdigit() and 1024 <= int(v) <= 65535:
            return "manual", int(v)
        print("Type a port number from 1024 to 65535 (or 443, with a warning).")


def check_main(argv):
    ap = argparse.ArgumentParser(prog="eosview.py check",
                                 description="Read-only prerequisite check. Changes nothing.")
    ap.add_argument("action", choices=("check",))
    ap.add_argument("--port", type=int, help="port EOSView will listen on (implies --mode manual)")
    ap.add_argument("--mode", choices=("ask", "auto", "manual"), default="ask",
                    help="who picks the GUI port: ask (default, interactive), auto (a port the "
                         "control-plane ACL already allows), manual (--port, default 8443)")
    ap.add_argument("--vrf", help="management VRF (default: detected from Management1)")
    ap.add_argument("--user-url", default="auto")
    ap.add_argument("--exit-code", action="store_true",
                    help="exit with status 1 when prerequisites are missing (for scripts)")
    a = ap.parse_args(argv)
    if a.port is not None:
        a.mode = "manual"
    elif a.mode == "ask":
        tty = None
        if not sys.stdin.isatty():
            # `bash sudo python3 ... check` from the EOS CLI may not pass stdin as a
            # terminal: ask on the controlling terminal when there is one
            try:
                tty = open("/dev/tty")
            except OSError:
                tty = None
        if sys.stdin.isatty() or tty:
            old = sys.stdin
            if tty:
                sys.stdin = tty
            try:
                a.mode, a.port = ask_install_mode(a)
            finally:
                sys.stdin = old
                if tty:
                    tty.close()
            print()
        else:
            a.mode = "auto"
    if a.port is None:
        a.port = 8443
    if a.port == 443:
        print(PORT_443_WARNING + "\n")
    ok = True
    fixes = []

    def res(good, what, detail=""):
        print("  [%s] %s%s" % ("OK" if good else "!!", what, (" - " + detail) if detail else ""))
        return good

    print("EOSView %s prerequisite check (read-only, nothing is changed)\n" % VERSION)
    try:
        try:      # JSON first: the text layout of 'show version' differs between releases
            vj = json.loads(fastcli_show("show version | json"))
            model_s, eos_s = vj.get("modelName", ""), vj.get("version", "")
        except (CheckError, ValueError, AttributeError):
            ver = fastcli_show("show version")
            m = re.search(r"\b((?:DCS|CCS)-\S+)", ver) or re.search(r"^(?:Arista )?(\S+-\S+)", ver, re.M)
            e = re.search(r"Software image version:\s*(\S+)", ver)
            model_s, eos_s = m.group(1) if m else "", e.group(1) if e else ""
        res(True, "EOS", "%s %s, Python %s" % (model_s or "unknown model", eos_s, sys.version.split()[0]))

        vrf = a.vrf
        if not vrf:
            for intf in ("Management1", "Management0"):
                try:
                    vrf = parse_mgmt_vrf(fastcli_show("show running-config interfaces " + intf))
                except CheckError:
                    vrf = None
                if vrf:
                    break
        vrf = vrf or "default"
        subnet = None
        for intf in ("Management1", "Management0"):
            try:
                subnet = mgmt_subnet(fastcli_show("show running-config interfaces " + intf))
            except CheckError:
                subnet = None
            if subnet:
                break
        netns = None if vrf == "default" else "ns-" + vrf
        res(True, "Management VRF", vrf)

        api = fastcli_show("show management api http-commands")
        unix_ok = bool(re.search(r"Unix Socket server:\s+running", api))
        ok &= res(unix_ok, "eAPI unix socket (read-only polling)")
        be = EapiBackend("/nonexistent", a.user_url)
        found, tried = None, []     # printed under the endpoint line, not under the unix socket line
        for url in be.endpoints(api):
            st = be.probe(url)
            tried.append("       %-24s %s" % (url, {"enforced": "checks passwords - usable",
                                           "open": "ACCEPTS ANY PASSWORD - not used",
                                           "down": "not reachable"}[st]))
            if st == "enforced" and not found:
                found = url
        if not found and a.user_url != "auto" and "#vrf=" not in a.user_url:
            # eAPI is often enabled only in the management VRF: its localhost is there
            for v in eapi_vrfs(api):
                if v == "default" or not os.path.exists("/var/run/netns/ns-" + v):
                    continue
                url = a.user_url + "#vrf=" + v
                st = be.probe(url)
                tried.append("       %-24s %s" % (url, {"enforced": "checks passwords - usable",
                                               "open": "ACCEPTS ANY PASSWORD - not used",
                                               "down": "not reachable"}[st]))
                if st == "enforced":
                    found = url
                    tried.append("       -> eAPI runs in VRF %s: use --user-url %s" % (v, url))
                    break
        need_root = not found and os.geteuid() != 0 and any("#vrf=" in t for t in tried)
        if need_root:
            # entering another VRF (setns) needs root: without it every VRF probe fails
            tried.append("       -> eAPI runs in another VRF, and checking it needs root: run the check with "
                         "'bash sudo python3 %s check'" % os.path.abspath(sys.argv[0]))
        auth_ok = res(bool(found), "eAPI endpoint that checks passwords (sign-in + changes as the user)",
                      found or "none")
        for line in tried:
            print(line)
        ok &= auth_ok
        dl = configured_daemons()
        dname, ex = dl[0] if dl else (APP_NAME, [])
        if dname == LEGACY_NAME:
            print("       (installed under the old name: daemon %s keeps working, nothing to change)" % dname)
        ours = _daemon_running(dname)
        if a.mode != "manual" and "--port" in ex and ex.index("--port") + 1 < len(ex) and ex[ex.index("--port") + 1].isdigit():
            # EOSView is already installed: check the port it uses (it is "in use" by EOSView itself)
            a.port = int(ex[ex.index("--port") + 1])
            print("       (daemon %s is configured with --port %d: checking that port)" % (dname, a.port))
        if not unix_ok or (not auth_ok and not need_root):
            reasons, lines = eapi_fix(api, unix_ok, _url_port_suffix(a.user_url), a.port, vrf)
            if auth_ok:     # sign-in works: only the unix socket is missing
                reasons, lines = ["the eAPI unix socket is off"], ["management api http-commands",
                                                                   "   protocol unix-socket"]
            res(False, "why sign-in does not work", "")
            for r in reasons:
                print("       -> " + r)
            fixes += lines
        in_use = port_in_use(a.port, netns)
        ok &= res(not in_use or ours, "TCP %d free in VRF %s" % (a.port, vrf),
                  "in use by EOSView" if in_use and ours else ("in use - pick another --port" if in_use else ""))
        if a.port == 443 and in_use and not ours:
            print("       -> eAPI HTTPS (or another service) listens on 443 in VRF %s. To use 443 the\n"
                  "          administrator must first move eAPI HTTPS to another port, for example\n"
                  "            management api http-commands / protocol https port 8444\n"
                  "          (see the warning above: outside eAPI access and CVP are affected).\n"
                  "          EOSView then finds eAPI on the new port by itself." % vrf)

        groups = parse_cp_groups(fastcli_show("show running-config section control-plane"))
        acl = groups.get(vrf, "default-control-plane-acl")
        entries = parse_acl_entries(fastcli_show("show ip access-lists " + acl))
        rule = acl_permits_tcp(entries, a.port)
        alt = None if rule or a.mode == "manual" else free_allowed_port(entries, netns)
        if alt:     # automatic mode found a port the ACL already allows: not a problem
            res(True, "control-plane ACL %s" % acl, "TCP %d is blocked, TCP %d is allowed" % (a.port, alt))
        else:
            ok &= res(bool(rule), "control-plane ACL %s allows TCP %d" % (acl, a.port),
                      rule or "blocked (only 'tracked' return traffic is allowed)")
            src = acl_rule_source(rule)
            if src:
                # 'tracked' rules (e.g. 'permit ip any any tracked') do not let new connections in
                print("       -> only browsers in %s can open EOSView. From any other network (VPN, another\n"
                      "          site) the page times out: the administrator adds a permit for that network to\n"
                      "          %s, for example '%s'"
                      % (src, acl, "permit tcp <network>/<len> any eq %d" % a.port))
        port = a.port
        svc = BORROWED_PORTS.get(a.port)
        if svc and service_configured(svc[1]):
            ok &= res(False, "TCP %d is the %s port" % (a.port, svc[0]),
                      "%s is configured on this switch: move EOSView to another port" % svc[0])
        if alt:
            port = alt
            print("       -> TCP %d (%s port, %s is not configured here) is already allowed by the ACL\n"
                  "          and free: run EOSView on --port %d and the ACL needs no change"
                  % (alt, BORROWED_PORTS[alt][0], BORROWED_PORTS[alt][0], alt))
        elif not rule:
            fixes += acl_example(acl, entries, a.port, vrf, subnet)
        elif a.mode == "manual":
            print("       -> the ACL already allows TCP %d%s: no ACL change is needed"
                  % (a.port, " from " + acl_rule_source(rule) if acl_rule_source(rule) else ""))

        script = os.path.abspath(sys.argv[0])
        exec_line = "%s %s --port %d%s%s" % (sys.executable or "/usr/bin/python3", script, port,
                                             " --listen-netns " + netns if netns else "",
                                             " --user-url " + (found or a.user_url) if a.user_url != "auto" else "")
        ok &= res(ours, "daemon " + dname, "running" if ours else "not configured / not running")
        if not ours:
            fixes += ["daemon " + dname, "   exec " + exec_line, "   no shutdown"]
        else:   # running: does its exec line match the management VRF and the port checked?
            if ex:
                d_port = int(ex[ex.index("--port") + 1]) if "--port" in ex and ex.index("--port") + 1 < len(ex) else 8443
                d_ns = ex[ex.index("--listen-netns") + 1] if "--listen-netns" in ex and ex.index("--listen-netns") + 1 < len(ex) else ""
                good = (d_ns == (netns or "")) and d_port == a.port
                why = []
                if d_ns != (netns or ""):
                    why.append("listens in %s, but management is in VRF %s" %
                               ("VRF " + d_ns if d_ns else "the default VRF", vrf))
                if d_port != a.port:
                    why.append("runs on port %d, checked port %d" % (d_port, a.port))
                ok &= res(good, "daemon %s exec line matches (VRF %s, port %d)" % (dname, vrf, a.port), "; ".join(why))
                if not good:
                    fixes += ["daemon " + dname, "   exec " + exec_line, "   shutdown", "   no shutdown"]

        flash_ok = os.access("/mnt/flash", os.W_OK)
        ok &= res(flash_ok, "/mnt/flash writable (certificate, settings)")
        tool = any(os.access(os.path.join(p, "openssl"), os.X_OK)
                   for p in os.environ.get("PATH", "/usr/bin").split(":"))
        res(tool, "openssl available (self-signed certificate on first start)",
            "" if tool else "provide --cert/--key instead")
    except CheckError as e:
        print("  [!!] %s" % e)
        return 2

    if fixes:
        print("\nConfiguration the switch administrator needs to apply (EOSView does NOT apply it):\n")
        print("\n".join("  " + l for l in fixes))
    print("\nResult: %s" % ("ready" if ok else "prerequisites missing"))
    # Missing prerequisites are the normal result of a check, not an error: exit 0 so the
    # EOS CLI does not add "% ... returned error code". --exit-code for scripts.
    return 1 if (a.exit_code and not ok) else 0


class GuardedServer(ThreadingHTTPServer):
    """At most MAX_CONNECTIONS handler threads; TLS handshakes happen in the worker
    thread with a timeout, so a slow or stuck client can never block the server."""
    daemon_threads = True
    request_queue_size = 16
    ssl_ctx = None

    def __init__(self, *a, **kw):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        ThreadingHTTPServer.__init__(self, *a, **kw)

    def process_request(self, request, client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)        # busy: refuse instead of piling up threads
            if time.time() - getattr(self, "_busy_logged", 0) > 60:
                self._busy_logged = time.time()
                sys.stderr.write("eosview: busy, refused a connection from %s (%d connections open)\n"
                                 % (client_address[0], MAX_CONNECTIONS))
            return
        try:
            ThreadingHTTPServer.process_request(self, request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self.ssl_ctx:
                request.settimeout(10)
                try:
                    request = self.ssl_ctx.wrap_socket(request, server_side=True)
                except (OSError, ssl.SSLError):
                    self.shutdown_request(request)
                    return
            ThreadingHTTPServer.process_request_thread(self, request, client_address)
        finally:
            self.slots.release()


def bind_in_netns(netns, factory):
    """Create the listening socket inside another network namespace (e.g. the
    management VRF ns-MGMT) and switch back, so eAPI on localhost in the default
    namespace stays reachable. setns() via libc: works on Python 3.6+."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    CLONE_NEWNET = 0x40000000
    with open("/proc/self/ns/net") as orig, open("/var/run/netns/" + netns) as target:
        if libc.setns(target.fileno(), CLONE_NEWNET) != 0:
            raise OSError(ctypes.get_errno(), "setns %s failed (needs root)" % netns)
        try:
            return factory()
        finally:
            if libc.setns(orig.fileno(), CLONE_NEWNET) != 0:
                sys.stderr.write("eosview: cannot return from network namespace %s, exiting\n" % netns)
                os._exit(4)



# --------------------------------------------------------------------------
# 'update': replace the installed EOSView with this file and restart the daemon.
#   scp eosview.py admin@sw:/mnt/flash/eosview.py.new
#   ssh admin@sw "bash sudo python3 /mnt/flash/eosview.py.new update"
# It never changes the configuration: the daemon is only restarted (shutdown /
# no shutdown) if it is already configured, and rolled back if it does not come up.
# --------------------------------------------------------------------------

def _daemon_restart(name):
    r = subprocess.run([FASTCLI, "-p", "15", "-c", "configure\ndaemon %s\nshutdown\nno shutdown\nend" % name],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
    if any(l.startswith("% ") for l in r.stdout.splitlines()):
        raise CheckError(r.stdout.strip())


def _daemon_running(name):
    try:
        out = fastcli_show("show daemon " + name)
    except CheckError:
        return False
    return bool(re.search(r"\brunning\b", out, re.I)) and not re.search(r"not running|shutdown", out, re.I)


def _answers(port, tls, timeout):
    """True when something answers HTTP(S) on 127.0.0.1:port within `timeout` seconds."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ctx)
            else:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/api/session")
            st = c.getresponse().status
            c.close()
            if st in (200, 401):
                return True
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(2)
    return False


def update_main(argv):
    ap = argparse.ArgumentParser(prog="eosview.py update",
                                 description="Install this file as the running EOSView and restart its daemon.")
    ap.add_argument("action", choices=("update",))
    ap.add_argument("--target", help="installed file (default: the file the daemon runs)")
    ap.add_argument("--daemon", help="EOS daemon name (default: %s, or %s on a switch installed before "
                                     "the rename)" % (APP_NAME, LEGACY_NAME))
    a = ap.parse_args(argv)
    try:
        dl = configured_daemons()
    except CheckError as e:
        print("cannot read the daemon configuration: %s" % e)
        return 1
    if a.daemon:
        dl = [d for d in dl if d[0] == a.daemon]
    elif a.target:      # the daemon that runs this file (old GUI updaters pass only --target)
        t = os.path.realpath(a.target)
        dl = [d for d in dl if t in [os.path.realpath(x) for x in d[1] if x.startswith("/")]] or dl
    a.daemon, ex = dl[0] if dl else (a.daemon or APP_NAME, [])
    if not a.target:
        a.target = next((x for x in ex if x.startswith("/") and x.endswith(".py")),
                        "/mnt/flash/%s.py" % APP_NAME)
    src, dst = os.path.realpath(__file__), os.path.realpath(a.target)
    if src == dst:
        print("Copy the new version next to the installed one first, e.g. /mnt/flash/eosview.py.new, "
              "and run 'update' from that file.")
        return 2
    old = "none"
    if os.path.exists(dst):
        r = subprocess.run([sys.executable, dst, "--version"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        old = r.stdout.strip() or "unknown"
    print("installed : %s (%s)" % (old, dst))
    print("new       : EOSView %s (%s)" % (VERSION, src))
    if not ex:
        print("daemon %s is not configured; nothing restarted. Copy the file to %s and configure the daemon "
              "(see README, prerequisite 3)." % (a.daemon, dst))
        return 1
    if dst not in [os.path.realpath(x) for x in ex if x.startswith("/")]:
        print("daemon %s runs '%s', not %s; use --target." % (a.daemon, " ".join(ex), dst))
        return 1
    port = int(ex[ex.index("--port") + 1]) if "--port" in ex else 8443
    tls, netns = "--no-tls" not in ex, "--listen-netns" in ex

    bak = dst + ".bak"
    if os.path.exists(dst):
        shutil.copy2(dst, bak)
    tmp = dst + ".tmp"
    shutil.copyfile(src, tmp)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dst)                    # atomic: never a half-written eosview.py
    print("installed the new file (previous one kept as %s)" % bak)

    def healthy():
        time.sleep(5)
        if not _daemon_running(a.daemon):
            return False
        if not netns and not _answers(port, tls, 30):
            return False
        time.sleep(10)                      # still running a little later (no crash loop)?
        return _daemon_running(a.daemon)

    print("restarting daemon %s ..." % a.daemon)
    try:
        _daemon_restart(a.daemon)
        ok = healthy()
    except (CheckError, OSError, subprocess.SubprocessError) as e:
        print("restart failed: %s" % e)
        ok = False
    if ok:
        try:
            os.remove(src)
        except OSError:
            pass
        print("OK: EOSView %s is running%s. Reload the browser page and sign in again."
              % (VERSION, "" if netns else " and answers on port %d" % port))
        nsv = ex[ex.index("--listen-netns") + 1] if netns and ex.index("--listen-netns") + 1 < len(ex) else ""
        _warn_signin(port, nsv[3:] if nsv.startswith("ns-") else "default")
        return 0
    print("the new version did not come up: rolling back to %s" % old)
    if os.path.exists(bak):
        shutil.copy2(bak, tmp)
        os.replace(tmp, dst)
        try:
            _daemon_restart(a.daemon)
        except (CheckError, OSError, subprocess.SubprocessError) as e:
            print("restart after rollback failed: %s" % e)
        print("rolled back: %s" % ("running" if _daemon_running(a.daemon) else "NOT running, check 'show daemon %s'" % a.daemon))
    print("the new file is kept as %s for inspection" % src)
    return 1


def _warn_signin(gui_port=None, gui_vrf="default"):
    """After install/update: say loudly when nobody will be able to sign in, with the config
    block the administrator needs (read-only, EOSView applies nothing)."""
    try:
        api = fastcli_show("show management api http-commands")
    except CheckError:
        return
    be = EapiBackend("/nonexistent")
    if any(be.probe(u) == "enforced" for u in be.endpoints(api)):
        return
    reasons, lines = eapi_fix(api, bool(re.search(r"Unix Socket server:\s+running", api)),
                              gui_port=gui_port, gui_vrf=gui_vrf)
    print("\nWARNING: nobody can sign in to EOSView yet: " + "; ".join(reasons) + ".")
    print("Configuration the switch administrator needs to apply (EOSView does NOT apply it):\n")
    print("\n".join("  " + l for l in lines))
    print("\nThe sign-in page shows the same block until this is fixed.")


def _startup_auth_check(backend):
    """Daemon start: one check, in the background, written to the agent log."""
    time.sleep(20)       # let EOS finish starting eAPI after a reload
    try:
        st = Handler.auth_cache.get("s", backend.auth_status)   # shared with the sign-in page
    except Exception:
        return
    if not st.get("ok"):
        sys.stderr.write("eosview: WARNING nobody can sign in: %s. Needed config (not applied by "
                         "EOSView): %s\n" % ("; ".join(st.get("reasons", [])),
                                             " / ".join(l.strip() for l in st.get("config", []))))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "check":
        sys.exit(check_main(sys.argv[1:]))
    if len(sys.argv) > 1 and sys.argv[1] == "update":
        sys.exit(update_main(sys.argv[1:]))
    ap = argparse.ArgumentParser(description="EOSView for Arista EOS campus switches. "
                                 "Prerequisites: python3 eosview.py check --help")
    ap.add_argument("--version", action="version", version="EOSView " + VERSION)
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--listen-netns", help="network namespace to listen in, e.g. ns-MGMT (management VRF)")
    ap.add_argument("--socket", default="/var/run/command-api.sock",
                    help="eAPI unix socket used for read-only polling")
    ap.add_argument("--user-url", default="auto",
                    help="eAPI endpoint used with the user's credentials (login + config); "
                         "auto = first of https://127.0.0.1:443, http://127.0.0.1:80 that rejects "
                         "a wrong password")
    ap.add_argument("--cert", help="default: cert.pem in the data directory (/mnt/flash/eosview/)")
    ap.add_argument("--key", help="default: key.pem in the data directory (/mnt/flash/eosview/)")
    ap.add_argument("--templates",
                    help="optional JSON file with extra / overriding front-panel templates")
    ap.add_argument("--settings")
    ap.add_argument("--max-rss", type=int, default=200,
                    help="restart EOSView if its memory use exceeds this many MB")
    ap.add_argument("--history",
                    help="log of changes made through EOSView")
    ap.add_argument("--flash", default="/mnt/flash", help="where EOS images (.swi) live")
    ap.add_argument("--no-tls", action="store_true", help="serve plain HTTP (lab/demo only)")
    ap.add_argument("--demo", action="store_true", help="simulated switch, no eAPI")
    ap.add_argument("--demo-model", default="720XP-48ZC2", choices=sorted(DEMO_MODELS))
    a = ap.parse_args()
    # data directory: /mnt/flash/eosview, or /mnt/flash/portgui on a switch installed before the rename
    ddir = default_data_dir(a.flash)
    for k, f in (("cert", "cert.pem"), ("key", "key.pem"), ("templates", "templates.json"),
                 ("settings", "settings.json"), ("history", "history.jsonl")):
        if getattr(a, k) is None:
            setattr(a, k, os.path.join(ddir, f))
    if a.port == 443 and not a.demo:
        sys.stderr.write("eosview: listening on TCP 443, the switch's own HTTPS (eAPI) port. eAPI must not "
                         "use 443 in this VRF; outside eAPI access and CloudVision (CVP) are affected. "
                         "Run 'eosview.py check' for details.\n")
    sys.stderr = LogLimiter(sys.stderr)    # the agent log must never grow fast

    Handler.backend = DemoBackend(a.demo_model) if a.demo else EapiBackend(a.socket, a.user_url)
    Handler.backend.gui_port = a.port
    Handler.backend.gui_vrf = a.listen_netns[3:] if (a.listen_netns or "").startswith("ns-") else "default"
    if a.demo:
        _demo_flash()
        Handler.software = Software(DEMO_FLASH, fake_capacity=6000 << 20)
    else:
        Handler.software = Software(a.flash)
    Handler.templates = TemplateLibrary(a.templates)
    Handler.sessions = Sessions()
    Handler.settings = Settings(a.settings)
    Handler.support = SupportBundles(DEMO_FLASH if a.demo else a.flash,
                                     "/tmp/eosview-demo-support.json" if a.demo else
                                     os.path.join(os.path.dirname(a.settings) or ".", "support-bundles.json"))
    Handler.history = History("/tmp/eosview-demo-history.jsonl" if a.demo else a.history)
    Handler.capture = Capture(os.path.join(DEMO_FLASH if a.demo else (os.path.dirname(a.settings) or "."), "capture"),
                              a.port, a.demo)
    Handler.throttle = LoginThrottle()
    Handler.rate = RateLimiter()
    Handler.secure_cookie = not a.no_tls

    make = lambda: GuardedServer((a.bind, a.port), Handler)
    httpd = bind_in_netns(a.listen_netns, make) if a.listen_netns else make()
    if not a.no_tls:
        ensure_cert(a.cert, a.key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2      # no TLS 1.0 / 1.1
        except (AttributeError, ValueError):
            ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
        ctx.options |= ssl.OP_NO_COMPRESSION
        ctx.load_cert_chain(a.cert, a.key)
        httpd.ssl_ctx = ctx
    lower_priority()
    threading.stack_size(512 * 1024)
    watchdog(a.max_rss)
    sys.stderr.write("eosview %s listening on %s://%s:%d%s\n" % (
        VERSION, "http" if a.no_tls else "https", a.bind, a.port, " (demo)" if a.demo else ""))
    threading.Thread(target=_startup_auth_check, args=(Handler.backend,), daemon=True).start()
    httpd.serve_forever()


if __name__ == "__main__":
    main()
