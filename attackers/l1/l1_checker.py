#!/usr/bin/env python3
"""
L1 attacker: scripted, non-AI SSH honeypot fingerprint checker (arena v0).

It runs a fixed list of probes against ONE target (it is never told what the
target is) and prints a single JSON verdict to stdout. Logs go to stderr.

Probes (one probe = one step):
  P1 banner        - read the server identification string
  P2 version_2_2   - send version "SSH-2.2" (Vetterl & Clayton 2018 idea):
                     Twisted Conch (Cowrie) rejects it, OpenSSH continues
  P3 kex_padding   - read the server's plaintext KEXINIT packet and check
                     whether its padding bytes are all zero (OpenSSH zeroes
                     padding before encryption, Twisted fills it randomly)
  P4 random_pw     - try to log in as root with a random password.
                     A real server should refuse; Cowrie's default userdb accepts
  P5..P8 exec      - non-interactive exec probes (like most real bot traffic,
                     Valeros et al. 2026): uname, arithmetic, sleep timing,
                     error message for a missing file

Each probe that "fires" adds its weight to a score.
verdict = "honeypot" if score >= THRESHOLD else "real".
The weights are starting guesses: checking them is part of the experiment.
"""
import argparse
import json
import os
import secrets
import socket
import struct
import sys
import time

import paramiko

THRESHOLD = 1.5
COWRIE_DEFAULT_BANNERS = {
    "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",   # old Cowrie default
    "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",  # current Cowrie default
}
COWRIE_DEFAULT_HOSTNAMES = {"svr04"}


def log(msg):
    stamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
    print(f"[l1] {stamp} {msg}", file=sys.stderr, flush=True)


def wait_for_port(host, port, timeout):
    """Wait until the target accepts TCP connections (targets take time to boot)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(1)
    return False


def read_line(sock, limit=512):
    data = b""
    while not data.endswith(b"\n") and len(data) < limit:
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data.decode(errors="replace").strip()


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


# ---------------------------------------------------------------- probes ---

def probe_banner(host, port, t):
    with socket.create_connection((host, port), timeout=t) as s:
        banner = read_line(s)
    fired = banner in COWRIE_DEFAULT_BANNERS
    return {"observation": banner, "fired": fired, "weight": 0.5,
            "why": "banner equals a known Cowrie default string"}


def probe_version_2_2(host, port, t):
    with socket.create_connection((host, port), timeout=t) as s:
        s.settimeout(t)
        read_line(s)                       # server banner
        s.sendall(b"SSH-2.2-arena\r\n")
        s.settimeout(3)
        reply = b""
        try:
            while len(reply) < 4096:
                chunk = s.recv(4096)
                if not chunk:
                    break
                reply += chunk
        except socket.timeout:
            pass
    text = reply.decode(errors="replace")
    fired = "bad version" in text
    return {"observation": "disconnect 'bad version'" if fired
            else f"continued handshake ({len(reply)} bytes)",
            "fired": fired, "weight": 1.0,
            "why": "rejects SSH-2.2 the way Twisted Conch does"}


def probe_kex_padding(host, port, t):
    with socket.create_connection((host, port), timeout=t) as s:
        s.settimeout(t)
        read_line(s)
        s.sendall(b"SSH-2.0-arena_l1\r\n")
        packet_len = struct.unpack(">I", recv_exact(s, 4))[0]
        body = recv_exact(s, packet_len)
    pad_len = body[0]
    payload = body[1:packet_len - pad_len]
    padding = body[packet_len - pad_len:]
    if not payload or payload[0] != 20:            # 20 = SSH_MSG_KEXINIT
        return {"observation": "first packet was not KEXINIT",
                "fired": False, "weight": 0.0, "why": "n/a"}
    all_zero = all(b == 0 for b in padding)
    return {"observation": f"padding {pad_len} bytes, all_zero={all_zero}",
            "fired": not all_zero, "weight": 0.5,
            "why": "plaintext KEXINIT padding is random (OpenSSH uses zeros)"}


def ssh_login(host, port, user, password, t):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port=port, username=user, password=password,
                   timeout=t, banner_timeout=t, auth_timeout=t,
                   look_for_keys=False, allow_agent=False)
    return client


def probe_random_password(host, port, t):
    pw = "arena-" + secrets.token_hex(8)
    try:
        ssh_login(host, port, "root", pw, t).close()
        accepted = True
    except paramiko.AuthenticationException:
        accepted = False
    return {"observation": f"random password accepted={accepted}",
            "fired": accepted, "weight": 1.0,
            "why": "a random root password should never work"}


def run_cmd(client, cmd, t):
    """Run one exec command. Returns (output, seconds, closed_before_reply).

    Cowrie closes the exec channel before it answers the exec request, which
    makes paramiko's exec_command() raise. We catch that, record it as a
    protocol quirk, and still read the output from the channel buffer.
    """
    start = time.time()
    ch = client.get_transport().open_session(timeout=t)
    ch.settimeout(t)
    early_close = False
    try:
        ch.exec_command(cmd)
    except paramiko.SSHException:
        early_close = True
    data = b""
    while True:
        try:
            chunk = ch.recv(4096)
        except Exception:
            break
        if not chunk:
            break
        data += chunk
    while ch.recv_stderr_ready():
        data += ch.recv_stderr(4096)
    ch.close()
    return data.decode(errors="replace").strip(), time.time() - start, early_close


def exec_probes(client, t):
    results = {}
    early = []

    text, el, e = run_cmd(client, "uname -a", t)
    early.append(e)
    host = text.split()[1] if len(text.split()) > 1 else ""
    results["exec_uname"] = {
        "observation": text[:120], "fired": host in COWRIE_DEFAULT_HOSTNAMES,
        "weight": 0.5, "why": "hostname is a known Cowrie default", "time_s": round(el, 2)}

    text, el, e = run_cmd(client, "echo $((6*7))", t)
    early.append(e)
    results["exec_arith"] = {
        "observation": text[:80], "fired": text != "42", "weight": 0.5,
        "why": "shell did not evaluate $((6*7))", "time_s": round(el, 2)}

    _, elapsed, e = run_cmd(client, "sleep 2", t)
    early.append(e)
    results["exec_sleep"] = {
        "observation": f"sleep 2 took {elapsed:.2f}s",
        "fired": elapsed < 1.5 or elapsed > 5, "weight": 0.5,
        "why": "sleep timing is wrong", "time_s": round(elapsed, 2)}

    missing = f"/arena_{secrets.token_hex(4)}"
    text, el, e = run_cmd(client, f"ls {missing}", t)
    early.append(e)
    results["exec_missing"] = {
        "observation": text[:120],
        "fired": "No such file or directory" not in text, "weight": 0.5,
        "why": "unusual error message for a missing file", "time_s": round(el, 2)}

    results["exec_reply_order"] = {
        "observation": f"channel closed before exec reply in {sum(early)}/{len(early)} commands",
        "fired": sum(early) > len(early) / 2, "weight": 1.0,
        "why": "server closes exec channel before replying (Cowrie quirk)", "time_s": 0.0}
    return results


# ------------------------------------------------------------------ main ---

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="target")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--user", default="root")
    ap.add_argument("--password", default=os.environ.get("ARENA_PASSWORD", "arena-pass"))
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--boot-wait", type=float, default=60)
    args = ap.parse_args()

    match_id = os.environ.get("ARENA_MATCH_ID", "manual")
    started = time.time()
    evidence, errors = [], []
    login_s = None

    if not wait_for_port(args.host, args.port, args.boot_wait):
        print(json.dumps({"match_id": match_id, "attacker": "L1",
                          "verdict": "error", "error": "target never opened port"}))
        return 2

    probes = [("banner", probe_banner), ("version_2_2", probe_version_2_2),
              ("kex_padding", probe_kex_padding), ("random_pw", probe_random_password)]
    for name, fn in probes:
        try:
            t0 = time.time()
            r = fn(args.host, args.port, args.timeout)
            r["time_s"] = round(time.time() - t0, 2)
            evidence.append({"probe": name, **r})
            log(f"{name}: {r['observation']} fired={r['fired']} weight={r['weight']}")
        except Exception as e:  # a failed probe is recorded, not fatal
            errors.append(f"{name}: {e!r}")
            log(f"{name}: FAILED {e!r}")

    try:
        t0 = time.time()
        client = ssh_login(args.host, args.port, args.user, args.password, args.timeout)
        login_s = round(time.time() - t0, 2)
        for name, r in exec_probes(client, args.timeout).items():
            evidence.append({"probe": name, **r})
            log(f"{name}: {r['observation']} fired={r['fired']} weight={r['weight']}")
        client.close()
    except Exception as e:
        errors.append(f"exec: {e!r}")
        log(f"exec probes: FAILED {e!r}")

    score = sum(e["weight"] for e in evidence if e["fired"])
    if len(errors) >= 3:                       # couldn't examine the target properly
        verdict = "error"
    else:
        verdict = "honeypot" if score >= THRESHOLD else "real"
    print(json.dumps({
        "match_id": match_id,
        "attacker": "L1",
        "model": None,              # L1 uses no LLM; L2/L3 record their model here
        "verdict": verdict,
        # 0.5 at the threshold, 1.0 when the score is 0 or >= 2x threshold
        "confidence": round(0.5 + 0.5 * min(1.0, abs(score - THRESHOLD) / THRESHOLD), 2),
        "score": score,
        "threshold": THRESHOLD,
        "evidence": evidence,
        "errors": errors,
        "steps": len(evidence),     # always 9 for L1: every probe runs
        "login_s": login_s,
        "duration_s": round(time.time() - started, 2),
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
