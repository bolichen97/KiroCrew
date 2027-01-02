"""usage: chaos.py <tree> <rounds>. Real gateway, other processes append, rotate, prune and die."""
import json, os, pathlib, random, signal, subprocess, sys, time
tree = pathlib.Path(sys.argv[1]).resolve(); rounds = int(sys.argv[2]); CAP = int(sys.argv[3])
sys.path[:0] = [str(tree / "src"), str(tree / "test")]
os.environ["PYTHONPATH"] = str(tree / "src"); os.environ["KIROCREW_PROFILE"] = "standalone"
import kiro_crew; assert str(tree) in kiro_crew.__file__
from kiro_crew.testing.harness import spawn_feature_gateway
from e2e.test_gateway_boot_matrix import _Client
WRITER = r'''
import sys, time, random
from kiro_crew import sel as m, sel_rotation
m._SEGMENT_MAX_BYTES = int(sys.argv[1]); log = m.sel(); n = 0
while True:
    log.log_api_access(caller="other", operation="op", outcome="allowed", source="other", resources="x" * 200)
    n += 1
    if n % 400 == 0: log.prune()
    time.sleep(float(sys.argv[2]))
'''
ALL = []
import atexit; atexit.register(lambda: [w.kill() for w in ALL])
def other(h, cap, pause): ALL.append(subprocess.Popen([sys.executable, "-c", WRITER, str(cap), str(pause)], env=env(h), stderr=subprocess.DEVNULL)); return ALL[-1]
def env(h): return {**os.environ, "KIROCREW_HOME": str(h.home), "HOME": str(h.home.parent)}
def cli(h, *a):
    r = subprocess.run([sys.executable, "-m", "kiro_crew", "security", "verify", *a], env=env(h), capture_output=True, text=True)
    out = [l for l in (r.stdout + r.stderr).splitlines() if l.strip() and "sandbox" not in l]; return r.returncode, out
def notice(h):
    c = _Client(h.port, h.token); return next(x for x in c.get("/api/security/posture")["controls"] if x["key"] == "audit_surfaces").get("history_notice", "")
def bells(h):
    c = _Client(h.port, h.token); r = c.get("/api/notifications"); r = r if isinstance(r, list) else r.get("notifications", r.get("items", []))
    return [(n.get("acked", False), n["title"]) for n in r if "security log" in n.get("title", "")]
def until(f, t):
    end = time.monotonic() + t
    while time.monotonic() < end:
        v = f()
        if v: return v
        time.sleep(1)
    return f()
random.seed(33874)
import types
from kiro_crew.testing import harness as H
def mine(home):
    for d in os.listdir("/proc"):
        if d.isdigit() and int(d) != os.getpid():
            try: e = open(f"/proc/{d}/environ", "rb").read()
            except OSError: continue
            if f"KIROCREW_HOME={home}".encode() in e.split(b"\0"): yield int(d)
def start(home, genv):
    proc = H._launch_gateway(home, genv, fixture=None, approval="reads", crons=False, headless=False)
    err = []; import threading; threading.Thread(target=H._drain_stderr, args=(proc.stderr, err), daemon=True).start()
    pump = H._StdoutPump(proc.stdout); pump.start()
    r = H._wait_for_ready_line(proc, timeout=120, stderr_buffer=err, pump=pump); pump.handoff()
    return types.SimpleNamespace(proc=proc, home=home, port=int(r["port"]), token=str(r["token"]))
def again(h, genv, how):
    if how == "kill -9": os.killpg(h.proc.pid, signal.SIGKILL)
    else: os.kill(h.proc.pid, signal.SIGTERM)
    h.proc.wait(60); return start(h.home, genv)
with spawn_feature_gateway(fixture="minimal", approval="reads") as h:
    genv = dict(x.split("=", 1) for x in open(f"/proc/{h.proc.pid}/environ").read().split("\0") if "=" in x)
    log = h.home / "security_events.jsonl"; bad = []; seen = set()
    for i in range(rounds):
        ws = [other(h, CAP, 0.01) for _ in range(3)]
        time.sleep(random.uniform(3, 14))
        kind = "kill -9" if i % 5 == 4 else random.choice(["kill -9", "kill -9", "stop"])
        ws[0].kill()
        if i % 5 == 4: os.killpg(h.proc.pid, signal.SIGKILL); h.proc.wait(30); ws.append(other(h, 20_000, 0)); time.sleep(6)  # fills more than every kept segment while it is off
        if i % 5 == 4 and len(sys.argv) < 5: ws[-1].kill()  # only while it is off: a running gateway looks far more often than 224 MB can be written
        h = start(h.home, genv) if i % 5 == 4 else again(h, genv, kind)
        for w in ws: w.kill(); w.wait()
        rc, out = cli(h); rec = h.home / "crew-log/audit-end/end.json"
        segs = sorted((h.home / "security_events.d").glob("*.jsonl")); seen |= {s.name for s in segs}
        print(i + 1, kind, "verify", rc, out[0][:60] if out else "", "| segments seen", len(seen), "| record", rec.exists(), "| notice", bool(notice(h)), flush=True)
        if rc:
            r = json.loads(rec.read_text()); first = json.loads(segs[0].open().readline())["timestamp"]
            print("   missing entry", r["missing"], "| oldest kept entry", first, "| oldest kept", segs[0].name[16:22], flush=True)
        if rc or notice(h) or bells(h): bad.append((i, out, notice(h), bells(h)))
    print("FALSE ALARMS", len(bad), bad[:3])
    time.sleep(12); lines = log.read_bytes().splitlines(True); log.write_bytes(b"".join(lines[:-3])); print("cut 3 of", len(lines))
    print("check:", cli(h)); print("settings:", until(lambda: notice(h), 20)[:90]); print("bell:", until(lambda: bells(h), 60))
    h = again(h, genv, "stop"); time.sleep(40); print("after restart: settings", bool(notice(h)), "bell", bells(h))
    print("confirm:", cli(h, "--accept-end")); print("check:", cli(h)[0], "settings clear:", until(lambda: not notice(h), 20), "bell read:", until(lambda: all(a for a, _ in bells(h)), 60), bells(h))
    glog = h.home / "gateway.log"
    for g in h.home.rglob("gateway.log*"): print(g.name, g.read_text(errors="replace").count("end of the log could not"))
    for pid in list(mine(h.home)):
        try: os.kill(pid, signal.SIGKILL)
        except ProcessLookupError: pass
