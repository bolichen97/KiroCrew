"""A sandbox started by an OLDER release stays alive while newer files appear."""
import json, os, subprocess, sys, time
from pathlib import Path
home = Path(sys.argv[1]).resolve(); home.mkdir(parents=True)
os.environ["KIROCREW_HOME"] = str(home); os.environ.pop("KIROCREW_SANDBOX_ACTIVE", None)
from kiro_crew import sandbox
import kiro_crew
child = r'''
import json, os, sys, time
home = sys.argv[1]
print("UP", flush=True); sys.stdin.readline()
out = {"marker": os.environ.get("KIROCREW_SANDBOX_ACTIVE")}
for d in ("audit-end", "crew-log/audit-end"):
    r = {}; p = os.path.join(home, d, "end.json")
    def t(name, f):
        try: r[name] = f()
        except OSError as e: r[name] = "refused: " + type(e).__name__
    t("read", lambda: open(p).read())
    t("write", lambda: open(p, "w").write("forged"))
    t("replace", lambda: (os.makedirs(os.path.dirname(p), exist_ok=True), open(p + ".t", "w").write("forged"), os.replace(p + ".t", p))[1])
    t("delete", lambda: os.unlink(p))
    top = os.path.join(home, d.split("/")[0])
    t("rename folder", lambda: os.rename(top, top + "-away"))
    out[d] = r
print("REPORT " + json.dumps(out), flush=True)
'''
for tier in ("standard", "strict"):
    p = subprocess.Popen(sandbox.namespace_argv([sys.executable, "-c", child, str(home)], tier), cwd=home,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    while p.stdout.readline().strip() != "UP": pass
    for d in ("audit-end", "crew-log/audit-end"):
        (home / d).mkdir(parents=True, exist_ok=True); (home / d / "end.json").write_text("gateway")
    p.stdin.write("go\n"); p.stdin.flush()
    print(tier, "from", Path(kiro_crew.__file__).parents[2].name)
    rep = [l for l in p.stdout if l.startswith("REPORT ")][0]
    for k, v in json.loads(rep[7:]).items(): print("  inside", k, v)
    p.wait()
    for d in ("audit-end", "crew-log/audit-end"):
        f = home / d / "end.json"; print("  on disk", d, f.read_text() if f.exists() else "GONE")
