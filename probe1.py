"""Cut the last 3 records from a real sandbox, then run the real check command."""
import json, os, subprocess, sys
from pathlib import Path
home = Path(sys.argv[1]).resolve(); tier = sys.argv[2]
home.mkdir(parents=True)
os.environ["KIROCREW_HOME"] = str(home)
os.environ.pop("KIROCREW_SANDBOX_ACTIVE", None)
from kiro_crew import sandbox
from kiro_crew.sel import sel
for i in range(10):
    sel().log_api_access(caller="probe", operation=f"probe.{i}", outcome="allowed", source="probe")
sel().flush()
log = home / "security_events.jsonl"
def verify():
    r = subprocess.run([sys.executable, "-m", "kiro_crew", "security", "verify"], capture_output=True, text=True, env=dict(os.environ))
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]
print("before", len(log.read_bytes().splitlines()), verify())
cut = ("import os;p=%r;L=open(p,'rb').read().splitlines(True);open(p,'wb').writelines(L[:-3]);"
       "print('child sandbox marker', os.environ.get('KIROCREW_SANDBOX_ACTIVE'), 'ns', os.readlink('/proc/self/ns/mnt'), 'left', len(L)-3)") % str(log)
argv = ["/bin/sh", "-c", f'"{sys.executable}" -c "$1"', "sh", cut]
r = subprocess.run(sandbox.namespace_argv(argv, tier), cwd=home, capture_output=True, text=True, timeout=120)
print("host ns", os.readlink("/proc/self/ns/mnt")); print(r.returncode, r.stdout.strip(), r.stderr.strip()[-600:])
print("after", len(log.read_bytes().splitlines()), verify())
