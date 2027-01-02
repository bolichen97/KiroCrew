"""Real gateway with made-up data: cut the end of its log, photograph Settings and the bell."""
import json, os, subprocess, sys, time, pathlib
tree = pathlib.Path(sys.argv[1]).resolve(); out = pathlib.Path(sys.argv[2]); out.mkdir(exist_ok=True)
sys.path[:0] = [str(tree / "src"), str(tree / "test")]; os.environ["PYTHONPATH"] = str(tree / "src")
from playwright.sync_api import sync_playwright
from kiro_crew.testing.harness import spawn_feature_gateway
with spawn_feature_gateway(fixture="minimal", approval="reads") as h, sync_playwright() as p:
    time.sleep(25); log = h.home / "security_events.jsonl"; lines = log.read_bytes().splitlines(True)
    log.write_bytes(b"".join(lines[:-3])); print("cut 3 of", len(lines)); time.sleep(50)
    b = p.chromium.launch()
    for theme in ("dark", "light"):
        c = b.new_context(viewport={"width": 1440, "height": 950}, color_scheme=theme); page = c.new_page()
        shot = lambda name: (page.evaluate('t => document.documentElement.setAttribute("data-theme", "kiro-" + t)', theme), page.wait_for_timeout(700), page.screenshot(path=out / name))
        page.goto(h.url); page.wait_for_timeout(6000)
        shot(f"home-{theme}.png")
        page.goto(f"http://localhost:{h.port}/settings/security/layers"); page.wait_for_timeout(5000)
        t = page.get_by_text("The end of the security log is missing").last
        print(theme, "text on page:", t.count(), page.url)
        if t.count(): t.scroll_into_view_if_needed()
        page.wait_for_timeout(500); shot(f"settings-layers-{theme}.png")
        page.goto(f"http://localhost:{h.port}/settings/security/posture"); page.wait_for_timeout(5000)
        t = page.get_by_text("The end of the security log is missing").last
        if t.count(): t.scroll_into_view_if_needed()
        shot(f"settings-posture-{theme}.png")
        bell = page.get_by_role("button", name="Notifications").first
        print("bell buttons", bell.count())
        if bell.count(): bell.click(); page.wait_for_timeout(1500)
        shot(f"bell-{theme}.png"); c.close()
    b.close()
