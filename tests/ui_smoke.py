#!/usr/bin/env python3
"""Cockpit smoke test in headless Chrome (needs a running cockpit + target).

Loads the cockpit, waits, then reports page errors, how many telemetry
samples the charts hold, and what the badges say. Optionally clicks a fault
button and saves a screenshot.

  python3 tests/ui_smoke.py http://127.0.0.1:8089 [--click wear] [--png out.png]
"""
import base64
import json
import subprocess
import sys
import tempfile
import time
import urllib.request

import websocket  # websocket-client

url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8088"
click = sys.argv[sys.argv.index("--click") + 1] if "--click" in sys.argv else None
png = sys.argv[sys.argv.index("--png") + 1] if "--png" in sys.argv else None
wait = float(sys.argv[sys.argv.index("--wait") + 1]) if "--wait" in sys.argv else 10.0

prof = tempfile.mkdtemp(prefix="pg-ui-")
chrome = subprocess.Popen(["google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox",
                           f"--user-data-dir={prof}", "--remote-debugging-port=9333",
                           "--window-size=1500,1450", "about:blank"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(50):
        try:
            tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9333/json"))
            break
        except OSError:
            time.sleep(0.2)
    ws = websocket.create_connection(next(t for t in tabs if t["type"] == "page")["webSocketDebuggerUrl"])
    n = [0]

    def call(method, **params):
        n[0] += 1
        ws.send(json.dumps({"id": n[0], "method": method, "params": params}))
        while True:
            m = json.loads(ws.recv())
            if m.get("id") == n[0]:
                return m.get("result", {})
            if m.get("method") == "Runtime.exceptionThrown":
                errors.append(m["params"]["exceptionDetails"].get("text", "exception"))
            if m.get("method") == "Runtime.consoleAPICalled" and m["params"]["type"] == "error":
                errors.append(str(m["params"]["args"]))

    errors = []
    call("Runtime.enable")
    call("Page.enable")
    call("Page.navigate", url=url)
    time.sleep(wait / 2)
    if click:
        call("Runtime.evaluate", expression=f'document.querySelector(\'button[data-c="{click}"]\').click()')
    time.sleep(wait / 2)
    state = call("Runtime.evaluate", returnByValue=True, expression="""({
        samples: H.ang.length, packets: last.packets, connected: last.connected,
        badges: [...document.querySelectorAll('header .badge')].map(b => b.textContent),
        checks: document.querySelectorAll('#checks tr').length,
        chains: document.querySelectorAll('#chains tr').length,
        log: document.getElementById('log').textContent.slice(0, 300),
        drivePid: document.getElementById('pHw').textContent,
        banner: document.getElementById('banner').className + ' | ' + document.getElementById('banner').textContent })""")["result"]["value"]
    if png:
        shot = call("Page.captureScreenshot", format="png")
        open(png, "wb").write(base64.b64decode(shot["data"]))
    state["errors"] = errors
    print(json.dumps(state, indent=2))
    ok = state["connected"] and state["samples"] > 50 and not errors and state["checks"] >= 10
    print("UI SMOKE", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)
finally:
    chrome.terminate()
