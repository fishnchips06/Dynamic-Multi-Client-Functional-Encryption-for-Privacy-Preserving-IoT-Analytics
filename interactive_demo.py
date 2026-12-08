"""Launch beside integration_demo.py, or run from the project directory."""
import html
import secrets
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

sys.path.insert(0, str(Path.cwd()))
from integration_demo import (Cluster, Device, Ed25519PrivateKey, Ingress, Rejected,
                              compress_G1, decompress_G1, sign_packet)

ACTIONS = ["Run Slot 1", "Revoke device 1", "Submit old packet",
           "Submit from revoked device", "Run Slot 2"]
STYLE = """
*{box-sizing:border-box}body{background:#111824;color:#e8eff6;font:20px/1.5 system-ui;margin:0}
main{max-width:950px;margin:auto;padding:6vh 5vw}header{color:#80e8c3;font-weight:700}
h1{font-size:clamp(32px,5vw,58px);margin:12px 0}section{background:#1d2939;border-radius:18px;padding:24px}
button{font:inherit;padding:12px 22px;background:#ffbe82;color:#191c24;border:0;border-radius:9px;cursor:pointer}
.secondary{background:#344358;color:white}li{padding:8px 0;border-bottom:1px solid #39475a}
p{color:#cedaea}strong{color:#a4ebd3}form{display:flex;gap:14px;flex-wrap:wrap}"""

class Demo:
    def __init__(self):
        self.cluster = Cluster("C1", [Device(i) for i in (1, 2, 3)])
        self.keys = {i: Ed25519PrivateKey.generate() for i in self.cluster.roster()}
        self.gate = Ingress("C1", self.cluster.epoch, self.public_keys())
        self.old = None
        self.events = []
        self.error = ""

    def public_keys(self):
        return {i: self.keys[i].public_key() for i in self.cluster.roster()}

    def aggregate(self, slot):
        cl = self.cluster
        label = cl.label(slot)
        ciphertexts = {}
        weights = {i: 2 for i in cl.roster()}
        expected = 0
        for i in cl.roster():
            reading = i * 10
            expected += reading * weights[i]
            ct = cl.members[i].enc(reading, label)
            payload = int(compress_G1(ct)).to_bytes(48, "big")
            packet = sign_packet(self.keys[i], cl.name, cl.epoch, slot, i, payload)
            raw = self.gate.accept(packet, slot)
            ciphertexts[i] = decompress_G1(int.from_bytes(raw, "big"))
            if slot == 1 and i == 1:
                self.old = packet
        shares = cl.keyshares(weights, f"f1|e{cl.epoch}")
        result = cl.decrypt(ciphertexts, weights, shares, label)
        if result != expected:
            raise ValueError(f"Aggregate {result} differs from expected {expected}")
        return f"Slot {slot} · Aggregate {result} · Expected {expected} · PASS"

    def advance(self):
        step = len(self.events)
        if step in (0, 4):
            return self.aggregate(1 if step == 0 else 2)
        if step == 1:
            self.cluster.leave(1)
            self.gate.update_roster(self.cluster.epoch, self.public_keys())
            return f"Device 1 removed · Cluster advanced to epoch {self.cluster.epoch}"
        packet = self.old
        if step == 3:
            packet = sign_packet(self.keys[1], "C1", self.cluster.epoch, 2, 1, self.old.payload)
        try:
            self.gate.accept(packet, 2)
        except Rejected as exc:
            return f"{ACTIONS[step]} · Rejected · {exc}"
        raise ValueError("Unexpected acceptance. Reset before continuing.")

class Playground(Demo):
    def __init__(self):
        super().__init__()
        self.values = {}
        self.points = {}
        self.packets = {}
        self.message = "Choose a reading and send it to the edge."
        self.total = None

    def submit(self, sensor, value):
        if sensor not in self.keys or value not in range(101):
            raise ValueError("Choose a sensor and a reading from 0 to 100.")
        label = self.cluster.label(1)
        ct = self.cluster.members[sensor].enc(value, label)
        payload = int(compress_G1(ct)).to_bytes(48, "big")
        packet = sign_packet(self.keys[sensor], "C1", self.cluster.epoch, 1, sensor, payload)
        raw = self.gate.accept(packet, 1)
        self.values[sensor] = value
        self.packets[sensor] = packet
        self.points[sensor] = decompress_G1(int.from_bytes(raw, "big"))
        self.message = f"Accepted sensor {sensor}. Its signed ciphertext passed the edge checks."

    def replay(self, sensor):
        if sensor not in self.packets:
            raise ValueError("Send the original packet first.")
        self.gate.accept(self.packets[sensor], 1)
        raise RuntimeError("The edge unexpectedly accepted the duplicate.")

    def calculate(self):
        if set(self.points) != set(self.cluster.roster()):
            raise ValueError("Send one reading from every current sensor first.")
        weights = {sensor: 2 for sensor in self.points}
        shares = self.cluster.keyshares(weights, f"f1|e{self.cluster.epoch}")
        result = self.cluster.decrypt(self.points, weights, shares, self.cluster.label(1))
        expected = 2 * sum(self.values.values())
        self.total = f"Encrypted result {result} · Expected {expected}"
        self.message = "The totals match." if result == expected else "The totals differ."

    def render(self, token):
        hidden = f'<input type=hidden name=token value="{token}">'
        cards = []
        for sensor in self.cluster.roster():
            submitted = sensor in self.values
            value = self.values.get(sensor, sensor * 10)
            control = 'readonly' if submitted else ''
            action = 'replay' if submitted else 'send'
            label = 'Resend same packet' if submitted else 'Sign and send'
            cards.append(f"""<form class=card method=post>{hidden}
<h3>Sensor {sensor}</h3><input type=hidden name=sensor value="{sensor}">
<label>Reading <input type=number name=reading min=0 max=100 required value="{value}" {control}></label>
<button name=action value="{action}">{label}</button></form>""")
        return f"""<section><header>Hands-on experiment · Slot 1</header><h1>Send a sensor reading</h1>
<p>Choose a value for each sensor. Every reading carries weight 2.</p>
<div class=cards>{''.join(cards)}</div>
<h2>Edge decision</h2><p role=status>{html.escape(self.message)}</p>
<strong>{html.escape(self.total or f"{len(self.points)} of 3 submissions admitted")}</strong>
<form method=post>{hidden}<button name=action value=calculate {'disabled' if len(self.points)<3 else ''}>Calculate weighted total</button>
<button class=secondary name=action value=fresh>Reset experiment</button></form></section>"""

class View(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            return self.send_error(404)
        demo = self.server.demo
        step = len(demo.events)
        button = ""
        if step < len(ACTIONS) and not demo.error:
            button = f'<button name="action" value="next">{ACTIONS[step]}</button>'
        events = "".join(f"<li>{html.escape(event)}</li>" for event in demo.events)
        page = f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>LU-DMCFE live demo</title><style>{STYLE}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}} .card{{background:#29384c;padding:16px;border-radius:12px;display:grid}} input[type=number]{{width:75px;font:inherit}} h3{{margin:0}} button:disabled{{opacity:.45}} section{{margin:16px 0}} details summary{{cursor:pointer}} </style><main><header>LU-DMCFE · Local Python prototype</header>
{self.server.lab.render(self.server.token)}<details {'open' if self.server.guided else ''}><summary>Guided revocation demo</summary><h2>Live ciphertext admission</h2><p>Sensor readings are ten times the device ID. Each reading has weight two.</p>
<section><strong>Epoch {demo.cluster.epoch} · Current devices {', '.join(map(str, demo.cluster.roster()))}</strong>
<ol>{events}</ol><p>{html.escape(demo.error)}</p><form method=post>
<input type=hidden name=token value="{self.server.token}">{button}
<button class=secondary name=action value=reset>Start over</button></form></section></details></main>"""
        data = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", 0))
        if self.path != "/" or not 0 < size <= 1024:
            return self.send_error(400)
        form = parse_qs(self.rfile.read(size).decode())
        if form.get("token") != [self.server.token]:
            return self.send_error(409, "Reload the page to continue")
        self.server.token = secrets.token_hex(16)
        demo = self.server.demo
        try:
            action = form.get("action", [""])[0]
            self.server.guided = action in ("next","reset")
            if action == "fresh":
                self.server.lab = Playground()
            elif action in ("send", "replay", "calculate"):
                lab = self.server.lab
                try:
                    if action == "send":
                        lab.submit(int(form["sensor"][0]), int(form["reading"][0]))
                    elif action == "replay":
                        lab.replay(int(form["sensor"][0]))
                    else:
                        lab.calculate()
                except (Rejected, ValueError) as exc:
                    lab.message = f"Edge decision: {exc}"
            elif form.get("action") == ["reset"]:
                self.server.demo = Demo()
            elif form.get("action") == ["next"] and len(demo.events) < len(ACTIONS) and not demo.error:
                demo.events.append(demo.advance())
        except Exception as exc:
            demo.error = f"Execution stopped: {exc}. Select Start over to reset."
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 0), View) as server:
        server.demo = Demo()
        server.lab = Playground()
        server.guided = False
        server.token = secrets.token_hex(16)
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"Open {url}   |   Stop with Control-C", flush=True)
        webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
