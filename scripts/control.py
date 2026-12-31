#!/usr/bin/env python3
"""R6 GH-relay control probes: confirm v2 gateway alive + challenge/check/import semantics."""
import json, sys, time, uuid, urllib.request, urllib.error, os

BASE = "https://api.2bb2.io"
UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
APP = os.environ.get("APP_ID", "io.bb2.client")

def call(method, path, body=None, timeout=25, app=None):
    h = {"X-App-Id": app or APP, "X-Country-Code": "LB", "X-Device-Id": str(uuid.uuid4()),
         "Client-Platform": "ios", "X-App-Version": "3.2.1", "Accept": "application/json",
         "User-Agent": UA, "Accept-Language": "en-LB,en;q=0.9"}
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code = r.status; raw = r.read(8000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        code = e.code; raw = e.read(8000).decode("utf-8", "replace")
    except Exception as e:
        code = 0; raw = str(e)[:300]
    return code, raw, round(time.time() - t0, 2)

def main():
    os.makedirs("out", exist_ok=True)
    out = "out/control.jsonl"
    def log(name, method, path, body, code, raw, dt):
        with open(out, "a") as f:
            f.write(json.dumps({"name": name, "method": method, "path": path, "body": body,
                                "status": code, "resp": raw[:3000], "dt": dt}, ensure_ascii=False) + "\n")
        print(name, code, raw[:160].replace("\n", " "), flush=True)
        time.sleep(1.0)
    code, raw, dt = call("GET", "/api/v2/cms/countries"); log("cms_countries", "GET", "/api/v2/cms/countries", None, code, raw, dt)
    b = {"data": {"public_key": "376ea2c6f2f64a17ec04e82d280286b0ddc13dc2c21b7272e21d408875da0cc9", "purpose": "LOGIN"}}
    code, raw, dt = call("POST", "/api/v2/auth/challenge", b); log("challenge_376ea2c6", "POST", "/api/v2/auth/challenge", b, code, raw, dt)
    b = {"data": {"public_key": "04e3d1e77a233b3c03f094de2c88c721845d2316981be42e3bcda8237c0b8f4e", "purpose": "LOGIN"}}
    code, raw, dt = call("POST", "/api/v2/auth/challenge", b); log("challenge_p1_bad", "POST", "/api/v2/auth/challenge", b, code, raw, dt)
    for ph in ("+96170000000", "+96178948265", "+9613933698"):
        path = "/api/v2/auth/check/phone?value=" + urllib.parse.quote(ph)
        code, raw, dt = call("GET", path); log("check_" + ph, "GET", path, None, code, raw, dt)
    b = {"data": {"publicKey": "376ea2c6f2f64a17ec04e82d280286b0ddc13dc2c21b7272e21d408875da0cc9"}}
    code, raw, dt = call("POST", "/api/v2/auth/import", b); log("import_376ea2c6", "POST", "/api/v2/auth/import", b, code, raw, dt)
    b = {"data": {"publicKey": "4e9b9e6a08f6547c93883db5d6b5154ae01d97dd56aad51ea5bc40943c2ac77b"}}
    code, raw, dt = call("POST", "/api/v2/auth/import", b); log("import_unknown", "POST", "/api/v2/auth/import", b, code, raw, dt)
    print("CONTROL_DONE", flush=True)

if __name__ == "__main__":
    import urllib.parse
    main()
