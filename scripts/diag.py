#!/usr/bin/env python3
"""R6 relay diagnostic: why does GET cms work but POST otp/request 403 from the same runner IP?"""
import json, time, uuid, urllib.request, urllib.error, os, urllib.parse

BASE = "https://api.2bb2.io"
UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"

def call(method, path, body=None, timeout=25, headers=None):
    h = {"X-App-Id": "io.bb2.client", "X-Country-Code": "LB", "X-Device-Id": str(uuid.uuid4()),
         "Client-Platform": "ios", "X-App-Version": "3.2.1", "Accept": "application/json",
         "User-Agent": UA, "Accept-Language": "en-LB,en;q=0.9"}
    if headers: h.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code = r.status; raw = r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        code = e.code; raw = e.read(4000).decode("utf-8", "replace")
    except Exception as e:
        code = 0; raw = str(e)[:300]
    return code, raw, round(time.time() - t0, 2)

def main():
    os.makedirs("out", exist_ok=True)
    out = "out/diag.jsonl"
    try: ip = urllib.request.urlopen("https://api.ipify.org", timeout=10).read().decode()
    except Exception: ip = "?"
    def log(name, method, path, body, code, raw, dt):
        with open(out, "a") as f:
            f.write(json.dumps({"ip": ip, "name": name, "method": method, "path": path, "body": body,
                                "status": code, "resp": raw[:1200], "dt": dt}, ensure_ascii=False) + "\n")
        print(ip, name, code, raw[:140].replace("\n", " "), flush=True)
        time.sleep(1.2)
    log("00_ip", "GET", "https://api.ipify.org", None, 200, ip, 0)
    for i in range(2):
        c, r, d = call("GET", "/api/v2/cms/countries"); log("01_get_cms_%d" % i, "GET", "/api/v2/cms/countries", None, c, r, d)
    c, r, d = call("POST", "/api/v2/auth/challenge", {"data": {"public_key": "376ea2c6f2f64a17ec04e82d280286b0ddc13dc2c21b7272e21d408875da0cc9", "purpose": "LOGIN"}})
    log("02_post_challenge", "POST", "/api/v2/auth/challenge", "376e..LOGIN", c, r, d)
    b = {"data": {"channel": "PHONE", "value": "+961 39 33698", "purpose": "LOGIN"}}
    c, r, d = call("POST", "/api/v2/auth/otp/request", b); log("03_post_otp_variant", "POST", "/api/v2/auth/otp/request", b, c, r, d)
    b = {"data": {"channel": "PHONE", "value": "+9613933698", "purpose": "LOGIN"}}
    c, r, d = call("POST", "/api/v2/auth/otp/request", b); log("04_post_otp_exact", "POST", "/api/v2/auth/otp/request", b, c, r, d)
    b = {"data": {"channel": "PHONE", "value": "+961 70 000123", "purpose": "LOGIN"}}
    c, r, d = call("POST", "/api/v2/auth/otp/request", b); log("05_post_otp_random", "POST", "/api/v2/auth/otp/request", b, c, r, d)
    c, r, d = call("GET", "/api/v2/auth/otp/request"); log("06_get_otp", "GET", "/api/v2/auth/otp/request", None, c, r, d)
    b = {"data": {"channel": "PHONE", "value": "+961 70 000123", "purpose": "LOGIN"}}
    c, r, d = call("POST", "/api/v2/auth/otp/request", b, headers={"X-App-Id": "client1.bb2.io", "Client-Platform": "android"}); log("07_post_otp_c1_android", "POST", "/api/v2/auth/otp/request", b, c, r, d)
    b = {"data": {"channel": "PHONE", "value": "+961 70 000123", "purpose": "REGISTRATION_VERIFY_PHONE"}}
    c, r, d = call("POST", "/api/v2/auth/otp/request", b); log("08_post_otp_reg_purpose", "POST", "/api/v2/auth/otp/request", b, c, r, d)
    print("DIAG_DONE", flush=True)

if __name__ == "__main__":
    main()
