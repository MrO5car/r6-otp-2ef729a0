#!/usr/bin/env python3
"""R6 one-shot probe3 (runs once in GH runner; marker out/probe3.done prevents repeats).
Probes WAF boundary: otp/verify GET+POST, refresh snake, partners sign-in (isAuthFlowPath exemption),
partner route shapes, literal backslash path, HTTP absolute-URI request line."""
import json, time, uuid, os, ssl, socket, urllib.request, urllib.error

BASE = "https://api.2bb2.io"
HOST = "api.2bb2.io"
UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
RUNID = os.environ.get("GITHUB_RUN_ID", "local")
OUT = "out/probe3-%s.jsonl" % RUNID
TOPEN = "out/probe3.done"

def hdrs(app="io.bb2.client", plat="ios"):
    return {"X-App-Id": app, "X-Country-Code": "LB", "X-Device-Id": str(uuid.uuid4()),
            "Client-Platform": plat, "X-App-Version": "3.2.1", "Accept": "application/json",
            "User-Agent": UA, "Accept-Language": "en-LB,en;q=0.9"}

def call(method, path, body=None, app="io.bb2.client", plat="ios", timeout=25, base=BASE):
    h = hdrs(app, plat)
    data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(4000).decode("utf-8", "replace"), round(time.time() - t0, 2)
    except urllib.error.HTTPError as e:
        return e.code, e.read(4000).decode("utf-8", "replace"), round(time.time() - t0, 2)
    except Exception as e:
        return 0, str(e)[:200], round(time.time() - t0, 2)

def raw(method, target, body=None, app="io.bb2.client", plat="ios", timeout=20, host_header=None, tls=True):
    """Send exact request line (target can be origin-form, absolute-form or contain backslash)."""
    h = hdrs(app, plat)
    h["Host"] = host_header or HOST
    h["Connection"] = "close"
    data = b""
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
        h["Content-Length"] = str(len(data))
    lines = ["%s %s HTTP/1.1" % (method, target)]
    for k, v in h.items():
        lines.append("%s: %s" % (k, v))
    reqb = ("\r\n".join(lines) + "\r\n\r\n").encode() + data
    t0 = time.time()
    try:
        s = socket.create_connection((HOST, 443), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            s = ctx.wrap_socket(s, server_hostname=HOST)
        s.sendall(reqb)
        buf = b""
        while len(buf) < 8000:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk: break
            buf += chunk
            if b"\r\n\r\n" in buf and (b"Content-Length:" in buf or b"Transfer-Encoding" in buf or b"connection: close" in buf.lower()):
                # keep reading briefly until close/short
                pass
        s.close()
        txt = buf.decode("utf-8", "replace")
        head, _, bd = txt.partition("\r\n\r\n")
        status = head.split("\r\n")[0] if head else ""
        hdr_srv = [l for l in head.split("\r\n") if l.lower().startswith(("server:", "content-type:", "content-length:", "x-amzn"))]
        return status, " | ".join(hdr_srv)[:320], bd[:500], round(time.time() - t0, 2)
    except Exception as e:
        return "ERR", str(e)[:200], "", round(time.time() - t0, 2)

def main():
    os.makedirs("out", exist_ok=True)
    def w(rec):
        rec = dict(rec, ts=time.strftime("%FT%TZ", time.gmtime()))
        with open(OUT, "a") as f: f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print("P3", json.dumps(rec, ensure_ascii=False)[:420], flush=True)

    vid = "00000000-0000-0000-0000-000000000000"
    plan = [
        ("p3_otp_verify_get", "GET", "/api/v2/auth/otp/verify", None, "io.bb2.client"),
        ("p3_otp_verify_post", "POST", "/api/v2/auth/otp/verify", {"data": {"verification_id": vid, "code": "000000"}}, "io.bb2.client"),
        ("p3_refresh_snake", "POST", "/api/v2/auth/refresh", {"data": {"refresh_token": "x"}}, "io.bb2.client"),
        ("p3_partner_signin", "POST", "/api/v2/partners/spaces/test-space/sign-in", {"data": {"phone": "+961 70 000001"}}, "io.bb2.partners"),
        ("p3_partner_signin_clientapp", "POST", "/api/v2/partners/spaces/test-space/sign-in", {"data": {"phone": "+961 70 000001"}}, "io.bb2.client"),
        ("p3_partner_signin_verify", "POST", "/api/v2/partners/spaces/test-space/sign-in/verify", {"data": {"verification_id": vid, "code": "000000"}}, "io.bb2.partners"),
        ("p3_partner_signin_get", "GET", "/api/v2/partners/spaces/test-space/sign-in", None, "io.bb2.partners"),
        ("p3_partners_root", "GET", "/api/v2/partners", None, "io.bb2.partners"),
        ("p3_partners_spaces", "GET", "/api/v2/partners/spaces", None, "io.bb2.partners"),
        ("p3_partner_singular", "GET", "/api/v2/partner", None, "io.bb2.partners"),
        ("p3_partners_me", "GET", "/api/v2/partners/me", None, "io.bb2.partners"),
        ("p3_partner_signin_oz_app", "POST", "/api/v2/partners/spaces/test-space/sign-in", {"data": {"phone": "+961 70 000001"}}, "io.bb2.partners"),
    ]
    for nm, m, p, b, app in plan:
        if nm == "p3_partner_signin_oz_app":
            # second app-id probe same path to see route exists independent of app gate
            app = "io.bb2.business"
        c, r, d = call(m, p, b, app=app)
        w({"name": nm, "m": m, "path": p, "app": app, "status": c, "resp": r[:500], "dt": d})
        time.sleep(0.5)

    body = {"data": {"channel": "PHONE", "value": "+961 70 000123", "purpose": "LOGIN"}}
    rawplan = [
        ("p3_raw_backslash_post", "POST", "/api/v2/auth\\otp/request", body),
        ("p3_raw_backslash_get", "GET", "/api/v2/auth\\otp/request", None),
        ("p3_raw_abs_http", "POST", "http://api.2bb2.io/api/v2/auth/otp/request", body),
        ("p3_raw_abs_https", "POST", "https://api.2bb2.io/api/v2/auth/otp/request", body),
        ("p3_raw_plain_ctrl", "POST", "/api/v2/auth/otp/request", body),
    ]
    for nm, m, t, b in rawplan:
        st, hs, bd, d = raw(m, t, b)
        w({"name": nm, "m": m, "target": t, "status": st, "hdr": hs, "resp": bd, "dt": d})
        time.sleep(0.5)
    open(TOPEN, "w").write(time.strftime("%FT%TZ", time.gmtime()) + "\n")
    print("PROBE3_DONE", flush=True)

if __name__ == "__main__":
    main()
