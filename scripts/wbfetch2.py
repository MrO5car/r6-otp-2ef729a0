#!/usr/bin/env python3
"""R6 round2: Wayback id_ snapshots with original headers (origin fingerprint)."""
import json, os, time, urllib.request, urllib.error

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
OUT = "out"

def fetch(url, timeout=90):
    h = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"}
    req = urllib.request.Request(url, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(300000)
            return {"status": r.status, "url": url, "final": r.geturl(), "hdrs": dict(r.headers), "len": len(body), "body": body.decode("utf-8", "replace"), "dt": round(time.time()-t0, 2)}
    except urllib.error.HTTPError as e:
        body = e.read(4000)
        return {"status": e.code, "url": url, "final": url, "hdrs": dict(e.headers), "len": len(body), "body": body.decode("utf-8", "replace"), "dt": round(time.time()-t0, 2), "err": "HTTPError"}
    except Exception as e:
        return {"status": 0, "url": url, "err": str(e)[:200], "dt": round(time.time()-t0, 2)}

def main():
    os.makedirs(OUT, exist_ok=True)
    runid = os.environ.get("GITHUB_RUN_ID", "local")
    try: ip = urllib.request.urlopen("https://api.ipify.org", timeout=10).read().decode()
    except Exception: ip = "?"
    res = {"runid": runid, "ip": ip, "ts": time.strftime("%FT%TZ", time.gmtime()), "items": []}
    targets = [
        ("id_index_www", "https://web.archive.org/web/20250223150157id_/https://www.dashboard.2bb2.io/", 3),
        ("id_index_2bb2", "https://web.archive.org/web/20250223150157id_/https://dashboard.2bb2.io/", 2),
        ("id_302_2025", "https://web.archive.org/web/20250223150156id_/https://dashboard.2bb2.io/", 2),
        ("id_302_2024", "https://web.archive.org/web/20240325111003id_/https://dashboard.2bb2.io/", 1),
        ("manifest", "https://web.archive.org/web/2025id_/https://www.dashboard.2bb2.io/manifest.webmanifest", 1),
        ("regsw", "https://web.archive.org/web/2025id_/https://www.dashboard.2bb2.io/registerSW.js", 1),
        ("asset_js", "https://web.archive.org/web/2025id_/https://www.dashboard.2bb2.io/assets/index.8b1d3726.js", 1),
        ("cdx_all_nocollapse", "https://web.archive.org/cdx/search/cdx?url=www.dashboard.2bb2.io&matchType=host&output=json&fl=timestamp,original,statuscode,mimetype,digest,length&limit=500", 2),
    ]
    for label, u, tries in targets:
        last = None
        for a in range(tries):
            r = fetch(u, timeout=90 if label.startswith("id_") or label.startswith("asset") else 45)
            last = r
            if r.get("status") in (200, 301, 302): break
            time.sleep(4)
        last["label"] = label
        # keep headers even for errors
        last["body"] = (last.get("body") or "")[:60000]
        res["items"].append(last)
        print(label, last.get("status"), last.get("len"), last.get("dt"), "srv=", (last.get("hdrs") or {}).get("Server") or (last.get("hdrs") or {}).get("server"), (last.get("err") or ""), flush=True)
    with open(os.path.join(OUT, "wb2-%s.json" % runid), "w") as f:
        json.dump(res, f, ensure_ascii=False)
    if True:
        for it in res["items"]:
            if it.get("label") == "id_index_www" and it.get("status") == 200:
                open(os.path.join(OUT, "wb2-%s-orig.html" % runid), "w").write(it["body"])
    print("DONE", ip, flush=True)

if __name__ == "__main__":
    main()
