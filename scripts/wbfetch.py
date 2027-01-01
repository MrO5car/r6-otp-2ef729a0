#!/usr/bin/env python3
"""R6: fetch Wayback snapshots / CDX for dashboard.2bb2.io from GH runner (Azure IP)."""
import json, os, time, urllib.request, urllib.error, sys

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
OUT = "out"

def fetch(url, timeout=45, headers=None):
    h = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"}
    if headers: h.update(headers)
    req = urllib.request.Request(url, headers=h)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(400000)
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
    # 1) CDX domain-wide list (all captured URLs incl. api paths / js assets)
    cdx_urls = [
        "https://web.archive.org/cdx/search/cdx?url=dashboard.2bb2.io&matchType=domain&output=json&fl=timestamp,original,statuscode,mimetype,digest,length&collapse=urlkey&limit=3000",
        "https://web.archive.org/cdx/search/cdx?url=www.dashboard.2bb2.io&matchType=host&output=json&fl=timestamp,original,statuscode,mimetype,digest,length&limit=3000",
    ]
    for u in cdx_urls:
        for attempt in range(2):
            r = fetch(u, timeout=50)
            r["label"] = "cdx_%d" % cdx_urls.index(u)
            res["items"].append(r)
            print("CDX", r.get("status"), r.get("len"), r.get("dt"), (r.get("body") or r.get("err") or "")[:160].replace("\n", " "), flush=True)
            if r.get("status") == 200: break
            time.sleep(5)
    # 2) playback of archived index (raw id_)
    snaps = [
        "https://web.archive.org/web/20250223150157id_/https://www.dashboard.2bb2.io/",
        "https://web.archive.org/web/20250223150157id_/http://www.dashboard.2bb2.io/",
        "https://web.archive.org/web/2025id_/https://www.dashboard.2bb2.io/",
        "https://web.archive.org/web/20250223150157/https://www.dashboard.2bb2.io/",
    ]
    for i, u in enumerate(snaps):
        r = fetch(u, timeout=50)
        r["label"] = "snap_%d" % i
        res["items"].append(r)
        print("SNAP", i, r.get("status"), r.get("len"), r.get("final"), r.get("dt"), (r.get("body") or r.get("err") or "")[:160].replace("\n", " "), flush=True)
        if r.get("status") == 200 and i == 0:
            open(os.path.join(OUT, "wb-%s-idx.html" % runid), "w").write(r["body"])
        time.sleep(3)
    # write compact result (strip big bodies except kept ones)
    for it in res["items"]:
        if it.get("label", "").startswith("snap_") and it.get("len", 0) > 0 and it.get("status") == 200:
            it["body"] = it["body"][:20000]
        elif it.get("label", "").startswith("cdx_"):
            it["body"] = it["body"][:200000]
        else:
            it["body"] = (it.get("body") or "")[:2000]
    with open(os.path.join(OUT, "wb-%s.json" % runid), "w") as f:
        json.dump(res, f, ensure_ascii=False)
    print("DONE", ip, len(res["items"]), flush=True)

if __name__ == "__main__":
    main()
