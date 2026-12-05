# Read-only adapter run by FragglePacket as `python3 -c <this file> <op> <args...>`.
# It exposes a fixed allowlist of read operations from the blackhat-infra-ops helpers and prints one JSON object.
# Credentials stay inside cv.py / the cortex CLI. Nothing here prints, logs or writes a key.
import json, os, sys

sys.path.insert(0, os.environ.get("BHOPS_SCRIPTS", os.path.expanduser("~/.claude/command-assets/blackhat-infra-ops/scripts")))


def out(obj):
    sys.stdout.write(json.dumps(obj))


def main(argv):
    if not argv:
        return out({"error": "no operation"})
    op, a = argv[0], argv[1:]
    try:
        if op == "inventory":
            import cv
            res = []
            for d in cv.devices():
                res.append({
                    "device_id": d["key"]["deviceId"],
                    "hostname": d.get("hostname"),
                    "system_mac": d.get("systemMacAddress"),
                    "model": d.get("modelName"),
                    "eos_version": d.get("softwareVersion"),
                    "streaming": d.get("streamingStatus"),
                })
            return out({"op": op, "rows": res})
        if op == "logs":
            import cv
            dev, start, end = a[0], float(a[1]), float(a[2])
            rows = [{"ts_ns": ts, "line": line} for ts, line in cv.logs(dev, start=start, end=end)]
            return out({"op": op, "device_id": dev, "rows": rows})
        if op == "link":
            import cv
            return out({"op": op, "device_id": a[0], "interface": a[1], "state": cv.link(a[0], a[1])})
        if op == "dom":
            import cv
            return out({"op": op, "device_id": a[0], "interface": a[1], "dom": cv.dom(a[0], a[1])})
        if op == "palo_ha":
            import xq
            q = ("dataset = panw_ngfw_system_raw | filter sub_type in (\"ha\") or event_id contains \"ha\" "
                 "| fields _time, host_name, event_id, description | sort desc _time | limit 200")
            return out({"op": op, "rows": xq.run(q, hours=int(a[0]) if a else 6, limit=200)})
        return out({"error": "operation not allowed: " + op})
    except Exception as e:  # never echo request URLs or headers
        return out({"error": type(e).__name__ + ": " + str(e)[:200].replace(os.environ.get("CVAAS_KEY", "\0"), "***")})


main(sys.argv[1:])
