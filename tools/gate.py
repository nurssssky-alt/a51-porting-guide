import copy, hashlib, io, json, os, stat, sys
from pathlib import Path
MANDATORY = {"LAYOUT", "VINTF", "BOOT", "HARDWARE", "OTA", "RETURN"}


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: " + key)
        obj[key] = value
    return obj

def need(ok, message):
    if not ok: raise ValueError(message)
def nat(x): return type(x) is int and x >= 0
def named(x): return isinstance(x, str) and bool(x.strip())
def measure(stream):
    h = hashlib.sha256(); size = 0
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        size += len(block); h.update(block)
    return size, h.hexdigest()
def disk_reader(root):
    root = Path(root).resolve(strict=True); need(root.is_dir(), "artifact root must be a directory")
    def read(name):
        p = Path(name)
        need(not p.is_absolute() and ".." not in p.parts, "relative path required")
        p = (root / p).resolve(strict=True)
        need(p.is_relative_to(root) and stat.S_ISREG(p.stat().st_mode), "not an artifact")
        with p.open("rb") as f:
            a = os.fstat(f.fileno()); need(stat.S_ISREG(a.st_mode), "not regular file")
            n, sha = measure(f); b = os.fstat(f.fileno())
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
        need(stamp(a) == stamp(b) and n == a.st_size, "file changed")
        return n, sha, (a.st_dev, a.st_ino)
    return read
def subject(policy, artifacts):
    payload = {"policy": policy, "artifacts": sorted(artifacts, key=lambda a: a["role"])}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
def gate(p, m, read):
    need(isinstance(p, dict), "policy must be an object")
    roles, groups, check_ids = p["roles"], p["groups"], p["checks"]
    need(isinstance(roles, dict) and roles and all(named(r) for r in roles),
         "roles must be a nonempty object of named roles")
    need(isinstance(groups, dict) and groups and
         all(named(g) and isinstance(v, dict) for g, v in groups.items()),
         "groups must be a nonempty object of named budgets")
    need(isinstance(check_ids, list) and all(named(k) for k in check_ids),
         "checks must be a list of named IDs")
    checks = set(check_ids)
    need(MANDATORY <= checks and any(g is not None for g in roles.values()), "incomplete policy")
    need(len(checks) == len(check_ids), "duplicate policy check")
    need(all(g is None or (named(g) and g in groups) for g in roles.values()), "unknown role group")
    need(isinstance(m, dict) and isinstance(m.get("artifacts"), list)
         and isinstance(m.get("results"), list), "manifest artifacts/results must be arrays")
    used = dict.fromkeys(groups, 0); seen = set(); files = set()
    for a in m["artifacts"]:
        need(isinstance(a, dict) and named(a.get("role")) and named(a.get("path")), "invalid artifact entry")
        r, g = a["role"], roles.get(a["role"])
        need(r in roles and r not in seen, "unknown or duplicate role")
        seen.add(r); n, sha, key = read(a["path"])
        need(key not in files, "duplicate artifact inode"); files.add(key)
        digest = a["sha256"]
        need(nat(a["bytes"]) and isinstance(digest, str)
             and (n, sha) == (a["bytes"], digest.lower()), "size/SHA mismatch")
        b = a["allocated"]; need(nat(b), "invalid allocation")
        if g is None: need(b == 0, "archive not a partition")
        else:
            need(g in groups and b >= n, "invalid partition allocation")
            used[g] += b
    need(seen == set(roles), "missing required artifact")
    for g, v in groups.items():
        limit, reserve = v["limit"], v["reserve"]
        need(nat(limit) and nat(reserve) and reserve <= limit, "invalid group budget")
        need(used[g] <= limit - reserve, "budget overflow: " + g)
    token = subject(p, m["artifacts"]); done = set()
    for t in m["results"]:
        need(isinstance(t, dict) and named(t.get("id")), "invalid result entry")
        k = t["id"]; need(k in checks and k not in done, "unexpected/duplicate result")
        need(t["status"] == "PASS", "required result not PASS: " + k)
        need(t["subject"] == token and isinstance(t["evidence"], str) and t["evidence"].strip(), "unbound evidence")
        done.add(k)
    need(done == checks, "missing mandatory result")
    return {"decision": "PASS", "subject": token, "allocated_by_group": used}

def load_json(filename):
    with Path(filename).open("rb") as f:
        raw = f.read(4 * 1024 * 1024 + 1)
    need(len(raw) <= 4 * 1024 * 1024, "receipt exceeds 4 MiB")
    return json.loads(raw, object_pairs_hook=unique_pairs)

def selftest():
    data = {"system.img": b"abcd", "vendor.img": b"xyz", "ota.zip": b"demo"}
    def read(n): return (*measure(io.BytesIO(data[n])), n)
    p = {"groups": {"g": {"limit": 16, "reserve": 4}}, "roles": {"system": "g", "vendor": "g", "ota": None}, "checks": sorted(MANDATORY)}
    a = [{"role": r, "path": name, "bytes": read(name)[0], "sha256": read(name)[1], "allocated": b}
         for r, name, b in [("system", "system.img", 8), ("vendor", "vendor.img", 4), ("ota", "ota.zip", 0)]]
    m = {"artifacts": a, "results": [{"id": k, "status": "PASS", "subject": subject(p,a), "evidence": "synthetic"} for k in sorted(MANDATORY)]}
    need(gate(p, m, read)["allocated_by_group"] == {"g": 12}, "fit case failed")
    def rejects(label, change, reason):
        bad = copy.deepcopy(m); change(bad)
        try: gate(p, bad, read)
        except ValueError as e: need(reason in str(e), label + ": " + str(e))
        else: raise AssertionError(label + " falsely passed")
    rejects("overflow", lambda x: x["artifacts"][1].update(allocated=8), "budget overflow")
    rejects("SHA", lambda x: x["artifacts"][0].update(sha256="0"*64), "size/SHA")
    rejects("missing", lambda x: x["results"].pop(), "missing mandatory result")
    rejects("duplicate", lambda x: x["artifacts"].append(x["artifacts"][0]), "duplicate role")
    for status in ("UNKNOWN", "NOT_RUN", "BLOCKED", "FAIL", "SKIP", "N/A"):
        rejects(status, lambda x: x["results"][0].update(status=status), "not PASS")
    rejects("stale", lambda x: x["results"][0].update(subject="stale"), "unbound evidence")
    print("PASS synthetic: fit; 11 invalid cases rejected")
if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--selftest"]: selftest()
        elif len(sys.argv) == 4 and sys.argv[1] == "--subject":
            p, m = [load_json(f) for f in sys.argv[2:4]]
            print(subject(p, m["artifacts"]))
        else:
            need(len(sys.argv) == 4, "usage: gate.py POLICY.json MANIFEST.json ARTIFACT_ROOT")
            p, m = [load_json(f) for f in sys.argv[1:3]]
            print(json.dumps(gate(p, m, disk_reader(sys.argv[3])), indent=2))
    except (ValueError, OSError, KeyError, TypeError) as e:
        sys.exit("REJECT: " + str(e))
