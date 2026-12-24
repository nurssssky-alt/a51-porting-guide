import itertools, json, re, sys
from pathlib import Path

FIELDS = {"role", "sha256", "logical_bytes", "coverage"}


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: " + key)
        obj[key] = value
    return obj

def index(rows):
    if not isinstance(rows, list): raise ValueError("expected JSON array")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError("invalid row fields")
        role, digest = row["role"], row["sha256"]
        size, coverage = row["logical_bytes"], row["coverage"]
        if not isinstance(role, str) or not role.strip() or role in result:
            raise ValueError("empty or duplicate role")
        if coverage not in ("OBSERVED", "PARTIAL", "UNKNOWN", "SKIPPED"):
            raise ValueError("invalid coverage")
        if size is not None and (type(size) is not int or size < 0):
            raise ValueError("invalid logical_bytes")
        if coverage == "OBSERVED" and size is None:
            raise ValueError("OBSERVED needs logical_bytes")
        if digest is not None and (not isinstance(digest, str)
                                    or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)):
            raise ValueError("invalid SHA-256")
        result[role] = dict(row, sha256=digest.lower() if digest else None)
    return result

def compare(a, b):
    if not a or not b or any(x["coverage"] != "OBSERVED" for x in (a, b)):
        return "UNKNOWN"
    ha, hb = a["sha256"], b["sha256"]
    equal_size = a["logical_bytes"] == b["logical_bytes"]
    if ha and hb and ha == hb and not equal_size:
        return "UNKNOWN"  # contradictory receipt
    if not equal_size or (ha and hb and ha != hb):
        return "DIFFERENT"
    return "SAME_BYTES" if ha and hb else "SAME_SIZE_UNVERIFIED"

def read_receipt(filename):
    with Path(filename).open("rb") as f:
        raw = f.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024: raise ValueError("receipt exceeds 4 MiB")
    return index(json.loads(raw, object_pairs_hook=unique_pairs))

def self_test():
    def row(size, digest, coverage="OBSERVED"):
        return index([dict(role="sample", logical_bytes=size,
                           sha256=digest, coverage=coverage)])["sample"]
    h1, h2 = "a" * 64, "b" * 64
    a = row(10, h1)
    cases = [(a, row(10, h1), "SAME_BYTES"),
             (a, row(10, None), "SAME_SIZE_UNVERIFIED"),
             (a, row(10, h2), "DIFFERENT"),
             (a, row(11, None), "DIFFERENT"),
             (a, row(None, None, "PARTIAL"), "UNKNOWN"),
             (a, row(11, h1), "UNKNOWN")]
    for left, right, expected in cases:
        got = compare(left, right)
        if got != expected: raise AssertionError((expected, got))
    if compare(a, None) != "UNKNOWN": raise AssertionError("missing row")
    try:
        index([a, a])
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate role accepted")
    print("7/7 PASS (coverage/missing row tested together)")

def main(files):
    if files == ["--self-test"]: return self_test()
    if len(files) not in (2, 3): raise SystemExit("use X.json Y.json [Z.json] or --self-test")
    try:
        tables = [read_receipt(p) for p in files]
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc))
    for (i, a), (j, b) in itertools.combinations(enumerate(tables), 2):
        for role in sorted(a.keys() | b.keys()):
            print(json.dumps({"pair": f"{'XYZ'[i]}/{'XYZ'[j]}", "role": role,
                              "status": compare(a.get(role), b.get(role))},
                             ensure_ascii=False))

if __name__ == "__main__":
    main(sys.argv[1:])
