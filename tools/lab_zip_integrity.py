import hashlib, io, zipfile

b = io.BytesIO()
with zipfile.ZipFile(b, "w") as z:
    info = zipfile.ZipInfo("note.txt", (2020, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_STORED
    z.writestr(info, b"own-lab-note-A\n")

good = b.getvalue()
assert good.count(b"own-lab-note-A\n") == 1
bad = good.replace(b"own-lab-note-A\n", b"own-lab-note-B\n")
assert len(good) == len(bad)

with zipfile.ZipFile(io.BytesIO(good)) as z:
    assert z.testzip() is None
with zipfile.ZipFile(io.BytesIO(bad)) as z:
    assert z.namelist() == ["note.txt"]
    assert z.testzip() == "note.txt"

assert hashlib.sha256(good).digest() != hashlib.sha256(bad).digest()
try:
    with zipfile.ZipFile(io.BytesIO(good[:-10])) as z:
        z.testzip()
except zipfile.BadZipFile:
    print("TRUNCATED_REJECTED")
else:
    raise AssertionError("truncated archive accepted")

print("negative controls pass")
