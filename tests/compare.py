"""Compares verify-archive with other programs on randomly changed archives.

An archive that verify-archive has no doubt about must look the same to every program: the same
names, kinds and sizes. Run from the project folder:

    FUZZ_KEEP=<empty folder> FUZZ_ROUNDS=300000 cargo test --release --test fuzz
    python tests/compare.py <that folder> [tar, bsdtar ...]
"""
import collections, io, os, re, subprocess, sys, tarfile, zipfile
from concurrent.futures import ThreadPoolExecutor

folder, programs = sys.argv[1], sys.argv[2:]


def ours(path):
    out = []
    for line in open(path, encoding="utf8").read().split("\n")[:-1]:
        kind, size, name = re.fullmatch(r"(File|Folder|Special|Link\(.*?\)|HardLink\(.*?\)) (None|Some\(\d+\)) (.*)", line).groups()
        out.append((kind.split("(")[0], int(re.sub(r"\D", "", size) or 0), name.rstrip("/")))
    return out


def escape(name):
    """As Rust writes it, for the letters the seeds have."""
    return name.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def python(data):
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            bad = z.testzip()
            assert bad is None, bad
            out = []
            for i in z.infolist():
                link = i.external_attr >> 16 & 0o170000 == 0o120000
                kind = "Link" if link else "Folder" if i.is_dir() else "File"
                out.append((kind, i.file_size, escape(i.filename).rstrip("/")))
            return out
    kinds = {tarfile.DIRTYPE: "Folder", tarfile.SYMTYPE: "Link", tarfile.LNKTYPE: "HardLink"}
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        out = []
        for m in t.getmembers():
            kind = "File" if m.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE) else kinds.get(m.type, "Special")
            out.append((kind, m.size if kind == "File" else 0, escape(m.name).rstrip("/")))
        return out


def look(name):
    data = open(f"{folder}/{name}.bin", "rb").read()
    mine = ours(f"{folder}/{name}.txt")
    if data[:2] == b"PK" or data[257:262] == b"ustar" or data[:2] in (b"\x1f\x8b", b"BZ", b"\xfd7", b"\x28\xb5"):
        if len(mine) == 1 and mine[0][2] == "inner":
            return "single", None
    else:
        return "other", None
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd", None
    try:
        theirs = python(data)
    except Exception as e:
        return "python refuses", f"{name}: {type(e).__name__} {e}"
    if mine != theirs:
        return "python differs", f"{name}: ours {[x for x in mine if x not in theirs]} theirs {[x for x in theirs if x not in mine]}"
    for program in programs:
        # bsdtar, which is the tar of Windows and macOS, also reads zips.
        if data[:2] != b"PK" or "bsdtar" in program or "System32" in program:
            r = subprocess.run([program, "-tf", f"{folder}/{name}.bin"], capture_output=True)
            count = len(r.stdout.splitlines())
            if count != len(mine):
                return f"{program} differs", f"{name}: {len(mine)} here, {count} there: {r.stderr[:200]}"
    return "same", None


names = sorted({f[:-4] for f in os.listdir(folder)}, key=int)
count, examples = collections.Counter(), collections.defaultdict(list)
with ThreadPoolExecutor(8) as pool:
    for what, why in pool.map(look, names):
        count[what] += 1
        if why:
            examples[what].append(why)
print(dict(count))
for what, list_ in examples.items():
    print(f"\n{what}:")
    for why in list_[:12]:
        print("  ", ascii(why)[:400])
sys.exit(1 if any("differs" in what for what in count) else 0)
