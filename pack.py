#!/usr/bin/env python3
"""Stage one Japan v4 snapshot locally. Verify and pack an extracted snapshot."""
import argparse
import csv
import datetime
import gzip
import hashlib
import json
from pathlib import Path


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def require(test, message):
    if not test:
        raise ValueError(message)


def stage(src, out):
    stamp = (src / "date.txt").read_text().strip()
    day = datetime.date.fromisoformat(stamp)
    age = (datetime.datetime.now(datetime.timezone.utc).date() - day).days
    require(0 <= age < 30 and day.isoformat() == stamp, "invalid snapshot")
    out.mkdir(parents=True, exist_ok=False)
    parts = out / "parts"
    parts.mkdir()
    tiles, slices = {}, {}
    part = bytearray()
    sizes = []
    def flush():
        if part:
            (parts / str(len(sizes))).write_bytes(part)
            sizes.append(len(part))
            part.clear()
    with (src / "compact.csv").open() as stats:
        for record in csv.DictReader(stats):
            r, c, n, edges, size, compressed = map(int, (record[k] for k in ("row","col","nodes","edges","bytes","gzip")))
            key = f"{r}-{c}"
            require(key not in tiles and 2000 <= r <= 4600 and 12200 <= c <= 15400
                    and r % 10 == c % 10 == 0, "invalid tile")
            source = src / "compact" / (key + ".test.gz")
            require(source.stat().st_size == compressed and 64 < size <= 4_194_304, "size mismatch")
            # Trial byte prefix was random. It must never be distributed as a signature.
            with gzip.open(source, "rb") as stream:
                raw = stream.read(size+1)
            require(len(raw) == size, "length mismatch")
            raw = raw[64:]
            h = json.loads(raw.split(b"\n", 1)[0])
            require(h["tile"] == key and h["version"] == 4 and h["snapshot"] == stamp
                    and h["nodes"] == n and 1 < n <= 300000 and 0 < h["pairs"] <= 600000
                    and h["pairs"] <= edges <= 2*h["pairs"] and "OpenStreetMap" in h["source"], key)
            data = gzip.compress(raw, compresslevel=6, mtime=0)
            require(len(data) <= 1500000, "large tile")
            if len(part) + len(data) > 1500000:
                flush()
            slices[key] = [len(sizes),len(part),len(data)]
            tiles[key] = hashlib.sha256(raw).hexdigest()
            part.extend(data)
    flush()
    require(len(tiles) >= 4500 and len(tiles) == len(list((src / "compact").glob("*.test.gz"))), "incomplete source")
    require(len(sizes) <= 250 and sum(sizes) <= 330000000, "exceeds release budget")
    manifest = encode(dict(version=4, snapshot=stamp, tiles=tiles))
    layout = encode(slices)
    # Include exact compressed representation in the revision so re-packing never
    # overwrites active offsets (different zlib versions can produce different bytes).
    digest = hashlib.sha256(layout.encode())
    for i in range(len(sizes)):
        digest.update((parts / str(i)).read_bytes())
    catalog = json.loads(manifest)
    catalog["layout"] = digest.hexdigest()
    manifest = encode(catalog)
    revision = hashlib.sha256(manifest.encode()).hexdigest()
    (out / "manifest").write_bytes(manifest.encode())
    (out / "index").write_text(layout)
    print(stamp, revision, len(tiles), len(sizes), sum(sizes))


if __name__ == "__main__":
    stage(Path("raw"), Path("packed"))
