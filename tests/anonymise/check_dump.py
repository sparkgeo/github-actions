"""Checks an anonymised dump of tests/anonymise/fixtures/schema.sql.

Usage: check_dump.py <anonymised.sql> <geohash precision>
Every masked point must be the centre of the geohash cell of its raw value at
that precision, with SRID 4326 kept; at precision 3 the subject's three
readings and home share one cell. No field may equal a seed value.
"""
import re
import struct
import sys

text = open(sys.argv[1], encoding="utf-8").read()
P = int(sys.argv[2])
B32 = "0123456789bcdefghjkmnpqrstuvwxyz"
# Each user row is checked against its own seed values, so a fake name that happens to be
# the other user's ("Bob" drawn for Jane) is not read as a leak.
# Bob's seed phone (+1 604 555 0199) is left out: it sits in the 555-01## range the mask
# draws from, so a masked row matches it 1 time in 100 (a flaky failure, not a leak).
# Jane's phone, outside that range, still proves the column is replaced.
USER_SEEDS = [
    {"Jane", "Doe", "jane.doe@acme-client.com", "+1 604 731 2222", "130 529 475",
     "Called about billing; lives near Kits Beach"},
    {"Bob", "Example", "bob@example.org", "VIP, prefers email"},
]
SEED_FIELDS = set().union(*USER_SEEDS)
RAW_HOME = [(-123.1565, 49.2733), (-123.1207, 49.2827)]
RAW_EVENTS = [(-123.1565, 49.2733), (-123.1610, 49.2710), (-123.1402, 49.2820)]
RAW_AT = ["2026-10-01 08:00:00+00", "2026-10-01 08:30:00+00", "2026-10-01 09:00:00+00"]


def cell_centre(lon, lat, p):
    """Centre of the geohash cell of (lon, lat) at p characters."""
    lo, la = [-180.0, 180.0], [-90.0, 90.0]
    even = True
    for _ in range(p * 5):
        rng, v = (lo, lon) if even else (la, lat)
        mid = (rng[0] + rng[1]) / 2
        if v >= mid:
            rng[0] = mid
        else:
            rng[1] = mid
        even = not even
    return (lo[0] + lo[1]) / 2, (la[0] + la[1]) / 2


def point(hexwkb):
    """(srid, lon, lat) from hex EWKB of a point."""
    b = bytes.fromhex(hexwkb)
    e = "<" if b[0] == 1 else ">"
    (typ,) = struct.unpack(e + "I", b[1:5])
    off, srid = 5, 0
    if typ & 0x20000000:
        (srid,) = struct.unpack(e + "I", b[5:9])
        off = 9
    assert typ & 0xFF == 1, hex(typ)
    x, y = struct.unpack(e + "dd", b[off:off + 16])
    return srid, x, y


def copy_block(table):
    m = re.search(r"COPY public\.%s \((.*?)\) FROM stdin;\n(.*?)\n\\\.\n" % table, text, re.S)
    assert m, f"no COPY block for {table}"
    cols = [c.strip() for c in m.group(1).split(",")]
    return [dict(zip(cols, ln.split("\t"))) for ln in m.group(2).splitlines()]


def near(a, b):
    return abs(a[0] - b[0]) < 1e-9 and abs(a[1] - b[1]) < 1e-9


users = sorted(copy_block("users"), key=lambda r: int(r["id"]))
events = sorted(copy_block("location_events"), key=lambda r: int(r["id"]))
assert len(users) == 2 and len(events) == 3, (len(users), len(events))
for row, seeds in zip(users, USER_SEEDS):
    hit = seeds.intersection(row.values())
    assert not hit, f"seed value kept: {hit}"
for row in events:
    hit = SEED_FIELDS.intersection(row.values())
    assert not hit, f"seed value kept: {hit}"
for u, raw in zip(users, RAW_HOME):
    assert re.search(r"@example\.(com|net|org)$", u["email"]), u["email"]
    assert re.fullmatch(r"\+1 604 555 01\d{2}", u["phone"]), u["phone"]
    assert u["sin"] == "\\N", u["sin"]
    assert len(u["notes"].split()) >= 10, u["notes"]
    srid, x, y = point(u["home"])
    assert srid == 4326, srid
    assert near((x, y), cell_centre(*raw, P)) and not near((x, y), raw), (u["id"], x, y)
assert [u["plan"] for u in users] == ["pro", "free"], "NOT MASKED column changed"
cells = set()
for e, raw, at in zip(events, RAW_EVENTS, RAW_AT):
    srid, x, y = point(e["geom"])
    assert srid == 4326, srid
    assert near((x, y), cell_centre(*raw, P)) and not near((x, y), raw), (e["id"], x, y)
    assert e["at"].startswith(at[:13]) and e["at"][13:19] == ":00:00", e["at"]
    cells.add((round(x, 9), round(y, 9)))
if P <= 3:
    srid, x, y = point(users[0]["home"])
    assert cells == {(round(x, 9), round(y, 9))}, f"precision {P}: trail and home should share one cell: {cells}"
print(f"dump ok at precision {P}; distinct event cells: {len(cells)}")
