import json, struct, sys
# Natural Earth GeoJSON -> rings of (lon, lat) in hundredths of a degree, little endian.
out_path, inputs = sys.argv[1], sys.argv[2:]
rings = []
for path in inputs:
    for feature in json.load(open(path, encoding="utf-8"))["features"]:
        g = feature["geometry"]
        polys = [g["coordinates"]] if g["type"] == "Polygon" else g["coordinates"]
        for poly in polys:
            for ring in poly:
                pts = []
                for lon, lat in (c[:2] for c in ring):
                    p = (round(lon * 100), round(lat * 100))
                    if not pts or p != pts[-1]:
                        pts.append(p)
                if len(pts) >= 4:
                    rings.append(pts)
with open(out_path, "wb") as f:
    f.write(struct.pack("<I", len(rings)))
    for r in rings:
        f.write(struct.pack("<I", len(r)))
        for p in r:
            f.write(struct.pack("<hh", *p))
print(len(rings), "rings", sum(map(len, rings)), "points")
