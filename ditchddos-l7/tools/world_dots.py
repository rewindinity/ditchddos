#!/usr/bin/env python3
"""Writes src/panel/assets/js/world.js, the dots of the panel's attack map.

Input is ne_50m_admin_0_countries.geojson of Natural Earth (public domain):
https://github.com/nvkelso/natural-earth-vector/tree/master/geojson

    python3 tools/world_dots.py ne_50m_admin_0_countries.geojson
"""

import json
import sys
from pathlib import Path

COLUMNS = 144
NORTH, SOUTH = 80, -56
OUT = Path(__file__).resolve().parent.parent / "src/panel/assets/js/world.js"
DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
# Robinson projection, every 5 degrees from the equator: parallel length and distance from it.
LENGTH = [1, 0.9986, 0.9954, 0.99, 0.9822, 0.973, 0.96, 0.9427, 0.9216, 0.8962, 0.8679, 0.835,
          0.7986, 0.7597, 0.7186, 0.6732, 0.6213, 0.5722, 0.5322]
HEIGHT = [0, 0.062, 0.124, 0.186, 0.248, 0.31, 0.372, 0.434, 0.4958, 0.5571, 0.6176, 0.6769,
          0.7346, 0.7903, 0.8435, 0.8936, 0.9394, 0.9761, 1]
ASPECT = 0.5072


def between(table, at):
    low = min(int(at), len(table) - 2)
    return table[low] + (table[low + 1] - table[low]) * (at - low)


def project(lon, lat):
    at = abs(lat) / 5
    y = between(HEIGHT, at) * ASPECT / 2 * (1 if lat < 0 else -1)
    return lon / 360 * between(LENGTH, at), y


def unproject(x, y):
    share = abs(y) / (ASPECT / 2)
    low = next(i for i in range(len(HEIGHT) - 1) if HEIGHT[i + 1] >= share)
    at = low + (share - HEIGHT[low]) / (HEIGHT[low + 1] - HEIGHT[low])
    return x * 360 / between(LENGTH, at), at * 5 * (-1 if y > 0 else 1)


def inside(ring, x, y):
    hit = False
    x1, y1 = ring[-1]
    for x2, y2 in ring:
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            hit = not hit
        x1, y1 = x2, y2
    return hit


def shapes(features):
    for feature in features:
        props = feature["properties"]
        code = props["ISO_A2_EH"] if len(props["ISO_A2_EH"]) == 2 else ""
        if code == "AQ" or props["NAME"] == "Antarctica":
            continue
        geometry = feature["geometry"]
        polygons = geometry["coordinates"]
        if geometry["type"] == "Polygon":
            polygons = [polygons]
        boxes = [
            (min(p[0] for p in poly[0]), max(p[0] for p in poly[0]),
             min(p[1] for p in poly[0]), max(p[1] for p in poly[0]), poly)
            for poly in polygons
        ]
        yield code, (props["LABEL_X"], props["LABEL_Y"]), boxes


def main():
    world = list(shapes(json.load(open(sys.argv[1], encoding="utf-8"))["features"]))
    step = 1 / COLUMNS
    top = project(0, NORTH)[1]
    rows = round((project(0, SOUTH)[1] - top) / step)
    cells = {}
    for row in range(rows):
        for column in range(COLUMNS):
            lon, lat = unproject((column + 0.5) * step - 0.5, top + (row + 0.5) * step)
            if abs(lon) > 180:
                continue
            for code, _, boxes in world:
                if any(w <= lon <= e and s <= lat <= n and inside(poly[0], lon, lat)
                       and not any(inside(hole, lon, lat) for hole in poly[1:])
                       for w, e, s, n, poly in boxes):
                    cells[row, column] = code
                    break
    # A country smaller than the grid still gets a dot, at its middle.
    drawn = set(cells.values())
    for code, (lon, lat), _ in world:
        if code and code not in drawn:
            x, y = project(lon, lat)
            place = (int((y - top) / step), int((x + 0.5) / step))
            if cells.get(place, "") == "" or list(cells.values()).count(cells[place]) > 3:
                cells[place] = code

    runs = {}
    for (row, column), code in sorted(cells.items()):
        mine = runs.setdefault(code, [])
        if mine and mine[-1][0] == row and mine[-1][1] + mine[-1][2] == column and mine[-1][2] < 61:
            mine[-1][2] += 1
        else:
            mine.append([row, column, 1])
    lines = [
        "// Made by tools/world_dots.py from Natural Earth (public domain); do not edit by hand.",
        "// Land as a grid of dots per country: runs of four digits in base 62, which are the row, the",
        "// column (two) and how many dots follow. Land without a country code is under \"\".",
        f"export const COLUMNS = {COLUMNS};",
        f"export const ROWS = {rows};",
        "export const LAND = {",
    ]
    for code, mine in sorted(runs.items()):
        text = "".join(DIGITS[r] + DIGITS[c // 62] + DIGITS[c % 62] + DIGITS[n] for r, c, n in mine)
        lines.append(f'  "{code}": "{text}",')
    lines += ["};", ""]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(cells)} dots, {len(runs)} countries, {rows} rows, {OUT.stat().st_size} bytes")


main()
