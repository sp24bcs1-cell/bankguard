"""The middle of each country, used to estimate travel speed between two logins.

countries.csv comes from the open "world-countries" dataset (github.com/mledoze/countries, ODbL 1.0).
"""
import csv
from math import asin, cos, radians, sin, sqrt
from pathlib import Path

with open(Path(__file__).with_name("countries.csv"), encoding="utf-8") as f:
    _ROWS = list(csv.DictReader(f))
COUNTRIES = {row["country"]: (float(row["lat"]), float(row["lon"])) for row in _ROWS}
NAMES = {row["country"]: row["name"] for row in _ROWS}


def country_name(code: str) -> str:
    return NAMES.get(code) or (f"country {code}" if code else "unknown")


def distance_km(a: str, b: str) -> float:
    """Great-circle distance. Unknown countries give 0, so they never raise an alarm by themselves."""
    if a == b or a not in COUNTRIES or b not in COUNTRIES:
        return 0.0
    (lat1, lon1), (lat2, lon2) = COUNTRIES[a], COUNTRIES[b]
    lat1, lon1, lat2, lon2 = map(radians, (lat1, lon1, lat2, lon2))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 6371 * 2 * asin(sqrt(h))
