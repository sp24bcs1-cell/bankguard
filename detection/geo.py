"""Approximate capital-city coordinates, used to estimate travel speed between two logins."""
from math import asin, cos, radians, sin, sqrt

COUNTRIES = {
    "PK": (33.7, 73.1), "AE": (24.5, 54.4), "SA": (24.7, 46.7), "QA": (25.3, 51.5),
    "TR": (39.9, 32.9), "GB": (51.5, -0.1), "DE": (52.5, 13.4), "US": (38.9, -77.0),
    "CN": (39.9, 116.4), "RU": (55.8, 37.6), "NG": (9.1, 7.4), "BR": (-15.8, -47.9),
    "VN": (21.0, 105.8), "NL": (52.4, 4.9),
}


def distance_km(a: str, b: str) -> float:
    """Great-circle distance. Unknown countries give 0, so they never raise an alarm by themselves."""
    if a == b or a not in COUNTRIES or b not in COUNTRIES:
        return 0.0
    (lat1, lon1), (lat2, lon2) = COUNTRIES[a], COUNTRIES[b]
    lat1, lon1, lat2, lon2 = map(radians, (lat1, lon1, lat2, lon2))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 6371 * 2 * asin(sqrt(h))
