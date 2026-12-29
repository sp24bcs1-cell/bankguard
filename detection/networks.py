"""Who runs the network behind an internet address? Works offline, from networks.npz.

It finds the NETWORK, never the person. The list says which company got the address. Only that
company can look up which customer used it at a certain second, and it only tells the authorities.
See tools/build_networks.py for the sources.
"""
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv4Address, ip_address
from pathlib import Path

import numpy as np

FILE = Path(__file__).with_name("networks.npz")


@dataclass(frozen=True)
class Network:
    owner: str = ""      # the company that runs the network
    asn: int | None = None  # its number in the internet's routing system
    country: str = ""    # where the address is registered, two letters
    note: str = ""       # why there is no answer


@lru_cache(maxsize=1)
def _tables() -> dict:
    with np.load(FILE) as f:  # allow_pickle stays off: this file can hold numbers and text, no code
        t = {k: f[k] for k in f.files}
    t["owner"] = str(t["owner"]).split("\n")
    t["country"] = str(t["country"])
    return t


def _find(starts, ends, number: int) -> int | None:
    i = int(np.searchsorted(starts, number, side="right")) - 1
    return i if i >= 0 and number <= ends[i] else None


@lru_cache(maxsize=4096)
def look_up(text: str) -> Network:
    try:
        address = ip_address(text.strip())
    except ValueError:
        return Network(note="This is not an internet address.")
    if not isinstance(address, IPv4Address):
        return Network(note="Only the older kind of address (IPv4) is in the offline list.")
    if not address.is_global:
        return Network(note="This address is private or reserved. It does not exist on the public internet.")
    t, number = _tables(), int(address)
    net, land = _find(t["net_start"], t["net_end"], number), _find(t["country_start"], t["country_end"], number)
    country = t["country"][2 * land:2 * land + 2].strip() if land is not None else ""
    if net is None:
        return Network(country=country, note="No company announces this address at the moment.")
    asn = int(t["net_asn"][net])
    return Network(t["owner"][int(np.searchsorted(t["asn"], asn))], asn, country)
