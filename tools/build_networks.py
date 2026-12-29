"""Makes detection/networks.npz, the offline list of who owns which internet address.

You only need this to refresh the list (owners change every month). Download the two packages from
the npm registry, unpack them, and run:

    python tools/build_networks.py <asn-ipv4-num.csv> <geo-whois-asn-country-ipv4-num.csv>

Sources, both CC BY 4.0, packed by github.com/sapics/ip-location-db:
    @ip-location-db/asn                     network owners: RouteViews and DB-IP (https://db-ip.com)
    @ip-location-db/geo-whois-asn-country   countries: NRO, the organisation of the address registries
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

OUT = Path(__file__).parent.parent / "detection" / "networks.npz"


def main(owners_csv: str, countries_csv: str):
    owners = pd.read_csv(owners_csv, header=None, names=["start", "end", "asn", "owner"], keep_default_na=False)
    countries = pd.read_csv(countries_csv, header=None, names=["start", "end", "country"], keep_default_na=False)
    names = owners.drop_duplicates("asn").sort_values("asn")
    np.savez_compressed(
        OUT, net_start=owners["start"].to_numpy("uint32"), net_end=owners["end"].to_numpy("uint32"),
        net_asn=owners["asn"].to_numpy("uint32"), asn=names["asn"].to_numpy("uint32"),
        owner=np.array("\n".join(names["owner"].str.replace("\n", " "))),
        country_start=countries["start"].to_numpy("uint32"), country_end=countries["end"].to_numpy("uint32"),
        country=np.array("".join(countries["country"].str.pad(2))))
    print(f"Saved {OUT}: {len(owners):,} networks of {len(names):,} owners, {OUT.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main(*sys.argv[1:])
