"""Recover the feed UUID before correcting an advisory's platform, module or title."""

import argparse
from uuid import NAMESPACE_URL, UUID, uuid5


def advisory_id(platform: str, module: str, title: str) -> UUID:
    title = " ".join(title.split())
    return uuid5(NAMESPACE_URL, f"https://github.com/sansecio/magevulndb/{platform}/{module}#{title}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("m1", "m2"))
    parser.add_argument("module", help="Registered module name or ? for an unknown module")
    parser.add_argument("title", help="Original advisory title")
    args = parser.parse_args()
    if not args.module.strip() or not args.title.strip():
        parser.error("module and title must not be empty")
    print(advisory_id(args.platform, args.module, args.title))


if __name__ == "__main__":
    main()
