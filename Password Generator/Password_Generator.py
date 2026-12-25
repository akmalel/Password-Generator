"""Generate strong random passwords using the operating system's secure RNG."""

import argparse
import math
import secrets
import string
import sys
from itertools import combinations

DEFAULT_LENGTH = 20
MIN_LENGTH = 8
AMBIGUOUS = "Il1|O0o`'\""


def build_pools(lower=True, upper=True, digits=True, symbols=string.punctuation,
                exclude_ambiguous=False):
    """Return one string of allowed characters per enabled character type.

    Pass symbols="" to leave symbols out.
    """
    if any(c not in string.punctuation for c in symbols):
        raise ValueError("symbols may only contain ASCII punctuation")

    pools = []
    if lower:
        pools.append(string.ascii_lowercase)
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append("".join(dict.fromkeys(symbols)))  # repeats would skew the odds

    if exclude_ambiguous:
        pools = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in pools]
        if not all(pools):
            raise ValueError("every symbol you chose is an ambiguous character")
    if not pools:
        raise ValueError("at least one character type must be enabled")
    return pools


def generate_password(length=DEFAULT_LENGTH, pools=None):
    """Return a random password with at least one character from every pool."""
    if length < MIN_LENGTH:
        raise ValueError(f"length must be at least {MIN_LENGTH}")
    if pools is None:
        pools = build_pools()

    alphabet = "".join(pools)
    # Redraw the whole password until every type appears. Forcing one of each
    # into place instead would make some passwords more likely than others.
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in pool for c in password) for pool in pools):
            return password


def entropy_bits(length, pools):
    """Return log2 of the number of passwords generate_password can produce."""
    sizes = [len(pool) for pool in pools]
    # Inclusion-exclusion: all strings, minus those missing a type, and so on.
    count = sum(
        (-1) ** r * (sum(sizes) - sum(missing)) ** length
        for r in range(len(sizes) + 1)
        for missing in combinations(sizes, r)
    )
    return math.log2(count)


def _int_at_least(minimum):
    def parse(text):
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}")
        return value
    return parse


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate strong random passwords.")
    parser.add_argument("-l", "--length", type=_int_at_least(MIN_LENGTH),
                        default=DEFAULT_LENGTH,
                        help=f"characters per password (default {DEFAULT_LENGTH}, "
                             f"minimum {MIN_LENGTH})")
    parser.add_argument("-n", "--count", type=_int_at_least(1), default=1,
                        help="how many passwords to generate (default 1)")
    parser.add_argument("--no-lower", action="store_true", help="leave out a-z")
    parser.add_argument("--no-upper", action="store_true", help="leave out A-Z")
    parser.add_argument("--no-digits", action="store_true", help="leave out 0-9")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--no-symbols", action="store_true", help="leave out symbols")
    group.add_argument("--symbols", metavar="CHARS", default=string.punctuation,
                       help="use only these symbols, e.g. --symbols=-_!")
    parser.add_argument("--exclude-ambiguous", action="store_true",
                        help="leave out look-alikes such as l, 1, O and 0")
    parser.add_argument("-s", "--strength", action="store_true",
                        help="also print the strength in bits (to stderr)")
    args = parser.parse_args(argv)

    if not args.symbols:
        parser.error("--symbols needs at least one character; "
                     "use --no-symbols to leave them out")
    try:
        pools = build_pools(
            lower=not args.no_lower,
            upper=not args.no_upper,
            digits=not args.no_digits,
            symbols="" if args.no_symbols else args.symbols,
            exclude_ambiguous=args.exclude_ambiguous,
        )
    except ValueError as error:
        parser.error(str(error))

    for _ in range(args.count):
        print(generate_password(args.length, pools))
    if args.strength:
        print(f"Strength: about {entropy_bits(args.length, pools):.0f} bits each",
              file=sys.stderr)


if __name__ == "__main__":
    main()
