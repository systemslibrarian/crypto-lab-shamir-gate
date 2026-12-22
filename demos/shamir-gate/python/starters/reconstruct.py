def read_share(text: str) -> tuple[int, int, int]:
    """Turn a share text "x:y:p" into three whole numbers."""
    x, y, p = text.split(":")
    return int(x), int(y), int(p)


def recover(oracle) -> int:
    info = oracle.info()
    p = info["p"]
    points = [read_share(share)[:2] for share in info["shares"]]
    print("you hold the shares (x, y):", points)

    # TODO: return the secret, which is the value of the polynomial at x = 0.
    # All arithmetic is mod p. pow(d, -1, p) is the number that undoes "times d" mod p.
    # For now this returns 0, which is the secret in only 1 game in p.
    return 0
