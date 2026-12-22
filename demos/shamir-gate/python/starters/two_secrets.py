def read_share(text: str) -> tuple[int, int, int]:
    """Turn a share text "x:y:p" into three whole numbers."""
    x, y, p = text.split(":")
    return int(x), int(y), int(p)


def write_share(x: int, y: int, p: int) -> str:
    """Turn three whole numbers into a share text "x:y:p"."""
    return f"{x}:{y}:{p}"


def forge(oracle) -> list[str]:
    info = oracle.info()
    p, missing_x = info["p"], info["missing_x"]
    points = [read_share(share)[:2] for share in info["shares"]]
    print("you hold the shares (x, y):", points)
    print("the missing shareholder is x =", missing_x)
    print("secret_a =", info["secret_a"], "and secret_b =", info["secret_b"])

    # TODO: find the value y of the missing share such that the two shares you hold and
    # (missing_x, y) reconstruct to secret_a. Then do the same for secret_b.
    # All arithmetic is mod p. pow(d, -1, p) is the number that undoes "times d" mod p.
    # For now both shares are the same (y = 0). They give one secret, so they cannot fit two.
    share_a = write_share(missing_x, 0, p)
    share_b = write_share(missing_x, 0, p)
    return [share_a, share_b]  # a list in square brackets: the share for secret_a, then for secret_b
