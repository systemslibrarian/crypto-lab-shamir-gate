def read_share(text: str) -> tuple[int, int, int]:
    x, y, p = text.split(":")
    return int(x), int(y), int(p)


def recover(oracle) -> int:
    info = oracle.info()
    p = info["p"]
    points = [read_share(share)[:2] for share in info["shares"]]

    # Lagrange interpolation at x = 0. Each share gets a weight: the product of
    # (0 - xj) / (xi - xj) over the other shares. The weights depend only on the x values.
    secret = 0
    for i, (xi, yi) in enumerate(points):
        top, bottom = 1, 1
        for j, (xj, _) in enumerate(points):
            if j != i:
                top = top * (0 - xj) % p
                bottom = bottom * (xi - xj) % p
        # Dividing by "bottom" mod p means multiplying by its inverse, pow(bottom, -1, p).
        secret = (secret + yi * top * pow(bottom, -1, p)) % p
    return secret
