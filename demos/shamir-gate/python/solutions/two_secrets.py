def read_share(text: str) -> tuple[int, int, int]:
    x, y, p = text.split(":")
    return int(x), int(y), int(p)


def write_share(x: int, y: int, p: int) -> str:
    return f"{x}:{y}:{p}"


def value_at(points: list[tuple[int, int]], x: int, p: int) -> int:
    """Lagrange interpolation: the value at x of the one polynomial of degree
    below len(points) that passes through all the points, mod p."""
    total = 0
    for i, (xi, yi) in enumerate(points):
        top, bottom = 1, 1
        for j, (xj, _) in enumerate(points):
            if j != i:
                top = top * (x - xj) % p
                bottom = bottom * (xi - xj) % p
        total = (total + yi * top * pow(bottom, -1, p)) % p
    return total


def forge(oracle) -> list[str]:
    info = oracle.info()
    p, missing_x = info["p"], info["missing_x"]
    points = [read_share(share)[:2] for share in info["shares"]]

    answer = []
    for secret in (info["secret_a"], info["secret_b"]):
        # The secret is the value of the polynomial at x = 0, so put it in as one more point.
        # With the two shares you hold that makes three points, and three points fix exactly
        # one polynomial of degree at most 2. It passes through both shares you hold.
        curve = [(0, secret)] + points
        # The missing share is the value of that polynomial at the missing shareholder's x.
        y = value_at(curve, missing_x, p)
        answer.append(write_share(missing_x, y, p))
    return answer
