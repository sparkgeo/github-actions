def changed(x: int) -> int:
    return x


def untouched(x: int) -> int:
    return x


class Box:
    def open(self) -> bool:
        return True

    def close(self) -> bool:
        return False
