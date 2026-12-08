"""Head copy: double is an equivalent refactor, total changed behaviour."""


def double(x: int) -> int:
    return x + x


def total(a: int, b: int) -> int:
    return a - b


def _hidden(x: int) -> int:
    return x


class Acc:
    def add(self, x: int) -> int:
        return x
