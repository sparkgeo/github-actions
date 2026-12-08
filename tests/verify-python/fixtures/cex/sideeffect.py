"""Fails at import time: CrossHair cannot analyse this file at all (exit 2)."""

import os

DATABASE_URL = os.environ["VERIFY_PYTHON_FIXTURE_UNSET"]


def double(n: int) -> int:
    """post: __return__ >= n"""
    return n * 2
