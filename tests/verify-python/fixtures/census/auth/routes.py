"""Web handlers on a high-risk path: route and permission decorators are not contracts."""

from fastapi import APIRouter
from flask_principal import Permission

router = APIRouter()
perm = Permission()


@router.post("/login")
def login(user: str) -> str:
    return user


@perm.require()
def admin(user: str) -> str:
    return user
