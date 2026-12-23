import os
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Query, WebSocket, WebSocketException
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

from db import get_session

app = FastAPI()
oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def claims(token: str = Query(...)):
    try:
        return jwt.decode(token, os.environ["KEY"], algorithms=["HS256"])
    except JWTError:
        raise WebSocketException(code=1008)


def soft_claims(token: str = Query(None)):
    try:
        return jwt.decode(token, os.environ["KEY"], algorithms=["HS256"])
    except JWTError:
        return None


def peek(token: str = Query(...)):
    return jwt.decode(token, options={"verify_signature": False})


def member(user: dict = Depends(claims)):
    return user["sub"]


Member = Annotated[str, Depends(member)]
router = APIRouter(prefix="/r", dependencies=[Depends(claims)])


@router.websocket("/inherited")
async def inherited(ws: WebSocket):
    await ws.accept()


@app.websocket("/chain")
async def chain(ws: WebSocket, who: Member):
    await ws.accept()


@app.websocket("/soft")
async def soft(ws: WebSocket, user=Depends(soft_claims)):
    await ws.accept()


@app.websocket("/soft-checked")
async def soft_checked(ws: WebSocket, user=Depends(soft_claims)):
    if user is None:
        await ws.close(code=1008)
        return
    await ws.accept()


@app.websocket("/peek")
async def peeked(ws: WebSocket, user=Depends(peek)):
    await ws.accept()


@app.websocket("/db")
async def db_only(ws: WebSocket, db=Depends(get_session)):
    await ws.accept()


@app.websocket("/bearer")
async def bearer(ws: WebSocket, token=Depends(oauth2)):
    await ws.accept()


@app.websocket("/blocked")
async def blocked(ws: WebSocket):
    """A block list: an unknown token gets in."""
    if await is_revoked(ws.query_params.get("token")):
        await ws.close()
        return
    await ws.accept()


app.include_router(router)
