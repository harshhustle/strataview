import json
import os

import jwt
import requests
from fastapi import Depends, FastAPI, WebSocket, WebSocketException

app = FastAPI()


async def current_user(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if not token:
        raise WebSocketException(code=1008)
    return jwt.decode(token, os.environ["JWT_KEY"], algorithms=["HS256"])["sub"]


async def any_token(websocket: WebSocket):
    if not websocket.query_params.get("token"):
        raise WebSocketException(code=1008)


@app.get("/health")
def health():
    return {"ok": True}


@app.websocket("/ws/rooms/{room}")
async def room_socket(websocket: WebSocket, room: str, user: str = Depends(current_user)):
    await websocket.accept()
    while True:
        data = await websocket.receive_json()
        requests.post("http://moderation/api/check", json={"text": data["text"]})
        await websocket.send_json({"room": room, "text": data["text"], "reply_to": data.get("reply_to")})


@app.websocket("/ws/open")
async def open_socket(websocket: WebSocket):
    await websocket.accept()
    msg = json.loads(await websocket.receive_text())
    await websocket.send_text(msg["name"])


@app.websocket("/ws/present")
async def present_socket(websocket: WebSocket, token: str = Depends(any_token)):
    await websocket.accept()
