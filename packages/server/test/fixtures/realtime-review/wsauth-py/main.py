import os
from fastapi import FastAPI, WebSocket
from keys import lookup
app = FastAPI()

@app.websocket("/a")
async def a(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if token != os.environ["TOKEN"]:
        await websocket.close(code=1008)
        return
    await websocket.accept()

@app.websocket("/b")
async def b(websocket: WebSocket):
    await websocket.accept()
    token = websocket.query_params.get("token")
    if not token:
        await websocket.close()

@app.websocket("/c")
async def c(websocket: WebSocket):
    user = await lookup(websocket.headers.get("authorization"))
    if user is None:
        await websocket.close()
