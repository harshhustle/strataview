import os

from starlette.applications import Starlette
from starlette.authentication import requires
from starlette.endpoints import WebSocketEndpoint
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.websockets import WebSocket

from db import find_user


class Echo(WebSocketEndpoint):
    encoding = "json"

    async def on_connect(self, websocket):
        user = await find_user(websocket.query_params.get("token"))
        if user is None:
            await websocket.close(code=1008)
            return
        await websocket.accept()

    async def on_receive(self, websocket, data):
        await websocket.send_json({"text": data["text"]})


class Open(WebSocketEndpoint):
    async def on_receive(self, websocket, data):
        await websocket.send_text(data["name"])


@requires("authenticated")
async def private(websocket: WebSocket):
    await websocket.accept()


async def late(websocket: WebSocket):
    await websocket.accept()
    while True:
        msg = await websocket.receive_json()
        if msg["token"] != os.environ["TOKEN"]:
            await websocket.close()


chat = [WebSocketRoute("/echo", Echo), WebSocketRoute("/open", endpoint=Open)]
app = Starlette(routes=[
    Mount("/chat", routes=chat),
    Mount("/v1", routes=[WebSocketRoute("/private", private)]),
    WebSocketRoute("/late", late),
])
