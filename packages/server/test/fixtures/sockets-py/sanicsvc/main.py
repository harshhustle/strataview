import os

from sanic import Blueprint, Sanic
from sanic.response import json

app = Sanic("quotes")
bp = Blueprint("private", url_prefix="/private")


@bp.middleware("request")
async def key(request):
    if request.headers.get("x-api-key") != os.environ["API_KEY"]:
        return json({"error": "unauthorized"}, status=401)


@app.websocket("/feed")
async def feed(request, ws):
    while True:
        await ws.send(await ws.recv())


@bp.websocket("/orders/<account:str>")
async def orders(request, ws):
    await ws.send("ready")


async def added(request, ws):
    await ws.send("x")


app.add_websocket_route(added, "/added")
app.blueprint(bp)
