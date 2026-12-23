import os

import aiohttp
import jwt
from aiohttp import web

from admin import admin_app

routes = web.RouteTableDef()


@web.middleware
async def auth(request, handler):
    if request.path == "/open":
        return await handler(request)
    try:
        request["user"] = jwt.decode(request.headers.get("Authorization", "")[7:], os.environ["KEY"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise web.HTTPUnauthorized()
    return await handler(request)


@routes.get("/feed/{symbol}")
async def feed(request):
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    async with aiohttp.ClientSession() as session:
        async with session.ws_connect("wss://prices.internal/stream") as upstream:
            await upstream.send_json({"subscribe": request.match_info["symbol"]})
            async for msg in ws:
                order = msg.json()
                await ws.send_json({"side": order["side"]})
    return ws


async def open_socket(request):
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    await ws.send_str("hello")
    return ws


async def health(request):
    return web.Response(text="ok")


def setup(app):
    app.router.add_get("/open", open_socket)
    app.router.add_get("/health", health)


def make_app():
    app = web.Application(middlewares=[auth])
    app.add_routes(routes)
    setup(app)
    return app


admin_app.add_subapp("/unused", web.Application())
web.run_app(make_app())
