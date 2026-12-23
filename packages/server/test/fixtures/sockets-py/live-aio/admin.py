import os

from aiohttp import web


async def tail(request):
    if request.query.get("token") != os.environ["ADMIN_TOKEN"]:
        return web.Response(status=403)
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    return ws


async def loose(request):
    token = request.query.get("token")
    if token and token != os.environ["ADMIN_TOKEN"]:
        return web.Response(status=403)
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    return ws


admin_app = web.Application()
admin_app.add_routes([web.get("/tail", tail), web.get("/loose", loose)])
