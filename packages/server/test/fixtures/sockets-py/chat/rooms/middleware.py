import os
from urllib.parse import parse_qs

import jwt
from channels.auth import AuthMiddlewareStack


class TokenMiddleware:
    """Fills scope["user"]; whoever sends no valid token goes on as nobody."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        params = parse_qs(scope["query_string"].decode())
        try:
            scope["user"] = jwt.decode(params["token"][0], os.environ["KEY"], algorithms=["HS256"])
        except Exception:
            scope["user"] = None
        return await self.inner(scope, receive, send)


class RejectStrangers:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        token = parse_qs(scope["query_string"].decode()).get("token", [""])[0]
        try:
            scope["claims"] = jwt.decode(token, os.environ["KEY"], algorithms=["HS256"])
        except jwt.InvalidTokenError:
            await send({"type": "websocket.close", "code": 4401})
            return
        return await self.inner(scope, receive, send)


FillUser = TokenMiddleware
TokenStack = lambda inner: TokenMiddleware(AuthMiddlewareStack(inner))
