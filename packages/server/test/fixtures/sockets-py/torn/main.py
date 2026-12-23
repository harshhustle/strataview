import json

import tornado.ioloop
import tornado.web
from tornado.websocket import WebSocketHandler


class Base(WebSocketHandler):
    def get_current_user(self):
        return self.get_secure_cookie("user")


class Room(Base):
    def open(self, room):
        if not self.current_user:
            self.close(code=4401)
            return
        self.room = room

    def on_message(self, message):
        data = json.loads(message)
        self.write_message({"text": data["text"]})


class Named(WebSocketHandler):
    """Takes the caller's word for who they are."""

    def get_current_user(self):
        return self.get_argument("user")

    @tornado.web.authenticated
    async def get(self, *args, **kwargs):
        await super().get(*args, **kwargs)

    def on_message(self, message):
        self.write_message(message)


class Wide(WebSocketHandler):
    def check_origin(self, origin):
        return True

    def open(self):
        pass


app = tornado.web.Application([
    (r"/ws/room/([^/]+)", Room),
    tornado.web.url(r"/ws/named/?", Named),
    (r"/ws/wide", Wide),
])
