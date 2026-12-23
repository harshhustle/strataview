import json

import requests
from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer, AsyncWebsocketConsumer, WebsocketConsumer

from .models import Message


class ChatConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        self.user = self.scope["user"]
        if self.user.is_anonymous:
            await self.close()
            return
        self.room = self.scope["url_route"]["kwargs"]["room"]
        await self.channel_layer.group_add(self.room, self.channel_name)
        await self.accept()

    async def receive(self, text_data=None, bytes_data=None):
        data = json.loads(text_data)
        await self.save(data["text"])
        requests.post("http://moderation/api/check", json={"text": data["text"]})
        await self.channel_layer.group_send(self.room, {"type": "chat.message", "text": data["text"]})

    async def chat_message(self, event):
        await self.send(text_data=json.dumps({"text": event["text"]}))

    @database_sync_to_async
    def save(self, text):
        Message.objects.create(room=self.room, text=text)


class LobbyConsumer(AsyncJsonWebsocketConsumer):
    """The session is loaded around it and nobody looks at it."""

    async def connect(self):
        await self.accept()

    async def receive_json(self, content):
        rows = await database_sync_to_async(self.recent)(content["room"])
        await self.send_json({"rows": rows})

    def recent(self, room):
        return list(Message.objects.filter(room=room))


class TruthyConsumer(WebsocketConsumer):
    """An anonymous user is an object too, so this turns nobody away."""

    def connect(self):
        if not self.scope["user"]:
            self.close()
            return
        self.accept()


class HalfConsumer(WebsocketConsumer):
    def connect(self):
        if self.scope["user"].is_authenticated:
            self.accept()


class FeedConsumer(WebsocketConsumer):
    def connect(self):
        self.accept()


class AuditConsumer(WebsocketConsumer):
    def connect(self):
        self.accept()


class StaffConsumer(WebsocketConsumer):
    def connect(self):
        user = self.scope.get("user")
        if user is None or not user.is_authenticated:
            self.close()
        else:
            self.accept()
