from django.urls import path, re_path

from . import consumers

websocket_urlpatterns = [
    re_path(r"^chat/(?P<room>\w+)/$", consumers.ChatConsumer.as_asgi()),
    path("lobby/<str:name>/", consumers.LobbyConsumer.as_asgi()),
    path("truthy/", consumers.TruthyConsumer.as_asgi()),
    path("half/", consumers.HalfConsumer.as_asgi()),
]
