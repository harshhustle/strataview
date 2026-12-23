from channels.auth import AuthMiddlewareStack
from channels.routing import ProtocolTypeRouter, URLRouter
from channels.security.websocket import AllowedHostsOriginValidator
from django.core.asgi import get_asgi_application
from django.urls import path

import rooms.routing
from rooms.middleware import FillUser, RejectStrangers, TokenStack
from rooms.consumers import AuditConsumer, FeedConsumer, StaffConsumer

application = ProtocolTypeRouter({
    "http": get_asgi_application(),
    "websocket": AllowedHostsOriginValidator(
        AuthMiddlewareStack(
            URLRouter([
                path("ws/", URLRouter(rooms.routing.websocket_urlpatterns)),
                path("ws/feed/", TokenStack(FeedConsumer.as_asgi())),
                path("ws/audit/", RejectStrangers(AuditConsumer.as_asgi())),
                path("ws/staff/", FillUser(StaffConsumer.as_asgi())),
            ])
        )
    ),
})
