package com.acme.chat;

import jakarta.websocket.OnMessage;
import jakarta.websocket.OnOpen;
import jakarta.websocket.Session;
import jakarta.websocket.server.PathParam;
import jakarta.websocket.server.ServerEndpoint;

@ServerEndpoint("/presence/{user}")
public class PresenceEndpoint {
    @OnOpen
    public void open(Session session) {
    }

    @OnMessage
    public void onMessage(Session session, String text, @PathParam("user") String user) {
    }
}
