package com.acme.chat;

import java.security.Principal;
import org.springframework.messaging.handler.annotation.DestinationVariable;
import org.springframework.messaging.handler.annotation.MessageMapping;
import org.springframework.stereotype.Controller;

@Controller
public class ChatController {
    @MessageMapping("/rooms/{room}/say")
    public void say(@DestinationVariable String room, ChatMessage message, Principal who) {
    }
}
