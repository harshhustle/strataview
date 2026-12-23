package com.acme.console;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public abstract class BaseServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) {
        handle(req, resp);
    }

    protected abstract void handle(HttpServletRequest req, HttpServletResponse resp);
}
