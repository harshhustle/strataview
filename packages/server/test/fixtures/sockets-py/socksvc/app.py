import json
import os

from flask import Blueprint, Flask, abort, request, session
from flask_login import login_required
from flask_sock import Sock

from store import save

app = Flask(__name__)
sock = Sock(app)
staff = Blueprint("staff", __name__, url_prefix="/staff")


@staff.before_request
def staff_only():
    if "user_id" not in session:
        abort(401)


@sock.route("/echo")
def echo(ws):
    while True:
        data = json.loads(ws.receive())
        ws.send(data["text"])


@sock.route("/mine")
@login_required
def mine(ws):
    ws.send("hi")


@login_required
@sock.route("/unwrapped")
def unwrapped(ws):
    """The decorator above the route wraps nothing that is registered."""
    ws.send("hi")


@sock.route("/tail", bp=staff)
def tail(ws):
    ws.send("log")


@sock.route("/kept")
def kept(ws):
    token = request.args.get("token")
    if not save(token):
        ws.close()
        return
    ws.send("ok")


@sock.route("/maybe")
def maybe(ws):
    if os.environ.get("AUTH") == "on":
        if request.args.get("token") != os.environ["TOKEN"]:
            ws.close()
            return
    ws.send("ok")


@sock.route("/visited")
def visited(ws):
    session["visits"] = session.get("visits", 0) + 1
    if request.cookies.get("lang"):
        ws.send("ok")


app.register_blueprint(staff)
