from flask import Flask
from flask_login import current_user
from flask_socketio import Namespace, SocketIO, emit

app = Flask(__name__)
socketio = SocketIO(app)


@app.post("/api/announce")
def announce():
    socketio.emit("announcement", {"text": "hello"}, namespace="/chat")
    return "", 204


@socketio.on("connect", namespace="/chat")
def connected():
    if not current_user.is_authenticated:
        return False


@socketio.on("disconnect", namespace="/chat")
def gone():
    pass


@socketio.on("send message", namespace="/chat")
def on_message(data):
    emit("message", {"text": data["text"], "room": data.get("room")}, broadcast=True)


class Admin(Namespace):
    def on_kick(self, data):
        self.emit("kicked", {"user": data["user"]})


socketio.on_namespace(Admin("/admin"))
