import os
import jwt
from flask import Flask, session, request
from flask_socketio import SocketIO, emit, disconnect

app = Flask(__name__)
socketio = SocketIO(app)


@socketio.on('connect', namespace='/chat')
def on_connect(auth):
    session['room'] = auth['room']


@socketio.on('say', namespace='/chat')
def say(data):
    emit('said', data['text'], broadcast=True)


@socketio.on('connect', namespace='/key')
def key_connect(auth):
    if auth['token'] != os.environ['TOKEN']:
        return False


@socketio.on('say', namespace='/key')
def key_say(data):
    emit('said', data['text'], broadcast=True)
