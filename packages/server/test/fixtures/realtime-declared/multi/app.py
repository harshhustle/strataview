from flask import Flask

app = Flask(__name__)


@app.get("/api/status")
def status():
    return {}
