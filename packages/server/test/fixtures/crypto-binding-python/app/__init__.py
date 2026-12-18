from flask import Flask
from .routes.accounts import bp as accounts_bp

app = Flask(__name__)
app.register_blueprint(accounts_bp, url_prefix="/api")
