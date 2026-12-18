from flask import Blueprint, request, jsonify

from ..services.accounts import AccountService

bp = Blueprint("accounts", __name__)
service = AccountService()


@bp.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    return jsonify(id=service.register(data["email"], data["password"]))


@bp.post("/login")
def login():
    return jsonify(token=service.login(request.json["email"]))


@bp.get("/accounts/<int:account_id>")
def show(account_id):
    return jsonify(id=account_id)
