from flask import Blueprint, render_template, session, redirect, url_for, request, flash, current_app
from ..oidc_client import exchange_code_for_tokens, verify_id_token

bp = Blueprint("main", __name__)

@bp.route("/")
def index():
    user = session.get("user")
    return render_template("index.html", user=user)

@bp.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("main.login"))
    return render_template("dashboard.html", user=session["user"])

@bp.route("/login")
def login():
    # Vista simple con botón "Entrar con OIDC"
    return render_template("login.html", user=session.get("user"))


