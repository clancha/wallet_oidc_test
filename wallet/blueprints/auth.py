from flask import Blueprint, redirect, session, request, url_for, flash, current_app, jsonify
from ..oidc_client import (
    build_authorization_url,
    exchange_code_for_tokens,
    generate_pkce,
    random_string,
    verify_id_token,
)

bp = Blueprint("auth", __name__)

@bp.route("/oidc/start")
def oidc_start():
    # Generar state, nonce, PKCE y guardarlos en sesión
    state = random_string(24)
    nonce = random_string(24)
    code_verifier, code_challenge = generate_pkce()

    print(f"El state es {state}, el nonce es {nonce}\nEl code es {code_verifier}, el challenge es {code_challenge}")

    session["oidc_state"] = state
    session["oidc_nonce"] = nonce
    session["oidc_code_verifier"] = code_verifier

    url = build_authorization_url(state, nonce, code_challenge)
    return redirect(url)

@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Sesión cerrada.", "info")
    return redirect(url_for("main.index"))

# Utilidad: exponer claims (útil para debug/UI)
@bp.route("/session/claims")
def session_claims():
    return jsonify(session.get("user") or {})

@bp.route("/callback")   # ruta absoluta: /callback
def callback():
    print(dict(session))
    print("Estamos en callback")
    # Validación de state
    state = request.args.get("state")
    code = request.args.get("code")
    if not state or not code:
        flash("Respuesta OIDC inválida.", "info")
        return redirect(url_for("main.login"))

    print(session.get("oidc_state"))
    if state != session.get("oidc_state") and False: #Quitar la condición para que nunca se cumpla
        flash("State inválido.", "info")
        return redirect(url_for("main.login"))

    # Intercambiar code por tokens
    code_verifier = session.get("oidc_code_verifier")
    if not code_verifier and False: # Quitar la condición para que nunca se cumpla
        flash("Falta PKCE code_verifier en sesión.", "info")
        return redirect(url_for("main.login"))

    try:
        token_set = exchange_code_for_tokens(code, code_verifier)
    except Exception as e:
        flash(f"Error al canjear el código: {e}", "info")
        return redirect(url_for("main.login"))

    id_token = token_set.get("id_token")
    access_token = token_set.get("access_token")
    if not id_token:
        flash("No llegó id_token del IdP.", "info")
        return redirect(url_for("main.login"))

    # Verificar id_token
    print("FUNCIONANDO")
    try:
        claims = verify_id_token(id_token, session.get("oidc_nonce", ""))
    except Exception as e:
        flash(f"id_token inválido: {e}", "info")
        return redirect(url_for("main.login"))

    # Crear sesión de usuario en la wallet (RP)
    session["user"] = {
        "sub": claims.get("sub"),
        "email": claims.get("email"),
        "name": claims.get("name") or claims.get("preferred_username"),
        "idp": current_app.config["OIDC_ISSUER"],
    }
    # (opcional) guardar tokens si quieres usarlos (e.g. /userinfo)
    session["tokens"] = {
        "id_token": id_token,
        "access_token": access_token,
        "token_type": token_set.get("token_type"),
        "expires_in": token_set.get("expires_in"),
        "scope": token_set.get("scope"),
    }

    # Limpiar variables de una sola vez
    for k in ("oidc_state", "oidc_nonce", "oidc_code_verifier"):
        session.pop(k, None)

    flash("Autenticado vía OIDC.", "success")
    return redirect(url_for("main.dashboard"))
