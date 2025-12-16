import base64
import hashlib
import os
import time
from typing import Dict, Any, Tuple, Optional

import jwt
import requests
from flask import current_app

# Caches simples en memoria
_metadata_cache: Dict[str, Tuple[dict, float]] = {}
_jwks_cache: Dict[str, Tuple[dict, float]] = {}

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def generate_pkce() -> Tuple[str, str]:
    """Devuelve (code_verifier, code_challenge S256)"""
    # 43..128 chars. Generamos 64.
    verifier = _b64url(os.urandom(48))  # ~64 chars
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = _b64url(digest)
    return verifier, challenge

def random_string(n: int = 32) -> str:
    return _b64url(os.urandom(n))

def discover(issuer: str) -> dict:
    """Obtiene y cachea metadata OIDC."""
    ttl = 3600
    now = time.time()
    cached = _metadata_cache.get(issuer)
    if cached and now - cached[1] < ttl:
        return cached[0]
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    resp = requests.get(url, timeout=5, verify=False)
    resp.raise_for_status()
    data = resp.json()
    _metadata_cache[issuer] = (data, now)
    print(f"El data es:\n{data}")
    return data

def fetch_jwks(jwks_uri: str) -> dict:
    ttl = 3600
    now = time.time()
    cached = _jwks_cache.get(jwks_uri)
    if cached and now - cached[1] < ttl:
        return cached[0]
    
    resp = requests.get(jwks_uri, verify=False, timeout=5)
    resp.raise_for_status()
    data = resp.json()
    _jwks_cache[jwks_uri] = (data, now)
    return data

def build_authorization_url(state: str, nonce: str, code_challenge: str) -> str:
    cfg = current_app.config
    meta = discover(cfg["OIDC_ISSUER"])
    params = {
        "client_id": cfg["OIDC_CLIENT_ID"],
        "redirect_uri": cfg["OIDC_REDIRECT_URI"],
        "response_type": "code",
        "scope": cfg["OIDC_SCOPES"],
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    from urllib.parse import urlencode
    return f'{meta["authorization_endpoint"]}?{urlencode(params)}'

def exchange_code_for_tokens(code: str, code_verifier: str) -> dict:
    cfg = current_app.config
    meta = discover(cfg["OIDC_ISSUER"])

    print(f"Este es el diccionario de meta discover {meta}")

    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": cfg["OIDC_REDIRECT_URI"],
        "client_id": cfg["OIDC_CLIENT_ID"],
        "code_verifier": code_verifier,
    }

    headers = {"Accept": "application/json"}
    auth = None

    # Si tenemos secreto, usar Basic Auth
    if cfg.get("OIDC_CLIENT_SECRET"):
        from requests.auth import HTTPBasicAuth
        auth = HTTPBasicAuth(cfg["OIDC_CLIENT_ID"], cfg["OIDC_CLIENT_SECRET"])
        # en confidential clients no es necesario mandar client_id en body
        data.pop("client_id", None)

    resp = requests.post(meta["token_endpoint"], data=data, headers=headers, auth=auth, verify=False, timeout=5) # TODO. remove verify=False in production
    resp.raise_for_status()
    return resp.json()

def _pick_jwk(jwks: dict, kid: Optional[str]) -> Optional[dict]:
    keys = jwks.get("keys", [])
    if kid:
        for k in keys:
            if k.get("kid") == kid:
                return k
    return keys[0] if keys else None

def verify_id_token(id_token: str, expected_nonce: str) -> dict:

    cfg = current_app.config
    meta = discover(cfg["OIDC_ISSUER"])
    unverified = jwt.get_unverified_header(id_token)
    jwks = fetch_jwks(meta["jwks_uri"])
    jwk = _pick_jwk(jwks, unverified.get("kid"))
    if not jwk:
        raise ValueError("No se encontró JWK para validar el id_token")

    # Construir clave pública a partir de JWKS
    from jwt.algorithms import RSAAlgorithm
    public_key = RSAAlgorithm.from_jwk(jwk)

    options = {
        "verify_aud": True,
        "verify_exp": True,
        "verify_iss": True,
        "require": ["exp", "iat", "iss", "aud"],
    }

    claims = jwt.decode(
        id_token,
        key=public_key,
        algorithms=[unverified.get("alg", "RS256")],
        audience=cfg["OIDC_CLIENT_ID"],
        issuer = cfg["OIDC_ISSUER"],
        options=options,
    )

    # Nonce (si el IdP lo devolvió)
    nonce = claims.get("nonce")
    print(f"El nonce es {nonce} y el expected_nonce es {expected_nonce}")
    if nonce and nonce != expected_nonce: 
        raise ValueError("Nonce inválido en id_token")

    return claims
