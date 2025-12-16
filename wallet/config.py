import os

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "secreto")

    # OIDC
    OIDC_ISSUER = os.getenv("OIDC_ISSUER", "https://idp.licorice-us.eu") # direccion del contenedor
    OIDC_CLIENT_ID = os.getenv("OIDC_CLIENT_ID", "rp")
    OIDC_CLIENT_SECRET = os.getenv("OIDC_CLIENT_SECRET")  # opcional
    OIDC_REDIRECT_URI = os.getenv("OIDC_REDIRECT_URI", "https://wallet.licorice-us.eu/auth/callback")
    OIDC_SCOPES = os.getenv("OIDC_SCOPES", "openid profile email")

    # Cookies (ajusta para producción)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
