document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("btn-oidc");
  if (btn) btn.addEventListener("click", () => {
    // Todo el inicio de flujo se hace en servidor (PKCE, state/nonce)
    window.location.assign("/auth/oidc/start");
  });
});
