document.addEventListener("DOMContentLoaded", () => {
  const list = document.getElementById("flash-list");
  if (list) setTimeout(() => list.remove(), 25000);
});
