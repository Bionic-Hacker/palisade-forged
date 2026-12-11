// Palisade Forged: apply the saved theme before the page draws, so it never flashes the other one.
// Loaded from <head> as a file (the Content-Security-Policy allows scripts from this site only,
// not inline). Kept in step with src/lib/theme.ts, which owns the switch after the app starts.
(function () {
  var preference = "system";
  try {
    var saved = window.localStorage.getItem("palisade-theme");
    if (saved === "light" || saved === "dark" || saved === "system")
      preference = saved;
  } catch (e) {
    // storage blocked: follow the system
  }
  var light =
    preference === "light" ||
    (preference === "system" &&
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: light)").matches);
  document.documentElement.setAttribute("data-theme", light ? "light" : "dark");
})();
