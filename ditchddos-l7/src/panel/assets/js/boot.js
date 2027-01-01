// A classic script in <head>, so the saved appearance is applied before the first paint.
(function () {
  var root = document.documentElement;
  var read = function (key) {
    try {
      return window.localStorage.getItem("ditch." + key);
    } catch (err) {
      return null;
    }
  };
  var theme = read("theme");
  var accent = read("accent");
  var width = read("width");
  var themes = ["dark", "oled", "light"];
  var accents = ["orange", "red", "blue", "green", "purple", "yellow"];
  root.setAttribute("data-theme", themes.indexOf(theme) >= 0 ? theme : "dark");
  root.setAttribute("data-accent", accents.indexOf(accent) >= 0 ? accent : "orange");
  root.setAttribute("data-width", width === "full" ? "full" : "centered");
  root.setAttribute("data-view", read("view") === "expert" ? "expert" : "simple");
})();
