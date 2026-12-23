// Runs `work` after `delay`, but not while the tab is hidden: a panel left open in the background
// must not keep the browser and the node busy. Returns the function that cancels it.
export function later(work, delay) {
  let timer = setTimeout(fire, delay);
  function fire() {
    timer = null;
    if (document.hidden) document.addEventListener("visibilitychange", fire, { once: true });
    else work();
  }
  return () => {
    clearTimeout(timer);
    document.removeEventListener("visibilitychange", fire);
  };
}
