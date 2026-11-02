const form = document.getElementById("captcha");
const box = document.getElementById("robot");
const token = form.elements.challenge_token;

// `window.chrome` is not checked because Firefox and Safari do not have it.
let active = false;
for (const name of ["mousemove", "touchstart", "keydown"]) {
    addEventListener(name, (event) => { active ||= event.isTrusted; }, { passive: true });
}

const bytes = (hex) => hex.match(/../g).map((pair) => parseInt(pair, 16));

box.addEventListener("click", (event) => {
    const genuine = event.isTrusted && active && navigator.webdriver !== true
        && screen.width > 0 && screen.height > 0;
    if (!genuine) {
        box.checked = false;
        return;
    }

    const mask = bytes(token.dataset.mask);
    token.value = String.fromCharCode(...bytes(token.dataset.locked).map((byte, i) => byte ^ mask[i]));
    form.submit();
});
