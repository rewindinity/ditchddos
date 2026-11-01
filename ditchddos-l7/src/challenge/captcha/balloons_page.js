
const TIME_LIMIT_MS = 15000;
const form = document.getElementById("captcha");
const canvas = document.getElementById("balloons");
const scene = canvas.getContext("2d");
const balloons = balloonPaths(Number(canvas.dataset.seed), Number(canvas.dataset.count));
const popped = new Set();
const hits = [];
const started = performance.now();
const elapsed = () => Math.round(performance.now() - started);

let submitted = false;
function submit() {
    if (!submitted) {
        submitted = true;
        form.elements.hits.value = hits.join("_");
        form.submit();
    }
}

canvas.addEventListener("pointerdown", (event) => {
    if (!event.isTrusted) {
        return;
    }
    const box = canvas.getBoundingClientRect();
    const x = Math.round((event.clientX - box.left) * BALLOON_WIDTH / box.width);
    const y = Math.round((event.clientY - box.top) * BALLOON_HEIGHT / box.height);
    const ms = elapsed();

    const index = balloons.findIndex((balloon, i) => !popped.has(i) && balloonTouched(balloon, x, y, ms));
    if (index >= 0) {
        popped.add(index);
        hits.push(`${x}.${y}.${ms}`);
        if (popped.size === balloons.length) {
            submit();
        }
    }
});

function draw() {
    const ms = elapsed();
    scene.clearRect(0, 0, BALLOON_WIDTH, BALLOON_HEIGHT);
    scene.fillStyle = "#3b82f6";
    scene.fillRect(0, 0, BALLOON_WIDTH * Math.max(0, 1 - ms / TIME_LIMIT_MS), 4);

    balloons.forEach((balloon, i) => {
        if (!popped.has(i)) {
            const x = balloonAxis(balloon.x, balloon.vx, BALLOON_WIDTH, ms) / 1000;
            const y = balloonAxis(balloon.y, balloon.vy, BALLOON_HEIGHT, ms) / 1000;
            scene.beginPath();
            scene.arc(x, y, BALLOON_RADIUS, 0, 2 * Math.PI);
            scene.fillStyle = `hsl(${i * 67}, 70%, 60%)`;
            scene.fill();
        }
    });
    requestAnimationFrame(draw);
}

draw();
// A timer rather than the animation loop, which stops in a background tab.
setTimeout(submit, TIME_LIMIT_MS);
