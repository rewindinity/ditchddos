const BALLOON_WIDTH = 480, BALLOON_HEIGHT = 320, BALLOON_RADIUS = 26, BALLOON_REACH = 32;

// Integers only: the server replays these paths and has to land on exactly the same positions.
function balloonPaths(seed, count) {
    let state = seed >>> 0;
    const draw = (range) => {
        state = Math.imul(state, 1664525) + 1013904223 >>> 0;
        return (state >>> 16) % range;
    };
    const coordinate = (size) => BALLOON_RADIUS + draw(size - 2 * BALLOON_RADIUS + 1);
    const speed = () => {
        const pixelsPerSecond = 50 + draw(61);
        return draw(2) === 0 ? pixelsPerSecond : -pixelsPerSecond;
    };

    return Array.from({ length: count }, () => {
        const x = coordinate(BALLOON_WIDTH), y = coordinate(BALLOON_HEIGHT);
        const vx = speed(), vy = speed();
        return { x, y, vx, vy };
    });
}

function balloonAxis(start, speed, size, ms) {
    const span = (size - 2 * BALLOON_RADIUS) * 1000, period = 2 * span;
    const offset = (start - BALLOON_RADIUS) * 1000 + speed * ms;
    const phase = (offset % period + period) % period;
    return BALLOON_RADIUS * 1000 + (phase <= span ? phase : period - phase);
}

function balloonTouched(balloon, x, y, ms) {
    const dx = x * 1000 - balloonAxis(balloon.x, balloon.vx, BALLOON_WIDTH, ms);
    const dy = y * 1000 - balloonAxis(balloon.y, balloon.vy, BALLOON_HEIGHT, ms);
    return dx * dx + dy * dy <= (BALLOON_REACH * 1000) ** 2;
}
