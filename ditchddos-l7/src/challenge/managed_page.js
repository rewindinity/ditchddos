// Signals for the server's score, gathered while the proof of work runs. Nothing here is kept
// after the score is made.
const signalsReady = (async () => {
    const nav = navigator;
    const out = {
        webdriver: Boolean(nav.webdriver),
        ua: nav.userAgent,
        plugins: nav.plugins ? nav.plugins.length : -1,
        languages: Array.from(nav.languages || []).slice(0, 5),
        screen: [screen.width, screen.height, screen.colorDepth],
        chrome: typeof window.chrome === "object",
        notification: typeof Notification === "undefined" ? "none" : Notification.permission,
    };
    if (nav.userAgentData) {
        out.uad = {
            mobile: nav.userAgentData.mobile,
            platform: nav.userAgentData.platform,
            brands: (nav.userAgentData.brands || []).map((brand) => brand.brand).slice(0, 6),
        };
    }
    try {
        out.tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch {
        out.tz = "";
    }
    try {
        const canvas = document.createElement("canvas");
        out.canvas = Boolean(canvas.getContext("2d"));
        out.webgl = Boolean(canvas.getContext("webgl") || canvas.getContext("experimental-webgl"));
    } catch {
        out.canvas = false;
        out.webgl = false;
    }
    try {
        if (nav.permissions && typeof Notification !== "undefined") {
            const state = await nav.permissions.query({ name: "notifications" });
            out.permission = state.state;
        }
    } catch {
        out.permission = "error";
    }
    const started = performance.now();
    await new Promise((resolve) => setTimeout(resolve, 0));
    out.timer_ms = Math.round((performance.now() - started) * 10) / 10;
    out.raf_ms = await new Promise((resolve) => {
        const first = performance.now();
        const timeout = setTimeout(() => resolve(-1), 1000);
        requestAnimationFrame(() => requestAnimationFrame(() => {
            clearTimeout(timeout);
            resolve(Math.round((performance.now() - first) * 10) / 10);
        }));
    });
    return JSON.stringify(out);
})();
