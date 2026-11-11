const form = document.getElementById("pow");
const salt = form.elements.challenge_salt.value;
const zeros = Number(form.dataset.zeros);
const SLICE = 200000;

function submit(nonce) {
    form.elements.nonce.value = nonce;
    form.submit();
}

// Slices keep the page responsive, which matters on the phones that end up here.
function solveOnThread() {
    let start = 0;
    const step = () => {
        const nonce = solve(salt, zeros, start, SLICE);
        if (nonce !== null) {
            submit(nonce);
            return;
        }
        start += SLICE;
        setTimeout(step);
    };
    step();
}

try {
    const source = document.getElementById("pow-solver").textContent;
    const worker = new Worker(URL.createObjectURL(new Blob([source], { type: "text/javascript" })));
    worker.onmessage = ({ data }) => submit(data);
    worker.onerror = (event) => {
        event.preventDefault();
        worker.terminate();
        solveOnThread();
    };
    worker.postMessage({ salt, zeros });
} catch {
    solveOnThread();
}

// A page restored from the back/forward cache carries a salt that has been used.
addEventListener("pageshow", (event) => {
    if (event.persisted) {
        location.reload();
    }
});
