const form = document.getElementById("pow");
const source = document.getElementById("pow-worker").textContent;
const worker = new Worker(URL.createObjectURL(new Blob([source], { type: "text/javascript" })));

worker.onmessage = ({ data: nonce }) => {
    form.elements.nonce.value = nonce;
    form.submit();
};
worker.postMessage({
    salt: form.elements.challenge_salt.value,
    zeros: Number(form.dataset.zeros),
});
