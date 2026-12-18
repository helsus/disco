// Copy buttons and focus on the outcome; the page works without it.
"use strict";

const live = document.querySelector("[role=status]");
for (const button of document.querySelectorAll("button[data-copy]")) {
    const label = button.textContent;
    button.hidden = false;
    button.addEventListener("click", async () => {
        let outcome;
        try {
            await navigator.clipboard.writeText(button.dataset.copy);
            outcome = button.dataset.done;
        } catch {
            outcome = button.dataset.fail;
        }
        button.textContent = outcome;
        // Cleared first: a second copy of the same outcome is announced again.
        live.textContent = "";
        setTimeout(() => {
            live.textContent = outcome;
        }, 100);
        setTimeout(() => {
            button.textContent = label;
        }, 2000);
    });
}
document.querySelector("#result, [aria-invalid]")?.focus();
