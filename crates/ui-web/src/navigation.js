"use strict";
const pages = Array.from(document.querySelectorAll("main > section"));
const links = Array.from(document.querySelectorAll("nav a"));
function navigate() {
    const requested = location.hash.slice(1);
    const active = pages.find(page => page.id === requested) || pages[0];
    for (const page of pages) page.hidden = page !== active;
    for (const link of links) {
        if (link.hash === "#" + active.id) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
    }
    const footer = document.querySelector("footer");
    footer.hidden = active.id === "Settings" || active.id === "Update";
    if (footer.hidden) document.querySelector("#logs").open = false;
}
window.addEventListener("hashchange", navigate);
navigate();
