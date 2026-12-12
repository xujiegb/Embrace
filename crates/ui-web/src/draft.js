// The Rust renderer supplies every path, choice and range. No storage, upload or Core API.
const settings = document.querySelector("#Settings");
const fields = settings.querySelectorAll("[data-kind]");
const output = document.querySelector("#fragment");
const copy = document.querySelector("#copy");
const feedback = document.querySelector("#feedback");
const zh = document.documentElement.lang === "zh-CN";

function refresh() {
    const fragment = Object.create(null);
    let firstError = "";
    for (const field of fields) {
        field.removeAttribute("aria-invalid");
        field.setCustomValidity("");
        const raw = field.value;
        if (raw === "") continue;
        let value = raw;
        if (field.dataset.kind === "integer") {
            value = Number(raw);
            const { min, max } = field.dataset;
            if (!/^[0-9]+$/.test(raw) || !Number.isSafeInteger(value) || value < Number(min) || value > Number(max)) {
                const message = zh ? `请输入 ${min} 至 ${max} 的整数` : `Enter an integer from ${min} to ${max}`;
                field.setCustomValidity(message);
                field.setAttribute("aria-invalid", "true");
                firstError ||= field.labels[0].textContent + ": " + message;
                continue;
            }
        } else if (field.dataset.kind === "boolean") {
            value = raw === "true";
        }
        const parts = field.id.split(".");
        const key = parts.pop();
        let parent = fragment;
        for (const part of parts) parent = parent[part] ??= Object.create(null);
        parent[key] = value;
    }
    feedback.textContent = firstError;
    output.value = firstError ? "" : JSON.stringify(fragment, null, 2);
    copy.disabled = !!firstError;
}

settings.addEventListener("input", refresh);
window.addEventListener("pageshow", refresh);
document.querySelector("#reset").addEventListener("click", () => {
    for (const field of fields) field.value = "";
    refresh();
});
copy.addEventListener("click", async () => {
    const text = output.value;
    if (!text) return;
    try {
        await navigator.clipboard.writeText(text);
        if (text === output.value) feedback.textContent = zh ? "已复制" : "Copied";
    } catch {
        if (text !== output.value) return;
        output.select();
        feedback.textContent = zh ? "请手动复制选中的内容。" : "Copy the selected text manually.";
    }
});
refresh();
