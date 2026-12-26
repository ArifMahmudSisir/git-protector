// Point visitors at the download for their system, and show one set of install steps at a time.
const agent = navigator.userAgent;
const phone = /Android|iPhone|iPad/.test(agent) || (/Mac/.test(agent) && navigator.maxTouchPoints > 1);
const os = phone ? "" : /Win/.test(agent) ? "windows" : /Mac/.test(agent) ? "mac" : /Linux/.test(agent) ? "linux" : "";

const mine = document.querySelector(`[data-os="${os}"]`);
if (mine) {
  mine.classList.add("yours");
  const button = document.getElementById("main-download");
  if (os === "mac") {
    button.textContent = "Get it for macOS (preview)";
  } else {
    button.textContent = `Download for ${os === "windows" ? "Windows" : "Linux"}`;
    button.href = mine.querySelector("a").getAttribute("href");
    button.setAttribute("download", "");
  }
}

const tabs = [...document.querySelectorAll(".tabs button")];
function show(id) {
  for (const tab of tabs) {
    const on = tab.getAttribute("aria-controls") === id;
    tab.setAttribute("aria-pressed", on);
    document.getElementById(tab.getAttribute("aria-controls")).hidden = !on;
  }
}
tabs.forEach((tab) => tab.addEventListener("click", () => show(tab.getAttribute("aria-controls"))));
document.querySelector(".tabs").hidden = false;
show(`os-${os || "windows"}`);

// Ask for name, email and profession before the first download. If the server cannot be reached, the download starts
// anyway: a problem on our side must not keep anyone from the app.
const dialog = document.getElementById("register");
const form = dialog.querySelector("form");
const submit = form.querySelector("[type=submit]");
const statusLine = form.querySelector(".status");
const fields = ["name", "email", "profession"].map((name) => form.elements[name]);
const DONE = "gitprotector-registered";
let wanted = null;

function registered(value) {
  try {
    if (value) localStorage.setItem(DONE, value);
    return localStorage.getItem(DONE) === "yes";
  } catch {
    return false; // storage is switched off: ask each time
  }
}
function problem(field, text) {
  field.setAttribute("aria-invalid", text ? "true" : "false");
  document.getElementById(`${field.id}-error`).textContent = text;
}
function showProblems(texts) {
  for (const field of fields) problem(field, texts[field.name] || "");
  fields.find((field) => texts[field.name])?.focus();
}
function startDownload() {
  const link = document.createElement("a");
  link.href = wanted;
  link.download = "";
  link.dataset.ready = ""; // past the form
  document.body.append(link);
  link.click();
  link.remove();
}

document.addEventListener("click", (event) => {
  const link = event.target.closest("a[download]");
  if (!link || "ready" in link.dataset || registered()) return;
  event.preventDefault();
  wanted = link.href;
  statusLine.textContent = "";
  showProblems({});
  dialog.showModal();
});
form.querySelector(".quiet").addEventListener("click", () => dialog.close());
form.querySelector('a[href="#privacy"]').addEventListener("click", () => dialog.close());

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const texts = {};
  for (const field of fields) {
    field.value = field.value.trim();
    if (!field.value) texts[field.name] = `Enter your ${field.name}.`;
    else if (!field.checkValidity()) texts[field.name] = "Enter an email address such as name@example.com.";
  }
  showProblems(texts);
  if (Object.keys(texts).length) return;
  submit.disabled = true;
  statusLine.textContent = "One moment...";
  let saved = false;
  try {
    const response = await fetch("api/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...Object.fromEntries(new FormData(form)), file: new URL(wanted).pathname.split("/").pop() }),
      signal: AbortSignal.timeout(8000),
    });
    if (response.status === 422) {
      const { errors } = await response.json();
      if (fields.some((field) => errors[field.name])) {
        statusLine.textContent = "";
        showProblems(errors);
        return;
      }
    }
    saved = response.ok;
  } catch {
    // Not reachable: see above.
  } finally {
    submit.disabled = false;
  }
  if (saved) registered("yes");
  startDownload();
  dialog.close();
});
