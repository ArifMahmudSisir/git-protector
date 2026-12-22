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
