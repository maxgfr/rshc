// Progressive enhancement only: adds a copy button to each command.
// Without this file, every command stays visible and selectable.
(() => {
  if (!navigator.clipboard) return;

  const icons =
    '<svg class="idle" viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4V4H15V5"/></svg>' +
    '<svg class="done" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 13L10 18L19 7"/></svg>';

  const status = document.createElement("p");
  status.className = "vh";
  status.setAttribute("role", "status");
  document.body.append(status);

  const select = (node) => {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  };

  for (const block of document.querySelectorAll(".cmd")) {
    const code = block.querySelector("code");
    if (!code) continue;

    const command = code.textContent.trim();
    const button = document.createElement("button");
    let timer;

    button.type = "button";
    button.className = "copy";
    button.setAttribute("aria-label", `Copy command: ${command}`);
    button.innerHTML = icons;

    button.addEventListener("click", async () => {
      clearTimeout(timer);
      status.textContent = "";
      try {
        await navigator.clipboard.writeText(command);
        button.classList.add("is-copied");
        status.textContent = "Command copied";
        timer = setTimeout(() => button.classList.remove("is-copied"), 2000);
      } catch {
        select(code);
        status.textContent = "Copying was blocked. The command is selected, so you can copy it from the keyboard.";
      }
    });

    block.append(button);
  }
})();
