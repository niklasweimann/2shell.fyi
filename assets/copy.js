// Progressive enhancement: reveals "Copy" buttons and copies the referenced element's text.
for (const btn of document.querySelectorAll("button[data-copy]")) {
  const target = document.getElementById(btn.dataset.copy);
  if (!target || !navigator.clipboard) continue;
  const label = btn.textContent;
  btn.hidden = false;
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(target.textContent.trim());
      btn.textContent = "Copied";
    } catch {
      btn.textContent = "Selected";
      getSelection().selectAllChildren(target);
    }
    setTimeout(() => (btn.textContent = label), 2000);
  });
}
