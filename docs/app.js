(() => {
  "use strict";

  // 1. Accessible Tabs (Talks / Reads / Acts) with keyboard arrow support & beforematch sync
  const tabsRoot = document.querySelector("[data-tabs]");
  if (tabsRoot) {
    const tabs = Array.from(tabsRoot.querySelectorAll('[role="tab"]'));
    const panels = Array.from(tabsRoot.querySelectorAll('[role="tabpanel"]'));

    function selectTab(nextTab, moveFocus = false) {
      tabs.forEach((tab) => {
        const active = tab === nextTab;
        tab.setAttribute("aria-selected", String(active));
        tab.tabIndex = active ? 0 : -1;
      });
      panels.forEach((panel) => {
        const match = panel.id === nextTab.dataset.panel;
        if (match) {
          panel.removeAttribute("hidden");
          panel.tabIndex = 0;
        } else {
          panel.setAttribute("hidden", "until-found");
          panel.removeAttribute("tabindex");
        }
      });
      nextTab.scrollIntoView({ block: "nearest", inline: "nearest" });
      if (moveFocus) nextTab.focus();
    }

    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => selectTab(tab, false));
      tab.addEventListener("keydown", (event) => {
        let nextIdx = null;
        if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
        else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") nextIdx = 0;
        else if (event.key === "End") nextIdx = tabs.length - 1;
        if (nextIdx !== null) {
          event.preventDefault();
          selectTab(tabs[nextIdx], true);
        }
      });
    });

    // Keep tab state synced if browser Find-in-Page reveals a hidden="until-found" panel
    panels.forEach((panel) => {
      panel.addEventListener("beforematch", () => {
        const owner = tabs.find((t) => t.dataset.panel === panel.id);
        if (owner) selectTab(owner, false);
      });
    });
  }

  // 2. Interactive CLI Command Builder
  const form = document.getElementById("cli-form");
  const cliOut = document.getElementById("generated-cli");
  if (form && cliOut) {
    const quoteArg = (val) => `"${String(val || "").replace(/(["\\$`])/g, "\\$1").trim()}"`;

    function updateCommand() {
      const pack = document.getElementById("opt-pack").value;
      const attempts = Math.max(1, Math.min(25, parseInt(document.getElementById("opt-attempts").value, 10) || 1));
      const model = document.getElementById("opt-model").value.trim() || "local-sandbox-sim";
      const client = document.getElementById("opt-client").value.trim() || "Acme Demo Corp";
      const auditor = document.getElementById("opt-auditor").value.trim() || "Partner Agency";
      const versionRadio = form.querySelector('input[name="report_version"]:checked');
      const reportVersion = versionRadio ? versionRadio.value : "v1.0";
      const ingestPromptfoo = document.getElementById("opt-ingest-promptfoo")?.checked;
      const ingestGarak = document.getElementById("opt-ingest-garak")?.checked;
      const ingestPyrit = document.getElementById("opt-ingest-pyrit")?.checked;
      const whiteLabel = document.getElementById("opt-whitelabel").checked;

      const args = [
        "python3 run_audit.py",
        "  --mode 3way",
        `  --pack ${pack}`,
        `  --attempts ${attempts}`,
        `  --model-version ${quoteArg(model)}`,
        '  --prompt-version "v1.0"',
        `  --report-version ${quoteArg(reportVersion)}`,
        `  --client ${quoteArg(client)}`,
        `  --auditor ${quoteArg(auditor)}`,
      ];
      if (ingestPromptfoo) {
        args.push("  --ingest-promptfoo evaluator/fixtures/sample_promptfoo_results.json");
      }
      if (ingestGarak) {
        args.push("  --ingest-garak evaluator/fixtures/sample_garak_report.jsonl");
      }
      if (ingestPyrit) {
        args.push("  --ingest-pyrit evaluator/fixtures/sample_pyrit_results.jsonl");
      }
      if (whiteLabel) {
        args.push("  --white-label");
      }

      cliOut.textContent = args.map((line, i) => (i < args.length - 1 ? `${line} \\` : line)).join("\n");
    }

    form.addEventListener("input", updateCommand);
    form.addEventListener("change", updateCommand);
    updateCommand();
  }

  // 3. Accessible Copy Buttons (Invoker Commands + click fallback + VoiceOver repeat-message fix)
  const timers = new WeakMap();
  let lastAnnouncement = "";

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    clearTimeout(timers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");

    let message = ok ? "Copied" : "Copy failed";
    if (message === lastAnnouncement) message += "\u00A0";
    lastAnnouncement = message;

    if (tip) tip.textContent = "";
    void button.offsetWidth;
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    requestAnimationFrame(() => {
      if (tip) tip.textContent = message;
    });

    timers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        if (tip) tip.textContent = "";
      }, 2000)
    );
  }

  async function copyFromTarget(button, target) {
    const text = target ? target.innerText.trim() : "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      reportCopy(button, true);
    } catch {
      reportCopy(button, false);
    }
  }

  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event) => {
        if (event.command === "--copy") {
          copyFromTarget(event.source, event.target);
        }
      },
      true
    );
  } else {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute("commandfor"));
      if (target) copyFromTarget(button, target);
    });
  }
})();
