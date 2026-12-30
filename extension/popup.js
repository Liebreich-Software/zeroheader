import { originPatternForFilter, validateHeaderRule } from "./lib/core.js";

let currentLocalState = null;
let currentMerged = null;
let currentBlocked = [];

const profilesEl = document.getElementById("popup-profiles");
const rulesEl = document.getElementById("popup-rules");
const statusEl = document.getElementById("popup-status");
const subtitleEl = document.getElementById("popup-subtitle");
const toggleGlobalBtn = document.getElementById("toggle-global-btn");
const openStudioBtn = document.getElementById("open-studio-btn");
const openSidePanelBtn = document.getElementById("open-sidepanel-btn");
const grantOriginBtn = document.getElementById("grant-origin-btn");
const permSummaryEl = document.getElementById("popup-perm-summary");
const addForm = document.getElementById("popup-add-form");
const dirInput = document.getElementById("p-direction");
const opInput = document.getElementById("p-operation");
const nameInput = document.getElementById("p-name");
const valInput = document.getElementById("p-value");
const valWrap = document.getElementById("p-value-wrap");
const filterInput = document.getElementById("p-filter");
const addBtn = document.getElementById("p-add-btn");

function setStatus(msg, kind = "ok") {
  statusEl.textContent = msg;
  statusEl.className = msg ? `zh-status is-${kind}` : "zh-status";
}

function sendMsg(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp) => {
      resolve(resp || { ok: false, error: "No response from background worker." });
    });
  });
}

function readRawLocal() {
  return new Promise((resolve) => {
    chrome.storage.local.get("zeroheader_state_v1", (res) => {
      resolve(res?.zeroheader_state_v1 || null);
    });
  });
}

async function refreshPermissionsSummary() {
  try {
    const perms = await chrome.permissions.getAll();
    const origins = perms?.origins || [];
    permSummaryEl.textContent =
      origins.length === 0 ? "0 host permissions granted" : `${origins.length} origin(s) authorized`;
  } catch {
    permSummaryEl.textContent = "Optional per-origin access";
  }
}

function activeProfile() {
  return (currentMerged?.profiles || []).find((p) => p.id === currentMerged?.activeProfileId) || null;
}

function render() {
  if (!currentMerged) {
    return;
  }
  const active = activeProfile();
  const activeCount = (active?.rules || []).filter((r) => r.enabled).length;
  subtitleEl.textContent = currentMerged.enabled
    ? `Active: ${activeCount} rule(s) · 0 egress`
    : "Paused · 0 network egress";
  toggleGlobalBtn.textContent = currentMerged.enabled ? "Pause" : "Resume";
  toggleGlobalBtn.className = currentMerged.enabled ? "zh-btn zh-btn-sm" : "zh-btn zh-btn-sm zh-btn-primary";

  profilesEl.replaceChildren();
  for (const p of currentMerged.profiles) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = p.id === currentMerged.activeProfileId ? "zh-profile-chip is-active" : "zh-profile-chip";
    btn.textContent = p.managed ? `[M] ${p.name}` : p.name;
    btn.addEventListener("click", async () => {
      currentLocalState.activeProfileId = p.id;
      await saveAndRefresh();
    });
    profilesEl.appendChild(btn);
  }

  rulesEl.replaceChildren();
  const rules = active?.rules || [];
  if (rules.length === 0) {
    const empty = document.createElement("p");
    empty.className = "zh-note";
    empty.textContent = "No header rules in this profile yet.";
    rulesEl.appendChild(empty);
  } else {
    const blockedIds = new Set(currentBlocked.map((b) => b.rule.id));
    for (const r of rules) {
      const row = document.createElement("div");
      row.className = "zh-rule-row";

      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(r.enabled);
      chk.disabled = Boolean(active?.managed);
      chk.setAttribute("aria-label", `Toggle rule ${r.name}`);
      chk.addEventListener("change", async () => {
        const localProf = (currentLocalState.profiles || []).find((p) => p.id === active.id);
        const localRule = localProf?.rules?.find((x) => x.id === r.id);
        if (localRule) {
          localRule.enabled = chk.checked;
          await saveAndRefresh();
        }
      });

      const main = document.createElement("div");
      main.className = "zh-rule-main";
      const title = document.createElement("div");
      title.className = "zh-rule-name";
      title.textContent = `${r.direction === "request" ? "REQ" : "RES"} · ${r.operation.toUpperCase()} ${r.name}`;
      const meta = document.createElement("div");
      meta.className = "zh-rule-meta";
      meta.textContent =
        r.operation === "remove"
          ? `filter: ${r.urlFilter}`
          : `${r.value}  |  filter: ${r.urlFilter}`;
      main.appendChild(title);
      main.appendChild(meta);
      if (blockedIds.has(r.id)) {
        const pill = document.createElement("span");
        pill.className = "zh-pill zh-pill-red";
        pill.textContent = "Blocked by policy";
        main.appendChild(pill);
      }

      const right = document.createElement("div");
      if (!active?.managed) {
        const del = document.createElement("button");
        del.type = "button";
        del.className = "zh-btn zh-btn-sm zh-btn-danger";
        del.textContent = "×";
        del.setAttribute("aria-label", `Delete rule ${r.name}`);
        del.addEventListener("click", async () => {
          const localProf = (currentLocalState.profiles || []).find((p) => p.id === active.id);
          if (localProf) {
            localProf.rules = localProf.rules.filter((x) => x.id !== r.id);
            await saveAndRefresh();
          }
        });
        right.appendChild(del);
      } else {
        const badge = document.createElement("span");
        badge.className = "zh-pill zh-pill-amber";
        badge.textContent = "Locked";
        right.appendChild(badge);
      }

      row.appendChild(chk);
      row.appendChild(main);
      row.appendChild(right);
      rulesEl.appendChild(row);
    }
  }

  addBtn.disabled = Boolean(active?.managed);
}

async function loadAndRender() {
  const [rawLocal, resp] = await Promise.all([readRawLocal(), sendMsg({ type: "zh:getState" })]);
  if (!resp.ok) {
    setStatus(resp.error || "Could not load state.", "err");
    return;
  }
  currentLocalState = rawLocal || {
    version: 1,
    enabled: resp.merged.enabled,
    activeProfileId: resp.merged.activeProfileId,
    licenseKey: resp.merged.licenseKey,
    profiles: resp.merged.profiles.filter((p) => !p.managed),
  };
  currentMerged = resp.merged;
  currentBlocked = resp.blockedRules || [];
  render();
  await refreshPermissionsSummary();
}

async function saveAndRefresh(nextState = currentLocalState) {
  const resp = await sendMsg({ type: "zh:saveState", state: nextState });
  if (!resp.ok) {
    setStatus(resp.error || "Failed to save rule.", "err");
    return false;
  }
  currentLocalState = nextState;
  currentMerged = resp.merged;
  currentBlocked = resp.blockedRules || [];
  render();
  await refreshPermissionsSummary();
  return true;
}

opInput.addEventListener("change", () => {
  valWrap.className = opInput.value === "remove" ? "zh-field zh-field-full zh-hidden" : "zh-field zh-field-full";
});

toggleGlobalBtn.addEventListener("click", async () => {
  if (!currentLocalState) {
    return;
  }
  currentLocalState.enabled = !currentLocalState.enabled;
  await saveAndRefresh();
});

openStudioBtn.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

openSidePanelBtn.addEventListener("click", async () => {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.windowId && chrome.sidePanel?.open) {
      await chrome.sidePanel.open({ windowId: tab.windowId });
      window.close();
      return;
    }
  } catch {
    // Fallback below opens full Studio tab cleanly.
  }
  chrome.runtime.openOptionsPage();
});

grantOriginBtn.addEventListener("click", async () => {
  const originPat = originPatternForFilter(filterInput.value) || null;
  let origins = originPat ? [originPat] : ["http://*/*", "https://*/*"];
  if (!originPat) {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab?.url) {
        const u = new URL(tab.url);
        if (u.protocol === "http:" || u.protocol === "https:") {
          origins = [`${u.protocol}//${u.hostname}/*`];
        }
      }
    } catch {
      // keep explicit fallback prompt
    }
  }
  try {
    const granted = await chrome.permissions.request({ origins });
    setStatus(granted ? `Granted access to ${origins.join(", ")}` : "Origin permission declined.", granted ? "ok" : "warn");
    await refreshPermissionsSummary();
  } catch (err) {
    setStatus(`Permission request unavailable: ${String(err?.message || err)}`, "warn");
  }
});

addForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const active = activeProfile();
  if (!active || active.managed) {
    setStatus("Select an unlocked local profile first.", "warn");
    return;
  }
  const v = validateHeaderRule({
    enabled: true,
    direction: dirInput.value,
    operation: opInput.value,
    name: nameInput.value,
    value: valInput.value,
    urlFilter: filterInput.value || "*",
  });
  if (!v.valid) {
    setStatus(v.errors.join(" "), "err");
    return;
  }
  const draft = structuredClone(currentLocalState);
  const localProf = (draft.profiles || []).find((p) => p.id === active.id);
  if (!localProf) {
    return;
  }
  localProf.rules.push(v.normalized);
  const ok = await saveAndRefresh(draft);
  if (!ok) {
    return;
  }
  nameInput.value = "";
  valInput.value = "";
  setStatus(
    v.warnings.length ? `Added (note: ${v.warnings.join(" ")})` : `Rule '${v.normalized.name}' active.`,
    v.warnings.length ? "warn" : "ok",
  );
});

void loadAndRender();
