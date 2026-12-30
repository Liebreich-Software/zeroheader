import { BUILD_INFO } from "./build-info.js";
import {
  PINNED_ED25519_KID,
  doesUrlMatchFilter,
  exportProfileJson,
  importProfileJson,
  isRulePermittedByPolicy,
  openEncryptedBundle,
  redactHarHeaders,
  sealEncryptedBundle,
  validateHeaderRule,
  verifyLicenseKey,
} from "./lib/core.js";

let currentLocalState = null;
let currentMerged = null;
let currentBlocked = [];
let licenseInfo = { valid: false, plan: "free", reason: "empty_key" };

const planPill = document.getElementById("studio-plan-pill");
const toggleBtn = document.getElementById("studio-toggle-btn");
const profilesEl = document.getElementById("studio-profiles");
const tbody = document.getElementById("studio-rules-tbody");
const rulesStatus = document.getElementById("rules-status");
const newProfInput = document.getElementById("new-profile-name");
const addProfBtn = document.getElementById("add-profile-btn");
const delProfBtn = document.getElementById("delete-profile-btn");
const addRuleForm = document.getElementById("studio-add-rule-form");
const urlTestInput = document.getElementById("url-test-input");
const urlTestBtn = document.getElementById("url-test-btn");
const urlTestOutput = document.getElementById("url-test-output");

const jsonArea = document.getElementById("json-io-area");
const jsonStatus = document.getElementById("json-status");
const exportJsonBtn = document.getElementById("export-json-btn");
const importJsonBtn = document.getElementById("import-json-btn");
const bundlePass = document.getElementById("bundle-passphrase");
const bundleArea = document.getElementById("bundle-io-area");
const bundleStatus = document.getElementById("bundle-status");
const sealBundleBtn = document.getElementById("seal-bundle-btn");
const openBundleBtn = document.getElementById("open-bundle-btn");
const harExtra = document.getElementById("har-extra-headers");
const harArea = document.getElementById("har-io-area");
const harStatus = document.getElementById("har-status");
const redactHarBtn = document.getElementById("redact-har-btn");

const policyKv = document.getElementById("policy-kv-grid");
const policyPre = document.getElementById("policy-raw-pre");
const licenseKidLabel = document.getElementById("license-kid-label");
const licenseInput = document.getElementById("license-key-input");
const licenseStatus = document.getElementById("license-status");
const activateLicenseBtn = document.getElementById("activate-license-btn");
const clearLicenseBtn = document.getElementById("clear-license-btn");

const auditKv = document.getElementById("audit-kv-grid");
const auditOriginsPre = document.getElementById("audit-origins-pre");
const auditRefreshBtn = document.getElementById("audit-refresh-btn");
const auditRevokeBtn = document.getElementById("audit-revoke-all-btn");
const auditStatus = document.getElementById("audit-status");

licenseKidLabel.textContent = PINNED_ED25519_KID;

const tabs = [
  ["tab-rules", "panel-rules"],
  ["tab-team", "panel-team"],
  ["tab-enterprise", "panel-enterprise"],
  ["tab-audit", "panel-audit"],
];
for (const [tid, pid] of tabs) {
  document.getElementById(tid).addEventListener("click", () => {
    for (const [t2, p2] of tabs) {
      const sel = t2 === tid;
      document.getElementById(t2).setAttribute("aria-selected", sel ? "true" : "false");
      document.getElementById(p2).className = sel ? "zh-card" : "zh-card zh-hidden";
    }
    if (pid === "panel-audit") {
      void renderAudit();
    }
  });
}

function setStatus(el, msg, kind = "ok") {
  el.textContent = msg;
  el.className = msg ? `zh-status is-${kind}` : "zh-status";
}

function kvCard(label, value) {
  const box = document.createElement("div");
  box.className = "zh-kv";
  const lbl = document.createElement("div");
  lbl.className = "zh-kv-label";
  lbl.textContent = label;
  const val = document.createElement("div");
  val.className = "zh-kv-value";
  val.textContent = String(value);
  box.appendChild(lbl);
  box.appendChild(val);
  return box;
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

function activeProfile() {
  return (currentMerged?.profiles || []).find((p) => p.id === currentMerged?.activeProfileId) || null;
}

function renderPlanPill() {
  if (licenseInfo.valid) {
    planPill.className = "zh-pill zh-pill-blue";
    planPill.textContent = `Pro (${licenseInfo.plan})`;
  } else {
    planPill.className = "zh-pill zh-pill-muted";
    planPill.textContent = "Free Core";
  }
}

function isCustomBlocked() {
  return Boolean(currentMerged?.policy?.PolicyEnabled && !currentMerged?.policy?.AllowCustomProfiles);
}

function isIoBlocked() {
  return Boolean(currentMerged?.policy?.PolicyEnabled && !currentMerged?.policy?.AllowImportExport);
}

function renderProfilesAndRules() {
  const active = activeProfile();
  toggleBtn.textContent = currentMerged.enabled ? "Pause" : "Resume";
  toggleBtn.className = currentMerged.enabled ? "zh-btn zh-btn-sm" : "zh-btn zh-btn-sm zh-btn-primary";
  const customBlocked = isCustomBlocked();
  addProfBtn.disabled = customBlocked;
  newProfInput.disabled = customBlocked;
  delProfBtn.disabled = !active || active.managed || currentLocalState.profiles.length <= 1;

  const ioBlocked = isIoBlocked();
  exportJsonBtn.disabled = ioBlocked;
  sealBundleBtn.disabled = ioBlocked;
  importJsonBtn.disabled = ioBlocked || customBlocked;
  openBundleBtn.disabled = ioBlocked || customBlocked;

  profilesEl.replaceChildren();
  for (const p of currentMerged.profiles) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = p.id === currentMerged.activeProfileId ? "zh-profile-chip is-active" : "zh-profile-chip";
    btn.textContent = p.managed ? `[Managed] ${p.name}` : p.name;
    btn.addEventListener("click", async () => {
      currentLocalState.activeProfileId = p.id;
      await saveAndRefresh();
    });
    profilesEl.appendChild(btn);
  }

  document.getElementById("s-add-btn").disabled = Boolean(active?.managed);
  tbody.replaceChildren();
  const rules = active?.rules || [];
  if (rules.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 8;
    td.className = "zh-note";
    td.textContent = "No rules configured in this profile yet.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const r of rules) {
    const tr = document.createElement("tr");

    const tdOn = document.createElement("td");
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = Boolean(r.enabled);
    chk.disabled = Boolean(active?.managed);
    chk.addEventListener("change", async () => {
      const lp = currentLocalState.profiles.find((p) => p.id === active.id);
      const lr = lp?.rules?.find((x) => x.id === r.id);
      if (lr) {
        lr.enabled = chk.checked;
        await saveAndRefresh();
      }
    });
    tdOn.appendChild(chk);

    const tdDir = document.createElement("td");
    tdDir.textContent = r.direction === "request" ? "Request" : "Response";
    const tdOp = document.createElement("td");
    tdOp.textContent = r.operation;
    const tdName = document.createElement("td");
    tdName.className = "zh-rule-name";
    tdName.textContent = r.name;
    const tdVal = document.createElement("td");
    tdVal.className = "zh-rule-meta";
    tdVal.textContent = r.operation === "remove" ? "—" : r.value;
    const tdFilt = document.createElement("td");
    tdFilt.className = "zh-rule-meta";
    tdFilt.textContent = r.urlFilter;

    const tdPol = document.createElement("td");
    const pol = isRulePermittedByPolicy(r, currentMerged.policy);
    const pill = document.createElement("span");
    pill.className = pol.allowed ? "zh-pill zh-pill-green" : "zh-pill zh-pill-red";
    pill.textContent = pol.allowed ? "Allowed" : "Blocked";
    if (!pol.allowed) {
      pill.title = pol.reason;
    }
    tdPol.appendChild(pill);

    const tdAct = document.createElement("td");
    if (!active?.managed) {
      const del = document.createElement("button");
      del.type = "button";
      del.className = "zh-btn zh-btn-sm zh-btn-danger";
      del.textContent = "Delete";
      del.addEventListener("click", async () => {
        const lp = currentLocalState.profiles.find((p) => p.id === active.id);
        if (lp) {
          lp.rules = lp.rules.filter((x) => x.id !== r.id);
          await saveAndRefresh();
        }
      });
      tdAct.appendChild(del);
    }

    tr.append(tdOn, tdDir, tdOp, tdName, tdVal, tdFilt, tdPol, tdAct);
    tbody.appendChild(tr);
  }
}

function renderPolicy() {
  const pol = currentMerged.policy;
  policyKv.replaceChildren(
    kvCard("Policy Enabled", pol.PolicyEnabled ? "true" : "false"),
    kvCard("Organization", pol.OrganizationName || "Unmanaged"),
    kvCard("Managed Profiles", String(currentMerged.managedProfileCount)),
    kvCard("Custom Profiles Allowed", pol.AllowCustomProfiles ? "true" : "false"),
    kvCard("Import/Export Allowed", pol.AllowImportExport ? "true" : "false"),
    kvCard("Blocked Domains", pol.BlockedDomains.length ? pol.BlockedDomains.join(", ") : "None"),
  );
  policyPre.textContent = JSON.stringify(pol, null, 2);
  licenseInput.value = currentLocalState.licenseKey || "";
  if (licenseInfo.valid) {
    setStatus(licenseStatus, `Offline Ed25519 verified: plan=${licenseInfo.plan}, kid=${licenseInfo.kid}`, "ok");
  } else if (currentMerged.licenseKey) {
    setStatus(licenseStatus, `License invalid (${licenseInfo.reason}). Free Core remains active.`, "err");
  } else {
    setStatus(licenseStatus, "");
  }
}

async function renderAudit() {
  const manifest = chrome.runtime.getManifest();
  let perms = { permissions: [], origins: [] };
  try {
    perms = await chrome.permissions.getAll();
  } catch {
    // non-fatal
  }
  auditKv.replaceChildren(
    kvCard("Version", `${manifest.version} (${BUILD_INFO.target})`),
    kvCard("CSP", manifest.content_security_policy?.extension_pages || "missing"),
    kvCard("Install host_permissions", String((manifest.host_permissions || []).length)),
    kvCard("Active API Permissions", (perms.permissions || []).join(", ") || "none"),
    kvCard("External Network Calls", "0 (connect-src 'none')"),
    kvCard("Reproducible Source SHA-256", BUILD_INFO.sourceTreeSha256),
  );
  const origins = perms.origins || [];
  auditOriginsPre.textContent = origins.length ? origins.join("\n") : "No host permissions granted yet (zero access to sites).";
}

async function refreshAll() {
  const [rawLocal, resp] = await Promise.all([readRawLocal(), sendMsg({ type: "zh:getState" })]);
  if (!resp.ok) {
    setStatus(rulesStatus, resp.error || "Could not load state.", "err");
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
  licenseInfo = await verifyLicenseKey(currentMerged.licenseKey);
  renderPlanPill();
  renderProfilesAndRules();
  renderPolicy();
  await renderAudit();
}

async function saveAndRefresh(nextState = currentLocalState) {
  const resp = await sendMsg({ type: "zh:saveState", state: nextState });
  if (!resp.ok) {
    setStatus(rulesStatus, resp.error || "Failed to save state.", "err");
    return false;
  }
  currentLocalState = nextState;
  currentMerged = resp.merged;
  currentBlocked = resp.blockedRules || [];
  licenseInfo = await verifyLicenseKey(currentMerged.licenseKey);
  renderPlanPill();
  renderProfilesAndRules();
  renderPolicy();
  return true;
}

toggleBtn.addEventListener("click", async () => {
  currentLocalState.enabled = !currentLocalState.enabled;
  await saveAndRefresh();
});

addProfBtn.addEventListener("click", async () => {
  if (isCustomBlocked()) {
    setStatus(rulesStatus, "Custom profiles are disabled by enterprise policy.", "err");
    return;
  }
  const name = newProfInput.value.trim().slice(0, 80);
  if (!name) {
    setStatus(rulesStatus, "Enter a profile name first.", "warn");
    return;
  }
  const id = `prof-${Date.now()}`;
  const draft = structuredClone(currentLocalState);
  draft.profiles.push({ id, name, managed: false, rules: [] });
  draft.activeProfileId = id;
  const ok = await saveAndRefresh(draft);
  if (!ok) {
    return;
  }
  newProfInput.value = "";
  setStatus(rulesStatus, `Created profile '${name}'.`, "ok");
});

delProfBtn.addEventListener("click", async () => {
  const active = activeProfile();
  if (!active || active.managed || currentLocalState.profiles.length <= 1) {
    return;
  }
  currentLocalState.profiles = currentLocalState.profiles.filter((p) => p.id !== active.id);
  currentLocalState.activeProfileId = currentLocalState.profiles[0].id;
  await saveAndRefresh();
  setStatus(rulesStatus, `Deleted profile '${active.name}'.`, "ok");
});

addRuleForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const active = activeProfile();
  if (!active || active.managed) {
    setStatus(rulesStatus, "Select an unlocked local profile.", "warn");
    return;
  }
  const v = validateHeaderRule({
    enabled: true,
    direction: document.getElementById("s-direction").value,
    operation: document.getElementById("s-operation").value,
    name: document.getElementById("s-name").value,
    value: document.getElementById("s-value").value,
    urlFilter: document.getElementById("s-filter").value || "*",
  });
  if (!v.valid) {
    setStatus(rulesStatus, v.errors.join(" "), "err");
    return;
  }
  const draft = structuredClone(currentLocalState);
  const lp = draft.profiles.find((p) => p.id === active.id);
  lp.rules.push(v.normalized);
  const ok = await saveAndRefresh(draft);
  if (!ok) {
    return;
  }
  document.getElementById("s-name").value = "";
  document.getElementById("s-value").value = "";
  setStatus(
    rulesStatus,
    v.warnings.length ? `Added (warning: ${v.warnings.join(" ")})` : `Added rule '${v.normalized.name}'.`,
    v.warnings.length ? "warn" : "ok",
  );
});

urlTestBtn.addEventListener("click", () => {
  const sample = urlTestInput.value.trim();
  const active = activeProfile();
  if (!sample || !active) {
    setStatus(urlTestOutput, "Enter a sample URL to test.", "warn");
    return;
  }
  const matched = (active.rules || []).filter((r) => r.enabled && doesUrlMatchFilter(sample, r.urlFilter));
  setStatus(
    urlTestOutput,
    matched.length
      ? `${matched.length} active rule(s) match: ${matched.map((r) => `${r.direction}:${r.operation}:${r.name}`).join(", ")}`
      : "0 active rules match that URL.",
    matched.length ? "ok" : "warn",
  );
});

exportJsonBtn.addEventListener("click", () => {
  if (isIoBlocked()) {
    setStatus(jsonStatus, "Import/Export is disabled by enterprise policy.", "err");
    return;
  }
  jsonArea.value = exportProfileJson(currentLocalState.profiles);
  setStatus(jsonStatus, `Exported ${currentLocalState.profiles.length} local profile(s).`, "ok");
});

importJsonBtn.addEventListener("click", async () => {
  if (isIoBlocked() || isCustomBlocked()) {
    setStatus(
      jsonStatus,
      isIoBlocked() ? "Import/Export is disabled by enterprise policy." : "Custom profiles are disabled by enterprise policy.",
      "err",
    );
    return;
  }
  try {
    const imported = importProfileJson(jsonArea.value);
    const draft = structuredClone(currentLocalState);
    draft.profiles.push(...imported);
    const ok = await saveAndRefresh(draft);
    if (!ok) {
      return;
    }
    setStatus(jsonStatus, `Imported ${imported.length} profile(s) locally.`, "ok");
  } catch (err) {
    setStatus(jsonStatus, String(err?.message || err), "err");
  }
});

sealBundleBtn.addEventListener("click", async () => {
  if (isIoBlocked()) {
    setStatus(bundleStatus, "Import/Export is disabled by enterprise policy.", "err");
    return;
  }
  if (!licenseInfo.valid) {
    setStatus(bundleStatus, "Encrypted AES-256-GCM Team Bundles require an offline Pro (LZH1) license.", "warn");
    return;
  }
  try {
    bundleArea.value = await sealEncryptedBundle(currentLocalState.profiles, bundlePass.value);
    setStatus(bundleStatus, "Encrypted LZH_BUNDLE_V1 created locally (safe for Git/SharePoint).", "ok");
  } catch (err) {
    setStatus(bundleStatus, String(err?.message || err), "err");
  }
});

openBundleBtn.addEventListener("click", async () => {
  if (isIoBlocked() || isCustomBlocked()) {
    setStatus(
      bundleStatus,
      isIoBlocked() ? "Import/Export is disabled by enterprise policy." : "Custom profiles are disabled by enterprise policy.",
      "err",
    );
    return;
  }
  if (!licenseInfo.valid) {
    setStatus(bundleStatus, "Encrypted AES-256-GCM Team Bundles require an offline Pro (LZH1) license.", "warn");
    return;
  }
  try {
    const imported = await openEncryptedBundle(bundleArea.value, bundlePass.value);
    const draft = structuredClone(currentLocalState);
    draft.profiles.push(...imported);
    const ok = await saveAndRefresh(draft);
    if (!ok) {
      return;
    }
    setStatus(bundleStatus, `Verified SHA-256 & imported ${imported.length} profile(s).`, "ok");
  } catch (err) {
    setStatus(bundleStatus, String(err?.message || err), "err");
  }
});

redactHarBtn.addEventListener("click", () => {
  if (!licenseInfo.valid) {
    setStatus(harStatus, "HAR Secret Redactor requires an offline Pro (LZH1) license.", "warn");
    return;
  }
  try {
    const parsed = JSON.parse(harArea.value);
    const extras = harExtra.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const { har, redactedCount } = redactHarHeaders(parsed, extras);
    harArea.value = JSON.stringify(har, null, 2);
    setStatus(harStatus, `Redacted ${redactedCount} sensitive header/cookie value(s) strictly in memory.`, "ok");
  } catch (err) {
    setStatus(harStatus, `Invalid HAR JSON: ${String(err?.message || err)}`, "err");
  }
});

activateLicenseBtn.addEventListener("click", async () => {
  const candidate = licenseInput.value.trim();
  const check = await verifyLicenseKey(candidate);
  if (!check.valid) {
    setStatus(licenseStatus, `Verification failed: ${check.reason}`, "err");
    return;
  }
  currentLocalState.licenseKey = candidate;
  await saveAndRefresh();
  setStatus(licenseStatus, `Activated offline Pro plan '${check.plan}' (kid=${check.kid}).`, "ok");
});

clearLicenseBtn.addEventListener("click", async () => {
  currentLocalState.licenseKey = "";
  await saveAndRefresh();
  setStatus(licenseStatus, "Removed local license key.", "ok");
});

auditRefreshBtn.addEventListener("click", () => {
  void renderAudit();
  setStatus(auditStatus, "Permissions refreshed.", "ok");
});

auditRevokeBtn.addEventListener("click", async () => {
  try {
    const perms = await chrome.permissions.getAll();
    const origins = perms?.origins || [];
    if (!origins.length) {
      setStatus(auditStatus, "No host permissions to revoke.", "ok");
      return;
    }
    const ok = await chrome.permissions.remove({ origins });
    await renderAudit();
    setStatus(auditStatus, ok ? `Revoked ${origins.length} origin permission(s).` : "Could not revoke origins.", ok ? "ok" : "warn");
  } catch (err) {
    setStatus(auditStatus, String(err?.message || err), "warn");
  }
});

void refreshAll();
