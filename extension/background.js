/**
 * ZeroHeader MV3 Service Worker — Provably Zero-Network (connect-src 'none').
 * Synchronizes local + chrome.storage.managed corporate rules to declarativeNetRequest.
 */

import { DEFAULT_STATE, buildDnrRules, mergeManagedPolicy } from "./lib/core.js";

const STORAGE_KEY = "zeroheader_state_v1";
let syncChain = Promise.resolve();

async function readManagedPolicy() {
  try {
    return (await chrome.storage.managed.get(null)) || {};
  } catch {
    return {};
  }
}

async function readLocalState() {
  const res = await chrome.storage.local.get(STORAGE_KEY);
  if (!res || !res[STORAGE_KEY]) {
    const initial = DEFAULT_STATE();
    await chrome.storage.local.set({ [STORAGE_KEY]: initial });
    return initial;
  }
  return res[STORAGE_KEY];
}

async function applyAndPersistState(nextState) {
  const [managed, prevLocal] = await Promise.all([readManagedPolicy(), readLocalState()]);
  const policyEnabled = Boolean(managed && managed.PolicyEnabled);
  const customBlocked = policyEnabled && managed.AllowCustomProfiles === false;
  const sanitizedState = structuredClone(nextState || prevLocal);
  if (customBlocked) {
    sanitizedState.profiles = structuredClone(prevLocal.profiles || []);
  }
  const merged = mergeManagedPolicy(managed, sanitizedState);
  const { dnrRules, blockedRules } = buildDnrRules(merged);

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);
  // Apply browser rules BEFORE writing storage so rejected rules never poison state.
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules: dnrRules,
  });

  await chrome.storage.local.set({ [STORAGE_KEY]: sanitizedState });
  await updateBadge(merged, dnrRules.length);
  return { merged, activeRuleCount: dnrRules.length, blockedRules };
}

async function updateBadge(merged, count) {
  if (!merged.enabled) {
    await chrome.action.setBadgeText({ text: "OFF" });
    await chrome.action.setBadgeBackgroundColor({ color: "#667085" });
  } else if (count > 0) {
    await chrome.action.setBadgeText({ text: String(count) });
    await chrome.action.setBadgeBackgroundColor({ color: "#0b63f6" });
  } else {
    await chrome.action.setBadgeText({ text: "" });
  }
}

async function syncRulesInner() {
  const [managed, localState] = await Promise.all([readManagedPolicy(), readLocalState()]);
  const merged = mergeManagedPolicy(managed, localState);
  const { dnrRules, blockedRules } = buildDnrRules(merged);

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules: dnrRules,
  });
  await updateBadge(merged, dnrRules.length);

  return { merged, activeRuleCount: dnrRules.length, blockedRules };
}

function enqueue(fn) {
  const next = syncChain.then(fn, fn);
  syncChain = next.catch(() => {});
  return next;
}

function syncRulesToBrowser() {
  return enqueue(syncRulesInner);
}

chrome.runtime.onInstalled.addListener(() => {
  void syncRulesToBrowser();
});

chrome.runtime.onStartup.addListener(() => {
  void syncRulesToBrowser();
});

chrome.storage.onChanged.addListener((_changes, areaName) => {
  if (areaName === "managed") {
    void syncRulesToBrowser();
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") {
    return false;
  }
  if (message.type === "zh:getState") {
    syncRulesToBrowser()
      .then((result) => sendResponse({ ok: true, ...result }))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }
  if (message.type === "zh:saveState") {
    enqueue(() => applyAndPersistState(message.state))
      .then((result) => sendResponse({ ok: true, ...result }))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }
  return false;
});
