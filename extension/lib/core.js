/**
 * ZeroHeader Core Engine — Pure ES Module (zero external network APIs, zero DOM deps).
 * Shared identically between Chromium MV3 Extension and Node.js 22 unit tests.
 */

export const LICENSE_PREFIX = "LZH1";
export const LICENSE_DOMAIN_TAG = "LIEBREICH-ZEROHEADER-PRO-V1";
export const PINNED_ED25519_KID = "lb-ed25519-50b16adf70182856";
export const PINNED_ED25519_HEX = "617a039230d0fcbd99c468b7c9c2f96d2ca49befd45d98aceeebab697e0fe67f";
export const PINNED_ED25519_SPKI_B64 = "MCowBQYDK2VwAyEAYXoDkjDQ/L2ZxGi3ycL5bSykm+/UXZis7uuraX4P5n8=";

export const VALID_PLANS = new Set(["dev_pro", "team_pro", "enterprise"]);
export const VALID_DIRECTIONS = new Set(["request", "response"]);
export const VALID_OPERATIONS = new Set(["set", "append", "remove"]);
export const ALL_RESOURCE_TYPES = [
  "main_frame",
  "sub_frame",
  "stylesheet",
  "script",
  "image",
  "font",
  "object",
  "xmlhttprequest",
  "ping",
  "media",
  "websocket",
  "other",
];

export const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/;
export const APPENDABLE_REQUEST_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "access-control-request-headers",
  "cache-control",
  "connection",
  "content-language",
  "cookie",
  "forwarded",
  "if-match",
  "if-none-match",
  "keep-alive",
  "range",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "user-agent",
  "via",
  "want-digest",
  "x-forwarded-for",
]);

export const RESTRICTED_BROWSER_HEADERS = new Set([
  "accept-charset",
  "accept-encoding",
  "access-control-request-headers",
  "access-control-request-method",
  "connection",
  "content-length",
  "date",
  "dnt",
  "expect",
  "host",
  "keep-alive",
  "origin",
  "permissions-policy",
  "referer",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "via",
]);

export const DEFAULT_SECRET_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-session-token",
  "x-access-token",
  "api-key",
]);

export const DEFAULT_STATE = () => ({
  version: 1,
  enabled: true,
  activeProfileId: "dev",
  licenseKey: "",
  profiles: [
    {
      id: "dev",
      name: "Dev",
      managed: false,
      rules: [
        {
          id: "r-dev-1",
          enabled: false,
          direction: "request",
          operation: "set",
          name: "X-Debug-Mode",
          value: "1",
          urlFilter: "http://127.0.0.1/*",
        },
      ],
    },
    {
      id: "staging",
      name: "Staging",
      managed: false,
      rules: [],
    },
    {
      id: "prod",
      name: "Prod (Safe)",
      managed: false,
      rules: [],
    },
  ],
});

const te = new TextEncoder();
const td = new TextDecoder();

export function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64u) {
  const s = String(b64u || "").trim();
  if (!/^[A-Za-z0-9\-_]+$/.test(s)) {
    throw new Error("Invalid base64url encoding");
  }
  const padLen = (4 - (s.length % 4)) % 4;
  return base64ToBytes(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen));
}

export async function sha256Hex(bytes) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function validateHeaderRule(rule) {
  const errors = [];
  const warnings = [];
  if (!rule || typeof rule !== "object") {
    return { valid: false, errors: ["Rule must be an object."], warnings };
  }
  const direction = String(rule.direction || "").toLowerCase();
  const operation = String(rule.operation || "").toLowerCase();
  const name = String(rule.name || "").trim();
  const value = String(rule.value ?? "");
  const urlFilter = String(rule.urlFilter || "*").trim() || "*";

  if (!VALID_DIRECTIONS.has(direction)) {
    errors.push(`Invalid direction '${direction}' (expected 'request' or 'response').`);
  }
  if (!VALID_OPERATIONS.has(operation)) {
    errors.push(`Invalid operation '${operation}' (expected 'set', 'append', or 'remove').`);
  }
  if (!HEADER_NAME_RE.test(name)) {
    errors.push(`Invalid RFC 9110 header name '${name}'.`);
  }
  if (/[\r\n\0]/.test(value)) {
    errors.push("Header value must not contain CR, LF, or NUL control characters.");
  }
  if (urlFilter.length > 512 || /[\r\n\0]/.test(urlFilter)) {
    errors.push("URL filter is invalid or exceeds 512 characters.");
  }
  if (operation === "set" && !value.length) {
    warnings.push("Empty value will set an empty header.");
  }
  if (operation === "append" && !value.length) {
    errors.push("Append operation requires a non-empty value.");
  }
  if (direction === "request" && operation === "append" && HEADER_NAME_RE.test(name) && !APPENDABLE_REQUEST_HEADERS.has(name.toLowerCase())) {
    errors.push(
      `Chromium MV3 only allows 'append' on standard multi-value request headers (e.g. Accept, Accept-Language, Cache-Control, Cookie, X-Forwarded-For). Use 'set' for '${name}'.`,
    );
  }
  if (direction === "request" && RESTRICTED_BROWSER_HEADERS.has(name.toLowerCase())) {
    warnings.push(`Header '${name}' is browser-managed and Chromium may ignore modifications.`);
  }
  return {
    valid: errors.length === 0,
    errors,
    warnings,
    normalized: {
      id: String(rule.id || `r-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`).slice(0, 64),
      enabled: Boolean(rule.enabled),
      direction,
      operation,
      name,
      value: operation === "remove" ? "" : value,
      urlFilter,
    },
  };
}

function isValidDomainHostname(host) {
  if (!host || host.length > 253) {
    return false;
  }
  if (host === "localhost") {
    return true;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return host.split(".").every((oct) => Number(oct) <= 255);
  }
  return host.includes(".") && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(host);
}

function toDnrDomains(patterns) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(patterns) ? patterns : []) {
    const cleaned = String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/^\*\./, "")
      .replace(/:\d+$/, "")
      .replace(/\.+$/, "");
    if (!cleaned || cleaned.includes("*") || !isValidDomainHostname(cleaned)) {
      continue;
    }
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

export function normalizeUrlFilter(raw) {
  const s = String(raw || "").trim();
  if (!s || s === "*" || s === "*://*/*") {
    return "*";
  }
  if (s.startsWith("||")) {
    if (/^\|\|[A-Za-z0-9.\-]+(?::\d+)?$/.test(s)) {
      return `${s}^`;
    }
    return s;
  }
  if (s.startsWith("|http://") || s.startsWith("|https://")) {
    if (/^\|https?:\/\/[A-Za-z0-9.\-]+(?::\d+)?$/i.test(s)) {
      return `${s}^`;
    }
    return s;
  }
  if (/^https?:\/\//i.test(s)) {
    if (/^https?:\/\/[A-Za-z0-9.\-]+(?::\d+)?$/i.test(s)) {
      return `|${s}^`;
    }
    return `|${s}`;
  }
  if (s.startsWith("*.")) {
    return `||${s.slice(2).replace(/\/+$/, "")}^`;
  }
  if (/^[A-Za-z0-9.\-]+(?::\d+)?$/.test(s)) {
    return `||${s}^`;
  }
  return s;
}

export function extractHostFromFilter(urlFilter) {
  const s = String(urlFilter || "").trim().toLowerCase();
  if (!s || s === "*" || s === "*://*/*") {
    return null;
  }
  if (s.startsWith("||")) {
    const rest = s.slice(2);
    const m = rest.match(/^([a-z0-9.\-]+)(?::\d+)?(?=[\^/?#]|$)/);
    if (!m) {
      return null;
    }
    const candidate = m[1].replace(/\.+$/, "");
    return isValidDomainHostname(candidate) ? candidate : null;
  }
  const stripped = s.startsWith("|") ? s.slice(1) : s;
  if (/^https?:\/\//i.test(stripped)) {
    const afterScheme = stripped.replace(/^https?:\/\//i, "");
    const authority = afterScheme.split(/[/?#\^]/)[0];
    if (!authority || authority.includes("@")) {
      return null;
    }
    const hostPart = authority.replace(/:\d+$/, "").replace(/\.+$/, "");
    if (hostPart.startsWith("*.")) {
      const base = hostPart.slice(2);
      return isValidDomainHostname(base) ? `*.${base}` : null;
    }
    if (hostPart.includes("*")) {
      return null;
    }
    return isValidDomainHostname(hostPart) ? hostPart : null;
  }
  if (stripped.startsWith("*.")) {
    const base = stripped.slice(2).split(/[/?#\^:]/)[0].replace(/\.+$/, "");
    return isValidDomainHostname(base) ? `*.${base}` : null;
  }
  const bare = stripped.match(/^([a-z0-9.\-]+)(?::\d+)?(?:[/?#\^]|$)/);
  if (!bare) {
    return null;
  }
  const candidate = bare[1].replace(/\.+$/, "");
  // Reject non-host path fragments like "a/b" that lack a dot and are not localhost.
  return isValidDomainHostname(candidate) ? candidate : null;
}

export function hostMatchesPattern(host, pattern) {
  const h = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
  const p = String(pattern || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!h || !p) {
    return false;
  }
  if (p === "*") {
    return true;
  }
  if (p.startsWith("*.")) {
    const base = p.slice(2);
    return h === base || h.endsWith(`.${base}`);
  }
  return h === p;
}

export function originPatternForFilter(urlFilter) {
  const s = String(urlFilter || "").trim();
  if (!s || s === "*" || s === "*://*/*") {
    return null;
  }
  const cleaned = s.startsWith("||") ? `https://${s.slice(2)}` : s.replace(/^\|/, "");
  try {
    const u = new URL(cleaned.replace(/\^.*$/, "").replace(/\*.*$/, ""));
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return null;
    }
    return `${u.protocol}//${u.hostname}/*`;
  } catch {
    const host = extractHostFromFilter(s);
    if (host && !host.includes("*")) {
      return `https://${host}/*`;
    }
    return null;
  }
}

export function isRulePermittedByPolicy(rule, policy) {
  if (!policy || !policy.PolicyEnabled) {
    return { allowed: true, reason: "" };
  }
  const host = extractHostFromFilter(rule.urlFilter);
  const blocked = Array.isArray(policy.BlockedDomains) ? policy.BlockedDomains : [];
  const allowed = Array.isArray(policy.AllowedDomains) ? policy.AllowedDomains : [];

  if (blocked.some((pat) => String(pat || "").trim() === "*")) {
    return { allowed: false, reason: "All domains are blocked by enterprise BlockedDomains wildcard policy." };
  }
  if (host && blocked.some((pat) => hostMatchesPattern(host, pat))) {
    return { allowed: false, reason: `Blocked by enterprise policy (${host})` };
  }
  if (!host && blocked.length > 0) {
    return { allowed: false, reason: "Wildcard or non-host URL filter disallowed while BlockedDomains policy is active." };
  }
  if (allowed.length > 0) {
    if (!host || host.includes("*")) {
      return { allowed: false, reason: "Wildcard or non-host URL filter disallowed while AllowedDomains policy is active." };
    }
    if (!allowed.some((pat) => hostMatchesPattern(host, pat))) {
      return { allowed: false, reason: `Host '${host}' is not in AllowedDomains enterprise policy.` };
    }
  }
  return { allowed: true, reason: "" };
}

export function mergeManagedPolicy(managed, localState) {
  const base = localState && typeof localState === "object" ? structuredClone(localState) : DEFAULT_STATE();
  const policyEnabled = Boolean(managed && managed.PolicyEnabled);
  const policy = {
    PolicyEnabled: policyEnabled,
    AllowCustomProfiles: managed && typeof managed.AllowCustomProfiles === "boolean" ? managed.AllowCustomProfiles : true,
    AllowImportExport: managed && typeof managed.AllowImportExport === "boolean" ? managed.AllowImportExport : true,
    AllowedDomains: Array.isArray(managed?.AllowedDomains) ? managed.AllowedDomains.map(String).filter(Boolean) : [],
    BlockedDomains: Array.isArray(managed?.BlockedDomains) ? managed.BlockedDomains.map(String).filter(Boolean) : [],
    OrganizationName: typeof managed?.OrganizationName === "string" ? managed.OrganizationName.slice(0, 120) : "",
    EnterpriseLicenseKey: typeof managed?.EnterpriseLicenseKey === "string" ? managed.EnterpriseLicenseKey.trim() : "",
  };

  let managedProfiles = [];
  if (policyEnabled && typeof managed?.LockedProfilesJson === "string" && managed.LockedProfilesJson.trim()) {
    try {
      const parsed = JSON.parse(managed.LockedProfilesJson);
      if (Array.isArray(parsed)) {
        managedProfiles = parsed
          .filter((p) => p && typeof p === "object" && p.id && p.name)
          .map((p) => ({
            id: `managed:${String(p.id).slice(0, 48)}`,
            name: String(p.name).slice(0, 80),
            managed: true,
            rules: Array.isArray(p.rules)
              ? p.rules
                  .map((r) => validateHeaderRule(r))
                  .filter((v) => v.valid)
                  .map((v) => v.normalized)
              : [],
          }));
      }
    } catch {
      managedProfiles = [];
    }
  }

  const localProfiles = (Array.isArray(base.profiles) ? base.profiles : [])
    .filter((p) => !p.managed)
    .map((p) => ({ ...p, managed: false }));

  const effectiveProfiles =
    policyEnabled && !policy.AllowCustomProfiles ? [...managedProfiles] : [...managedProfiles, ...localProfiles];

  const activeExists = effectiveProfiles.some((p) => p.id === base.activeProfileId);
  const activeProfileId = activeExists ? base.activeProfileId : effectiveProfiles[0]?.id || "";
  const effectiveLicenseKey = policy.EnterpriseLicenseKey || String(base.licenseKey || "").trim();

  return {
    policy,
    enabled: Boolean(base.enabled),
    activeProfileId,
    licenseKey: effectiveLicenseKey,
    profiles: effectiveProfiles,
    managedProfileCount: managedProfiles.length,
  };
}

export function buildDnrRules(mergedState) {
  const blockedRules = [];
  if (!mergedState || !mergedState.enabled) {
    return { dnrRules: [], blockedRules };
  }
  const active = (mergedState.profiles || []).find((p) => p.id === mergedState.activeProfileId);
  if (!active || !Array.isArray(active.rules)) {
    return { dnrRules: [], blockedRules };
  }

  const policy = mergedState.policy;
  const policyEnabled = Boolean(policy && policy.PolicyEnabled);
  const policyBlockedPatterns = policyEnabled && Array.isArray(policy.BlockedDomains) ? policy.BlockedDomains : [];
  const policyAllowedPatterns = policyEnabled && Array.isArray(policy.AllowedDomains) ? policy.AllowedDomains : [];
  const excludedRequestDomains = policyEnabled ? toDnrDomains(policyBlockedPatterns) : [];
  const effectiveAllowedDomains = policyEnabled
    ? toDnrDomains(policyAllowedPatterns).filter(
        (d) => !policyBlockedPatterns.some((pat) => hostMatchesPattern(d, pat)),
      )
    : [];

  const dnrRules = [];
  let nextId = 1;
  for (const rawRule of active.rules) {
    if (!rawRule || !rawRule.enabled) {
      continue;
    }
    const v = validateHeaderRule(rawRule);
    if (!v.valid) {
      continue;
    }
    const rule = v.normalized;
    const polCheck = isRulePermittedByPolicy(rule, policy);
    if (!polCheck.allowed) {
      blockedRules.push({ rule, reason: polCheck.reason });
      continue;
    }

    const headerEntry = {
      header: rule.name,
      operation: rule.operation,
    };
    if (rule.operation !== "remove") {
      headerEntry.value = rule.value;
    }

    const action = { type: "modifyHeaders" };
    if (rule.direction === "request") {
      action.requestHeaders = [headerEntry];
    } else {
      action.responseHeaders = [headerEntry];
    }

    const filter = normalizeUrlFilter(rule.urlFilter);
    const condition = {
      resourceTypes: ALL_RESOURCE_TYPES,
      urlFilter: filter,
    };

    if (policyEnabled) {
      if (excludedRequestDomains.length > 0) {
        condition.excludedRequestDomains = [...excludedRequestDomains];
      }
      if (policyAllowedPatterns.length > 0) {
        const ruleHost = extractHostFromFilter(filter);
        const concreteHost =
          ruleHost && !ruleHost.includes("*") && isValidDomainHostname(ruleHost.replace(/:\d+$/, ""))
            ? ruleHost.replace(/:\d+$/, "")
            : null;
        const reqDomains = concreteHost ? [concreteHost] : effectiveAllowedDomains;
        if (reqDomains.length === 0) {
          blockedRules.push({ rule, reason: "No permitted requestDomains remain under enterprise policy." });
          continue;
        }
        condition.requestDomains = [...reqDomains];
      }
    }

    dnrRules.push({
      id: nextId,
      priority: active.managed ? 2 : 1,
      action,
      condition,
    });
    nextId += 1;
  }

  return { dnrRules, blockedRules };
}

export function exportProfileJson(profiles) {
  return JSON.stringify(
    {
      schema: "zeroheader.profiles.v1",
      exportedAt: new Date().toISOString(),
      profiles: (profiles || []).map((p) => ({
        id: String(p.id),
        name: String(p.name),
        rules: (p.rules || []).map((r) => validateHeaderRule(r).normalized).filter(Boolean),
      })),
    },
    null,
    2,
  );
}

export function importProfileJson(rawText) {
  const parsed = JSON.parse(String(rawText || ""));
  const list = Array.isArray(parsed) ? parsed : parsed?.profiles;
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error("Expected a JSON object with a non-empty 'profiles' array.");
  }
  const clean = [];
  for (const p of list) {
    if (!p || typeof p !== "object" || !p.name) {
      throw new Error("Every imported profile must have a 'name'.");
    }
    const rules = [];
    for (const r of Array.isArray(p.rules) ? p.rules : []) {
      const v = validateHeaderRule(r);
      if (!v.valid) {
        throw new Error(`Invalid rule in profile '${p.name}': ${v.errors.join(" ")}`);
      }
      rules.push(v.normalized);
    }
    clean.push({
      id: String(p.id || `imp-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`).replace(/^managed:/, "local-"),
      name: String(p.name).slice(0, 80),
      managed: false,
      rules,
    });
  }
  return clean;
}

export async function sealEncryptedBundle(profiles, passphrase) {
  const pw = String(passphrase || "");
  if (pw.length < 8) {
    throw new Error("Passphrase must be at least 8 characters.");
  }
  const plaintext = te.encode(exportProfileJson(profiles));
  const plainHash = await sha256Hex(plaintext);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const iterations = 210000;

  const baseKey = await globalThis.crypto.subtle.importKey("raw", te.encode(pw), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const ctBuf = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, plaintext);
  return JSON.stringify(
    {
      format: "LZH_BUNDLE_V1",
      kdf: "PBKDF2-SHA256",
      iterations,
      cipher: "AES-256-GCM",
      saltB64: bytesToBase64(salt),
      ivB64: bytesToBase64(iv),
      ctB64: bytesToBase64(new Uint8Array(ctBuf)),
      sha256: plainHash,
    },
    null,
    2,
  );
}

export async function openEncryptedBundle(envelopeText, passphrase) {
  const pw = String(passphrase || "");
  if (!pw) {
    throw new Error("Passphrase is required.");
  }
  const env = JSON.parse(String(envelopeText || ""));
  if (!env || env.format !== "LZH_BUNDLE_V1" || env.cipher !== "AES-256-GCM" || env.kdf !== "PBKDF2-SHA256") {
    throw new Error("Unsupported or corrupted ZeroHeader encrypted bundle format.");
  }
  const iterations = Number(env.iterations);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) {
    throw new Error("Invalid PBKDF2 iteration count in encrypted bundle.");
  }
  const salt = base64ToBytes(env.saltB64);
  const iv = base64ToBytes(env.ivB64);
  const ct = base64ToBytes(env.ctB64);
  if (salt.length < 16 || iv.length !== 12 || ct.length < 17) {
    throw new Error("Encrypted bundle parameters are truncated or invalid.");
  }

  const baseKey = await globalThis.crypto.subtle.importKey("raw", te.encode(pw), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  let ptBuf;
  try {
    ptBuf = await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
  } catch {
    throw new Error("Decryption failed (wrong passphrase or tampered bundle).");
  }
  const ptBytes = new Uint8Array(ptBuf);
  const actualHash = await sha256Hex(ptBytes);
  if (env.sha256 && actualHash !== String(env.sha256).toLowerCase()) {
    throw new Error("Plaintext SHA-256 mismatch (bundle integrity check failed).");
  }
  return importProfileJson(td.decode(ptBytes));
}

export async function verifyLicenseKey(licenseKey, opts = {}) {
  const key = String(licenseKey || "").trim();
  if (!key) {
    return { valid: false, plan: "free", reason: "empty_key", payload: null };
  }
  const parts = key.split(".");
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, plan: "free", reason: "invalid_format", payload: null };
  }

  let payloadBytes;
  let sigBytes;
  try {
    payloadBytes = base64UrlToBytes(parts[1]);
    sigBytes = base64UrlToBytes(parts[2]);
  } catch {
    return { valid: false, plan: "free", reason: "invalid_encoding", payload: null };
  }
  if (sigBytes.length !== 64) {
    return { valid: false, plan: "free", reason: "invalid_signature_length", payload: null };
  }

  const spkiB64 = String(opts.spkiB64 || PINNED_ED25519_SPKI_B64);
  let pubKey;
  try {
    pubKey = await globalThis.crypto.subtle.importKey(
      "spki",
      base64ToBytes(spkiB64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch (err) {
    return {
      valid: false,
      plan: "free",
      reason: err && err.name === "NotSupportedError" ? "browser_ed25519_unsupported" : "invalid_public_key",
      payload: null,
    };
  }

  const prefixBytes = te.encode(`${LICENSE_DOMAIN_TAG}\n`);
  const signingInput = new Uint8Array(prefixBytes.length + payloadBytes.length);
  signingInput.set(prefixBytes, 0);
  signingInput.set(payloadBytes, prefixBytes.length);

  const ok = await globalThis.crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigBytes, signingInput);
  if (!ok) {
    return { valid: false, plan: "free", reason: "signature_mismatch", payload: null };
  }

  let payload;
  try {
    payload = JSON.parse(td.decode(payloadBytes));
  } catch {
    return { valid: false, plan: "free", reason: "invalid_payload_json", payload: null };
  }
  if (!payload || typeof payload !== "object" || !VALID_PLANS.has(String(payload.plan || ""))) {
    return { valid: false, plan: "free", reason: "unknown_plan", payload: null };
  }
  if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat)) {
    return { valid: false, plan: "free", reason: "invalid_iat", payload: null };
  }
  const nowSec = typeof opts.nowSec === "number" ? opts.nowSec : Math.floor(Date.now() / 1000);
  if (payload.exp !== undefined && payload.exp !== null) {
    if (typeof payload.exp !== "number" || !Number.isInteger(payload.exp)) {
      return { valid: false, plan: "free", reason: "invalid_exp", payload: null };
    }
    if (payload.exp <= nowSec) {
      return { valid: false, plan: "free", reason: "expired", payload };
    }
  }
  return {
    valid: true,
    plan: String(payload.plan),
    reason: "ok",
    kid: PINNED_ED25519_KID,
    payload,
  };
}

export function redactHarHeaders(harObj, extraSecretHeaders = []) {
  const secretSet = new Set(DEFAULT_SECRET_HEADERS);
  for (const h of extraSecretHeaders) {
    const clean = String(h || "").trim().toLowerCase();
    if (clean) {
      secretSet.add(clean);
    }
  }
  const clone = structuredClone(harObj);
  let redactedCount = 0;

  const scrubList = (arr) => {
    if (!Array.isArray(arr)) {
      return;
    }
    for (const hdr of arr) {
      if (hdr && typeof hdr === "object" && typeof hdr.name === "string") {
        if (secretSet.has(hdr.name.trim().toLowerCase())) {
          hdr.value = "[REDACTED_BY_ZEROHEADER]";
          redactedCount += 1;
        }
      }
    }
  };

  const entries = clone?.log?.entries;
  if (Array.isArray(entries)) {
    for (const entry of entries) {
      scrubList(entry?.request?.headers);
      scrubList(entry?.response?.headers);
      if (Array.isArray(entry?.request?.cookies) && entry.request.cookies.length) {
        entry.request.cookies = entry.request.cookies.map((c) => {
          redactedCount += 1;
          return { ...c, value: "[REDACTED_BY_ZEROHEADER]" };
        });
      }
      if (Array.isArray(entry?.response?.cookies) && entry.response.cookies.length) {
        entry.response.cookies = entry.response.cookies.map((c) => {
          redactedCount += 1;
          return { ...c, value: "[REDACTED_BY_ZEROHEADER]" };
        });
      }
    }
  }
  return { har: clone, redactedCount };
}

export function doesUrlMatchFilter(sampleUrl, urlFilter) {
  const f = normalizeUrlFilter(urlFilter);
  if (f === "*") {
    return true;
  }
  const u = String(sampleUrl || "").trim();
  if (!u) {
    return false;
  }
  if (f.startsWith("||")) {
    const rest = f.slice(2);
    const slashIdx = rest.indexOf("/");
    const hostPart = (slashIdx === -1 ? rest : rest.slice(0, slashIdx)).replace(/\^$/, "").replace(/:\d+$/, "");
    const pathPart = slashIdx === -1 ? "" : rest.slice(slashIdx);
    try {
      const parsed = new URL(u);
      const hostOk = hostMatchesPattern(parsed.hostname, hostPart) || hostMatchesPattern(parsed.hostname, `*.${hostPart}`);
      if (!hostOk) {
        return false;
      }
      if (!pathPart) {
        return true;
      }
      const pathRe = pathPart.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
      return new RegExp(`^${pathRe}`, "i").test(`${parsed.pathname}${parsed.search}`);
    } catch {
      return false;
    }
  }
  const hasCaretEnd = f.endsWith("^");
  const core = f.replace(/^\|/, "").replace(/\^$/, "");
  const escaped = core.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}${hasCaretEnd ? "(?:[/?#:]|$)" : ""}`, "i").test(u);
}
