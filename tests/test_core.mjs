import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_STATE,
  LICENSE_DOMAIN_TAG,
  LICENSE_PREFIX,
  buildDnrRules,
  bytesToBase64Url,
  doesUrlMatchFilter,
  exportProfileJson,
  importProfileJson,
  mergeManagedPolicy,
  openEncryptedBundle,
  originPatternForFilter,
  redactHarHeaders,
  sealEncryptedBundle,
  validateHeaderRule,
  verifyLicenseKey,
} from "../extension/lib/core.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXT_DIR = path.join(ROOT, "extension");

function mintTestLicense(plan, exp = null, tagOverride = null) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiB64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const payload = { plan, iat: 1798600000, exp, ord: "TEST-ZH-001" };
  const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
  const tag = tagOverride ?? LICENSE_DOMAIN_TAG;
  const sigInput = Buffer.concat([Buffer.from(`${tag}\n`, "utf8"), payloadBytes]);
  const sig = crypto.sign(null, sigInput, privateKey);
  const key = `${LICENSE_PREFIX}.${bytesToBase64Url(payloadBytes)}.${bytesToBase64Url(sig)}`;
  return { key, spkiB64, payload };
}

test("RFC 9110 header validation rejects bad names, CRLF injection, empty append", () => {
  const ok = validateHeaderRule({
    enabled: true,
    direction: "request",
    operation: "set",
    name: "X-ZeroHeader-Test",
    value: "ok-123",
    urlFilter: "http://127.0.0.1/*",
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.errors.length, 0);

  const badName = validateHeaderRule({ direction: "request", operation: "set", name: "Bad Header:", value: "1" });
  assert.equal(badName.valid, false);

  const crlf = validateHeaderRule({ direction: "request", operation: "set", name: "X-Test", value: "a\r\nb" });
  assert.equal(crlf.valid, false);

  const emptyAppend = validateHeaderRule({ direction: "request", operation: "append", name: "Accept-Language", value: "" });
  assert.equal(emptyAppend.valid, false);

  // Chromium MV3 DNR rejects 'append' on non-standard custom request headers!
  const customReqAppend = validateHeaderRule({ direction: "request", operation: "append", name: "X-ZeroHeader-App", value: "part2" });
  assert.equal(customReqAppend.valid, false);
  assert.match(customReqAppend.errors[0], /standard multi-value/);

  const stdReqAppend = validateHeaderRule({ direction: "request", operation: "append", name: "Accept-Language", value: "de-DE" });
  assert.equal(stdReqAppend.valid, true);

  const rem = validateHeaderRule({ direction: "response", operation: "remove", name: "X-Remove-Me", value: "ignored" });
  assert.equal(rem.valid, true);
  assert.equal(rem.normalized.value, "");
});

test("buildDnrRules emits valid MV3 modifyHeaders rules and omits value on remove", () => {
  const st = DEFAULT_STATE();
  st.enabled = true;
  st.activeProfileId = "dev";
  st.profiles[0].rules = [
    { id: "1", enabled: true, direction: "request", operation: "set", name: "X-Req", value: "v1", urlFilter: "http://127.0.0.1/*" },
    { id: "2", enabled: true, direction: "request", operation: "append", name: "Accept-Language", value: "de-DE", urlFilter: "api.example.com" },
    { id: "3", enabled: true, direction: "response", operation: "remove", name: "X-Secret", value: "", urlFilter: "*" },
    { id: "4", enabled: false, direction: "request", operation: "set", name: "X-Off", value: "no", urlFilter: "*" },
  ];
  const merged = mergeManagedPolicy({}, st);
  const { dnrRules, blockedRules } = buildDnrRules(merged);
  assert.equal(blockedRules.length, 0);
  assert.equal(dnrRules.length, 3);
  assert.deepEqual(dnrRules[0].action.requestHeaders, [{ header: "X-Req", operation: "set", value: "v1" }]);
  assert.deepEqual(dnrRules[1].action.requestHeaders, [{ header: "Accept-Language", operation: "append", value: "de-DE" }]);
  assert.equal(dnrRules[1].condition.urlFilter, "||api.example.com^");
  assert.deepEqual(dnrRules[2].action.responseHeaders, [{ header: "X-Secret", operation: "remove" }]);
  assert.equal("value" in dnrRules[2].action.responseHeaders[0], false);

  merged.enabled = false;
  assert.equal(buildDnrRules(merged).dnrRules.length, 0);
});

test("Enterprise managed policy blocks wildcard bypass, enforces BlockedDomains & LockedProfiles", () => {
  const local = DEFAULT_STATE();
  local.enabled = true;
  local.activeProfileId = "dev";
  local.profiles[0].rules = [
    { id: "w", enabled: true, direction: "request", operation: "set", name: "X-All", value: "1", urlFilter: "*" },
    { id: "b", enabled: true, direction: "request", operation: "set", name: "X-Okta", value: "1", urlFilter: "https://login.okta.com/*" },
    { id: "a", enabled: true, direction: "request", operation: "set", name: "X-Ok", value: "1", urlFilter: "https://app.staging.example.com/*" },
  ];
  const managed = {
    PolicyEnabled: true,
    AllowCustomProfiles: true,
    AllowedDomains: ["*.staging.example.com", "login.okta.com"],
    BlockedDomains: ["*.okta.com"],
    LockedProfilesJson: JSON.stringify([
      {
        id: "corp",
        name: "Corp",
        rules: [{ id: "c1", enabled: true, direction: "request", operation: "set", name: "X-Corp", value: "yes", urlFilter: "https://app.staging.example.com/*" }],
      },
    ]),
  };
  const merged = mergeManagedPolicy(managed, local);
  assert.equal(merged.managedProfileCount, 1);
  const { dnrRules, blockedRules } = buildDnrRules(merged);
  assert.equal(dnrRules.length, 1);
  assert.equal(dnrRules[0].action.requestHeaders[0].header, "X-Ok");
  assert.deepEqual(dnrRules[0].condition.requestDomains, ["app.staging.example.com"]);
  assert.deepEqual(dnrRules[0].condition.excludedRequestDomains, ["okta.com"]);
  assert.equal(dnrRules[0].condition.urlFilter, "|https://app.staging.example.com/*");
  assert.equal(blockedRules.length, 2);

  // Switching to managed profile enforces corporate rule at higher priority (2)
  merged.activeProfileId = "managed:corp";
  const corpOut = buildDnrRules(merged);
  assert.equal(corpOut.dnrRules.length, 1);
  assert.equal(corpOut.dnrRules[0].action.requestHeaders[0].header, "X-Corp");
  assert.equal(corpOut.dnrRules[0].priority, 2);
  assert.deepEqual(corpOut.dnrRules[0].condition.requestDomains, ["app.staging.example.com"]);
  assert.deepEqual(corpOut.dnrRules[0].condition.excludedRequestDomains, ["okta.com"]);

  // When AllowCustomProfiles=false, local profiles vanish
  const locked = mergeManagedPolicy({ ...managed, AllowCustomProfiles: false }, local);
  assert.equal(locked.profiles.length, 1);
  assert.equal(locked.profiles[0].managed, true);
});

test("Enterprise policy closes all 3 DNR domain-bypass vectors (RED->GREEN)", () => {
  // (a) BlockedDomains only + non-host path fragment "a/b" must be blocked!
  const localA = DEFAULT_STATE();
  localA.enabled = true;
  localA.activeProfileId = "dev";
  localA.profiles[0].rules = [
    { id: "ab", enabled: true, direction: "request", operation: "set", name: "X-Bypass", value: "1", urlFilter: "a/b" },
    { id: "ok", enabled: true, direction: "request", operation: "set", name: "X-Safe", value: "1", urlFilter: "api.staging.example.com" },
  ];
  const mergedA = mergeManagedPolicy({ PolicyEnabled: true, BlockedDomains: ["*.okta.com"] }, localA);
  const outA = buildDnrRules(mergedA);
  assert.equal(outA.blockedRules.length, 1);
  assert.equal(outA.blockedRules[0].rule.id, "ab");
  assert.equal(outA.dnrRules.length, 1);
  assert.equal(outA.dnrRules[0].condition.urlFilter, "||api.staging.example.com^");
  assert.deepEqual(outA.dnrRules[0].condition.excludedRequestDomains, ["okta.com"]);
  assert.equal("requestDomains" in outA.dnrRules[0].condition, false);

  // (b) & (c) AllowedDomains + unanchored scheme & bare ||host + userinfo/evil-suffix tricks
  const localBC = DEFAULT_STATE();
  localBC.enabled = true;
  localBC.activeProfileId = "dev";
  localBC.profiles[0].rules = [
    { id: "b", enabled: true, direction: "request", operation: "set", name: "X-B", value: "1", urlFilter: "http://api.staging.example.com/" },
    { id: "c", enabled: true, direction: "request", operation: "set", name: "X-C", value: "1", urlFilter: "||api.staging.example.com" },
    { id: "evil1", enabled: true, direction: "request", operation: "set", name: "X-E1", value: "1", urlFilter: "||api.staging.example.com.attacker.com" },
    { id: "evil2", enabled: true, direction: "request", operation: "set", name: "X-E2", value: "1", urlFilter: "https://api.staging.example.com@okta.com/" },
    { id: "evil3", enabled: true, direction: "request", operation: "set", name: "X-E3", value: "1", urlFilter: "https://api*.staging.example.com/" },
  ];
  const mergedBC = mergeManagedPolicy(
    { PolicyEnabled: true, AllowedDomains: ["*.staging.example.com"], BlockedDomains: ["*.okta.com"] },
    localBC,
  );
  const outBC = buildDnrRules(mergedBC);
  assert.equal(outBC.blockedRules.length, 3);
  assert.deepEqual(
    outBC.blockedRules.map((x) => x.rule.id).sort(),
    ["evil1", "evil2", "evil3"],
  );
  assert.equal(outBC.dnrRules.length, 2);
  // (b) leading '|' anchor + native Chromium requestDomains & excludedRequestDomains
  assert.equal(outBC.dnrRules[0].condition.urlFilter, "|http://api.staging.example.com/");
  assert.deepEqual(outBC.dnrRules[0].condition.requestDomains, ["api.staging.example.com"]);
  assert.deepEqual(outBC.dnrRules[0].condition.excludedRequestDomains, ["okta.com"]);
  // (c) trailing '^' anchor + native Chromium requestDomains & excludedRequestDomains
  assert.equal(outBC.dnrRules[1].condition.urlFilter, "||api.staging.example.com^");
  assert.deepEqual(outBC.dnrRules[1].condition.requestDomains, ["api.staging.example.com"]);
  assert.deepEqual(outBC.dnrRules[1].condition.excludedRequestDomains, ["okta.com"]);

  // URL matcher parity blocks redirect & suffix-collision URLs
  assert.equal(doesUrlMatchFilter("https://corp.okta.com/redirect?next=http://api.staging.example.com/", "http://api.staging.example.com/"), false);
  assert.equal(doesUrlMatchFilter("https://api.staging.example.com.attacker.com/", "||api.staging.example.com"), false);
  assert.equal(doesUrlMatchFilter("https://api.staging.example.com/v1", "||api.staging.example.com"), true);
  assert.equal(doesUrlMatchFilter("https://api.staging.example.com/v1/ok", "||api.staging.example.com/v1"), true);
  assert.equal(doesUrlMatchFilter("https://api.staging.example.com/v2", "||api.staging.example.com/v1"), false);

  // BlockedDomains: ["*"] blocks everything fail-closed
  const allBlocked = mergeManagedPolicy({ PolicyEnabled: true, BlockedDomains: ["*"] }, localA);
  assert.equal(buildDnrRules(allBlocked).dnrRules.length, 0);
});

test("options.js disables and blocks encrypted bundle export/import & custom profiles under policy", async () => {
  const mkEl = (id) => {
    const listeners = {};
    return {
      id,
      value: "",
      textContent: "",
      className: "",
      disabled: false,
      checked: false,
      title: "",
      attrs: {},
      children: [],
      addEventListener(type, fn) {
        listeners[type] = listeners[type] || [];
        listeners[type].push(fn);
      },
      async trigger(type, ev = { preventDefault() {} }) {
        for (const fn of listeners[type] || []) {
          await fn(ev);
        }
      },
      setAttribute(k, v) {
        this.attrs[k] = v;
      },
      replaceChildren(...nodes) {
        this.children = nodes;
      },
      appendChild(node) {
        this.children.push(node);
      },
      append(...nodes) {
        this.children.push(...nodes);
      },
    };
  };

  const runPolicyScenario = async (policyOverrides) => {
    const els = new Map();
    const getEl = (id) => {
      if (!els.has(id)) {
        els.set(id, mkEl(id));
      }
      return els.get(id);
    };
    const saveCalls = [];
    const localState = DEFAULT_STATE();
    const merged = mergeManagedPolicy({ PolicyEnabled: true, ...policyOverrides }, localState);
    globalThis.document = {
      getElementById: (id) => getEl(id),
      createElement: (tag) => mkEl(tag),
    };
    globalThis.chrome = {
      runtime: {
        getManifest: () => ({
          version: "1.0.0",
          content_security_policy: { extension_pages: "script-src 'self'; connect-src 'none';" },
        }),
        sendMessage(msg, cb) {
          if (msg.type === "zh:getState") {
            cb({ ok: true, merged, blockedRules: [], activeRuleCount: 0 });
            return;
          }
          if (msg.type === "zh:saveState") {
            saveCalls.push(msg.state);
            cb({ ok: true, merged, blockedRules: [], activeRuleCount: 0 });
            return;
          }
          cb({ ok: false, error: "unexpected" });
        },
      },
      storage: {
        local: {
          get: (_k, cb) => cb({ zeroheader_state_v1: structuredClone(localState) }),
        },
      },
      permissions: {
        getAll: async () => ({ permissions: ["storage"], origins: [] }),
        remove: async () => true,
      },
    };
    // Dynamic import with cache-busting query re-executes module top-level bindings per scenario.
    await import(`../extension/options.js?scenario=${Date.now()}-${Math.random()}`);
    await new Promise((r) => setTimeout(r, 10));
    return { getEl, saveCalls };
  };

  // Case 1: AllowImportExport: false, AllowCustomProfiles: true
  const s1 = await runPolicyScenario({ AllowImportExport: false, AllowCustomProfiles: true });
  assert.equal(s1.getEl("export-json-btn").disabled, true);
  assert.equal(s1.getEl("import-json-btn").disabled, true);
  assert.equal(s1.getEl("seal-bundle-btn").disabled, true);
  assert.equal(s1.getEl("open-bundle-btn").disabled, true);
  assert.equal(s1.getEl("add-profile-btn").disabled, false);

  s1.getEl("json-io-area").value = exportProfileJson(DEFAULT_STATE().profiles);
  s1.getEl("bundle-passphrase").value = "StrongPass!2027";
  await s1.getEl("export-json-btn").trigger("click");
  await s1.getEl("import-json-btn").trigger("click");
  await s1.getEl("seal-bundle-btn").trigger("click");
  await s1.getEl("open-bundle-btn").trigger("click");
  assert.equal(s1.getEl("bundle-io-area").value, "");
  assert.match(s1.getEl("bundle-status").textContent, /enterprise policy/i);
  assert.match(s1.getEl("json-status").textContent, /enterprise policy/i);
  assert.equal(s1.saveCalls.length, 0);

  // Case 2: AllowImportExport: true, AllowCustomProfiles: false
  const s2 = await runPolicyScenario({ AllowImportExport: true, AllowCustomProfiles: false });
  assert.equal(s2.getEl("export-json-btn").disabled, false);
  assert.equal(s2.getEl("seal-bundle-btn").disabled, false);
  assert.equal(s2.getEl("import-json-btn").disabled, true);
  assert.equal(s2.getEl("open-bundle-btn").disabled, true);
  assert.equal(s2.getEl("add-profile-btn").disabled, true);

  s2.getEl("new-profile-name").value = "Rogue Profile";
  s2.getEl("json-io-area").value = exportProfileJson([{ id: "rogue", name: "Rogue", rules: [] }]);
  await s2.getEl("add-profile-btn").trigger("click");
  await s2.getEl("import-json-btn").trigger("click");
  await s2.getEl("open-bundle-btn").trigger("click");
  assert.match(s2.getEl("rules-status").textContent, /enterprise policy/i);
  assert.match(s2.getEl("json-status").textContent, /enterprise policy/i);
  assert.match(s2.getEl("bundle-status").textContent, /enterprise policy/i);
  assert.equal(s2.saveCalls.length, 0);

  delete globalThis.document;
  delete globalThis.chrome;
});

test("AES-256-GCM encrypted bundle roundtrip + RED wrong passphrase & 1-byte tamper", async () => {
  const profiles = DEFAULT_STATE().profiles;
  const env = await sealEncryptedBundle(profiles, "CorrectHorseBattery!2027");
  const parsed = JSON.parse(env);
  assert.equal(parsed.format, "LZH_BUNDLE_V1");
  assert.equal(parsed.cipher, "AES-256-GCM");

  const opened = await openEncryptedBundle(env, "CorrectHorseBattery!2027");
  assert.equal(opened.length, 3);
  assert.equal(opened[0].name, "Dev");

  await assert.rejects(() => openEncryptedBundle(env, "WrongPassphrase!2027"), /Decryption failed/);

  const rawCt = Buffer.from(parsed.ctB64, "base64");
  rawCt[0] ^= 0xff;
  parsed.ctB64 = rawCt.toString("base64");
  await assert.rejects(() => openEncryptedBundle(JSON.stringify(parsed), "CorrectHorseBattery!2027"), /Decryption failed/);
  await assert.rejects(() => sealEncryptedBundle(profiles, "short"), /at least 8/);
});

test("Offline Ed25519 LZH1 license verification + RED tamper / expired / wrong tag / wrong plan", async () => {
  const valid = mintTestLicense("enterprise");
  const okRes = await verifyLicenseKey(valid.key, { spkiB64: valid.spkiB64, nowSec: 1798600001 });
  assert.equal(okRes.valid, true);
  assert.equal(okRes.plan, "enterprise");

  // Tamper 1 char inside payload
  const parts = valid.key.split(".");
  const tamperedPayload = Buffer.from(parts[1], "base64url").toString("utf8").replace("enterprise", "dev_pro");
  const tamperedKey = `${parts[0]}.${Buffer.from(tamperedPayload).toString("base64url")}.${parts[2]}`;
  assert.equal((await verifyLicenseKey(tamperedKey, { spkiB64: valid.spkiB64 })).valid, false);

  // Wrong domain tag must fail
  const wrongTag = mintTestLicense("team_pro", null, "WRONG-TAG");
  assert.equal((await verifyLicenseKey(wrongTag.key, { spkiB64: wrongTag.spkiB64 })).valid, false);

  // Expired license must fail
  const exp = mintTestLicense("dev_pro", 1798600010);
  assert.equal((await verifyLicenseKey(exp.key, { spkiB64: exp.spkiB64, nowSec: 1798600020 })).reason, "expired");

  // Unknown plan must fail
  const badPlan = mintTestLicense("free_hack");
  assert.equal((await verifyLicenseKey(badPlan.key, { spkiB64: badPlan.spkiB64 })).reason, "unknown_plan");
});

test("HAR secret redactor scrubs sensitive headers & cookies without mutating input", () => {
  const har = {
    log: {
      entries: [
        {
          request: {
            headers: [
              { name: "Authorization", value: "Bearer secret-jwt" },
              { name: "X-Custom-Token", value: "top-secret" },
              { name: "Accept", value: "application/json" },
            ],
            cookies: [{ name: "sid", value: "cookie-123" }],
          },
          response: {
            headers: [{ name: "Set-Cookie", value: "sid=cookie-456; HttpOnly" }],
            cookies: [],
          },
        },
      ],
    },
  };
  const { har: clean, redactedCount } = redactHarHeaders(har, ["X-Custom-Token"]);
  assert.equal(redactedCount, 4);
  assert.equal(clean.log.entries[0].request.headers[0].value, "[REDACTED_BY_ZEROHEADER]");
  assert.equal(clean.log.entries[0].request.headers[1].value, "[REDACTED_BY_ZEROHEADER]");
  assert.equal(clean.log.entries[0].request.headers[2].value, "application/json");
  assert.equal(clean.log.entries[0].request.cookies[0].value, "[REDACTED_BY_ZEROHEADER]");
  assert.equal(clean.log.entries[0].response.headers[0].value, "[REDACTED_BY_ZEROHEADER]");
  // Original untouched
  assert.equal(har.log.entries[0].request.headers[0].value, "Bearer secret-jwt");
});

test("JSON export/import roundtrip, URL matching, and originPatternForFilter", () => {
  const raw = exportProfileJson(DEFAULT_STATE().profiles);
  const back = importProfileJson(raw);
  assert.equal(back.length, 3);
  assert.equal(doesUrlMatchFilter("https://api.example.com/v1", "example.com"), true);
  assert.equal(doesUrlMatchFilter("https://other.org/v1", "example.com"), false);
  assert.equal(originPatternForFilter("http://127.0.0.1:8123/echo"), "http://127.0.0.1/*");
  assert.equal(originPatternForFilter("*"), null);
});

test("Static Zero-Network, CSP, manifest & managed_schema parity audit", () => {
  for (const mName of ["manifest.chrome.json", "manifest.edge.json"]) {
    const m = JSON.parse(fs.readFileSync(path.join(EXT_DIR, mName), "utf8"));
    assert.equal(m.manifest_version, 3);
    assert.equal(m.host_permissions, undefined, `${mName} must not request install-time host_permissions`);
    assert.ok(m.content_security_policy.extension_pages.includes("connect-src 'none'"));
    assert.ok(m.content_security_policy.extension_pages.includes("script-src 'self'"));
    assert.equal(m.storage.managed_schema, "managed_schema.json");
  }
  const schema = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "managed_schema.json"), "utf8"));
  assert.deepEqual(Object.keys(schema.properties).sort(), [
    "AllowCustomProfiles",
    "AllowImportExport",
    "AllowedDomains",
    "BlockedDomains",
    "EnterpriseLicenseKey",
    "LockedProfilesJson",
    "OrganizationName",
    "PolicyEnabled",
  ]);

  const banned = [
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
    /\bEventSource\b/,
    /\bsendBeacon\b/,
    /\bimportScripts\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\bdocument\.write\b/,
  ];
  for (const rel of ["background.js", "popup.js", "options.js", "lib/core.js", "build-info.js"]) {
    const src = fs.readFileSync(path.join(EXT_DIR, rel), "utf8");
    for (const pat of banned) {
      assert.equal(pat.test(src), false, `${rel} matched banned pattern ${pat}`);
    }
  }
});
