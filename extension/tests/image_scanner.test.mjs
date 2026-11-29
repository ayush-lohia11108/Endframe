import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const imageScanner = require("../image_scanner.js");

const PNG_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
const JPEG_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]);

function makeMockChrome({
  permissionGranted = true,
  scriptingResult = null,
  backendUrl = "http://127.0.0.1:8000",
  frontendUrl = "http://localhost:5173"
} = {}) {
  const createdMenus = [];
  const storedLocal = {};
  const badgeHistory = [];
  const sentMessages = [];
  let onInstalledCb = null;
  let onClickedCb = null;
  let onMessageCb = null;

  const chromeMock = {
    storage: {
      sync: {
        async get(defaults) {
          return { ...defaults, backendUrl, frontendUrl };
        }
      },
      local: {
        async get(key) {
          return { [key]: storedLocal[key] };
        },
        async set(obj) {
          Object.assign(storedLocal, obj);
        }
      }
    },
    permissions: {
      async contains() {
        return permissionGranted;
      },
      async request() {
        return permissionGranted;
      }
    },
    scripting: {
      async executeScript() {
        return [{ result: scriptingResult }];
      }
    },
    action: {
      setBadgeText(v) {
        badgeHistory.push(v.text);
      },
      setBadgeBackgroundColor() {},
      async openPopup() {}
    },
    contextMenus: {
      removeAll(cb) {
        createdMenus.length = 0;
        if (cb) cb();
      },
      create(item) {
        createdMenus.push(item);
      },
      onClicked: {
        addListener(fn) {
          onClickedCb = fn;
        }
      }
    },
    runtime: {
      onInstalled: {
        addListener(fn) {
          onInstalledCb = fn;
        }
      },
      onMessage: {
        addListener(fn) {
          onMessageCb = fn;
        }
      },
      sendMessage(msg) {
        sentMessages.push(msg);
        return Promise.resolve();
      }
    }
  };

  return {
    chromeMock,
    createdMenus,
    storedLocal,
    badgeHistory,
    sentMessages,
    triggerInstalled: () => onInstalledCb && onInstalledCb(),
    getOnClicked: () => onClickedCb,
    getOnMessage: () => onMessageCb
  };
}

const SAMPLE_SCREENSHOT_API_RESPONSE = {
  image_format: "png",
  phash_hex: "a1b2c3d4e5f60718",
  ocr_status: "available",
  extracted_urls: ["https://sbi-login-check.xyz/kyc"],
  report: {
    incident_id: "inc_extimg123456",
    risk_score: 78,
    severity: "high",
    confidence_score: 0.85,
    confidence_level: "high",
    threat_classification: "likely_phishing",
    suspected_brand: "SBI",
    evidence: [
      {
        id: "ev_1",
        source: "url",
        category: "suspicious_tld",
        detail: "Suspicious .xyz domain.",
        weight: 0.45,
        indicator_only: true
      }
    ],
    attack_graph: { nodes: [], edges: [] },
    attacker_intent: {
      primary_objective: "credential_harvesting",
      supporting_evidence_ids: ["ev_1"],
      label: "hypothesis_not_proof",
      disclaimer: "Hypothesis only."
    },
    explanation: {
      headline: "High risk detected (78/100)",
      narrative: "Suspicious login screenshot.",
      attacker_intent_hypothesis: "Credential harvesting.",
      recommended_action: "Do not enter credentials.",
      confidence_note: "Static check only.",
      generation_mode: "rule_fallback"
    },
    recommended_actions: ["Do not enter credentials."],
    limitations: ["Static OCR check only."],
    external_reputation_status: "not_checked"
  }
};

test("context menu registers both link and image scan options", () => {
  const { chromeMock, createdMenus, triggerInstalled } = makeMockChrome();
  globalThis.chrome = chromeMock;
  delete require.cache[require.resolve("../background.js")];
  const bg = require("../background.js");

  triggerInstalled();
  assert.equal(createdMenus.length, 2);
  assert.deepEqual(
    createdMenus.map((m) => ({ id: m.id, title: m.title, contexts: m.contexts })),
    [
      {
        id: bg.CONTEXT_MENU_ID,
        title: "Check link with PhishGuard AI",
        contexts: ["link"]
      },
      {
        id: bg.IMAGE_CONTEXT_MENU_ID,
        title: "Scan image with PhishGuard AI",
        contexts: ["image"]
      }
    ]
  );
});

test("retrieveImageBytes validates PNG, JPEG, data URLs, blob URLs, and rejects invalid/oversized/empty", async () => {
  const { chromeMock } = makeMockChrome({
    permissionGranted: true,
    scriptingResult: {
      base64: Buffer.from(PNG_BYTES).toString("base64"),
      mime: "image/png"
    }
  });

  // Valid PNG
  const pngRes = await imageScanner.retrieveImageBytes({
    srcUrl: "https://cdn.example.com/banner.png",
    chromeApi: chromeMock,
    fetchFn: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "image/png" }),
      async arrayBuffer() {
        return PNG_BYTES.buffer;
      }
    })
  });
  assert.equal(pngRes.format, "png");
  assert.equal(pngRes.bytes.length, PNG_BYTES.length);

  // Valid JPEG
  const jpgRes = await imageScanner.retrieveImageBytes({
    srcUrl: "https://cdn.example.com/photo.jpg",
    chromeApi: chromeMock,
    fetchFn: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "image/jpeg" }),
      async arrayBuffer() {
        return JPEG_BYTES.buffer;
      }
    })
  });
  assert.equal(jpgRes.format, "jpeg");

  // Data URL
  const dataUrl = `data:image/png;base64,${Buffer.from(PNG_BYTES).toString("base64")}`;
  const dataRes = await imageScanner.retrieveImageBytes({
    srcUrl: dataUrl,
    chromeApi: chromeMock
  });
  assert.equal(dataRes.format, "png");

  // Blob URL
  const blobRes = await imageScanner.retrieveImageBytes({
    srcUrl: "blob:https://example.com/abc-123",
    tabId: 42,
    chromeApi: chromeMock
  });
  assert.equal(blobRes.format, "png");

  // Unsupported SVG / HTML / PDF rejected
  await assert.rejects(
    () =>
      imageScanner.retrieveImageBytes({
        srcUrl: "https://example.com/logo.svg",
        chromeApi: chromeMock,
        fetchFn: async () => ({
          ok: true,
          status: 200,
          headers: new Headers({ "content-type": "image/svg+xml" }),
          async arrayBuffer() {
            return new TextEncoder().encode("<svg></svg>").buffer;
          }
        })
      }),
    /Unsupported content type/i
  );

  // Empty image rejected
  await assert.rejects(
    () =>
      imageScanner.retrieveImageBytes({
        srcUrl: "https://example.com/empty.png",
        chromeApi: chromeMock,
        fetchFn: async () => ({
          ok: true,
          status: 200,
          headers: new Headers({ "content-type": "image/png" }),
          async arrayBuffer() {
            return new ArrayBuffer(0);
          }
        })
      }),
    /empty/i
  );

  // > 5 MB rejected
  await assert.rejects(
    () =>
      imageScanner.retrieveImageBytes({
        srcUrl: "https://example.com/huge.png",
        chromeApi: chromeMock,
        fetchFn: async () => ({
          ok: true,
          status: 200,
          headers: new Headers({
            "content-type": "image/png",
            "content-length": String(6 * 1024 * 1024)
          }),
          async arrayBuffer() {
            return PNG_BYTES.buffer;
          }
        })
      }),
    /5 MB/i
  );

  // Expired 404 URL handled
  await assert.rejects(
    () =>
      imageScanner.retrieveImageBytes({
        srcUrl: "https://example.com/expired.png",
        chromeApi: chromeMock,
        fetchFn: async () => ({ ok: false, status: 404, headers: new Headers() })
      }),
    /expired|404/i
  );

  // Cross-origin permission denied handled
  const denied = makeMockChrome({ permissionGranted: false });
  await assert.rejects(
    () =>
      imageScanner.retrieveImageBytes({
        srcUrl: "https://other-origin.example/img.png",
        chromeApi: denied.chromeMock
      }),
    /Permission to fetch image.*denied/i
  );
});

test("uploadScreenshotToBackend sends multipart FormData and handles 413, 422, offline, and timeout", async () => {
  let capturedUrl = null;
  let capturedForm = null;
  const okRes = await imageScanner.uploadScreenshotToBackend({
    bytes: PNG_BYTES,
    format: "png",
    backendUrl: "http://127.0.0.1:8000",
    fetchFn: async (url, init) => {
      capturedUrl = url;
      capturedForm = init.body;
      return {
        ok: true,
        status: 200,
        async json() {
          return SAMPLE_SCREENSHOT_API_RESPONSE;
        }
      };
    }
  });
  assert.equal(capturedUrl, "http://127.0.0.1:8000/api/analyze/screenshot");
  assert.ok(capturedForm instanceof FormData);
  assert.ok(capturedForm.get("file") instanceof Blob);
  assert.equal(okRes.report.incident_id, "inc_extimg123456");

  // 413
  await assert.rejects(
    () =>
      imageScanner.uploadScreenshotToBackend({
        bytes: PNG_BYTES,
        format: "png",
        backendUrl: "http://127.0.0.1:8000",
        fetchFn: async () => ({
          ok: false,
          status: 413,
          async json() {
            return { detail: "Too large" };
          }
        })
      }),
    /5 MB size limit|413/i
  );

  // 422
  await assert.rejects(
    () =>
      imageScanner.uploadScreenshotToBackend({
        bytes: PNG_BYTES,
        format: "png",
        backendUrl: "http://127.0.0.1:8000",
        fetchFn: async () => ({
          ok: false,
          status: 422,
          async json() {
            return { detail: "Invalid image payload" };
          }
        })
      }),
    /Invalid image payload/
  );

  // Backend offline
  await assert.rejects(
    () =>
      imageScanner.uploadScreenshotToBackend({
        bytes: PNG_BYTES,
        format: "png",
        backendUrl: "http://127.0.0.1:8000",
        fetchFn: async () => {
          throw new TypeError("fetch failed");
        }
      }),
    /Unable to reach PhishGuard backend/i
  );

  // Timeout
  await assert.rejects(
    () =>
      imageScanner.uploadScreenshotToBackend({
        bytes: PNG_BYTES,
        format: "png",
        backendUrl: "http://127.0.0.1:8000",
        fetchFn: async () => {
          const err = new Error("Aborted");
          err.name = "AbortError";
          throw err;
        }
      }),
    /timed out/i
  );
});

test("handleImageScanRequest stores result in chrome.storage.local, updates badge, and preserves link/email handlers", async () => {
  const { chromeMock, storedLocal, badgeHistory, sentMessages } = makeMockChrome();
  globalThis.chrome = chromeMock;
  delete require.cache[require.resolve("../background.js")];
  const bg = require("../background.js");

  const outcome = await bg.handleImageScanRequest({
    srcUrl: "https://cdn.example.com/phish.png",
    tabId: 7,
    source: "context_menu",
    fetchFn: async (url) => {
      if (String(url).endsWith("/api/analyze/screenshot")) {
        return {
          ok: true,
          status: 200,
          async json() {
            return SAMPLE_SCREENSHOT_API_RESPONSE;
          }
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "content-type": "image/png" }),
        async arrayBuffer() {
          return PNG_BYTES.buffer;
        }
      };
    }
  });

  assert.equal(outcome.ok, true);
  assert.equal(storedLocal.latestScan.mode, "image_scan");
  assert.equal(storedLocal.latestScan.status, "completed");
  assert.equal(storedLocal.latestScan.result.report.incident_id, "inc_extimg123456");
  assert.ok(badgeHistory.includes("..."));
  assert.ok(badgeHistory.includes("HIGH"));
  assert.ok(sentMessages.some((m) => m.type === "PG_IMAGE_SCAN_UPDATED"));

  // Existing link context menu and Gmail email scan handlers remain exported & intact
  assert.equal(typeof bg.handleLinkContextMenuClick, "function");
  assert.equal(typeof bg.handleGmailEmailScan, "function");
});
