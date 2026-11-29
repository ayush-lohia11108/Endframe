"use strict";

(function (root, factory) {
  if (typeof module !== "undefined" && module.exports) {
    module.exports = factory();
  } else {
    root.PhishGuardImageScanner = factory();
  }
})(typeof self !== "undefined" ? self : globalThis, function () {
  const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
  const IMAGE_FETCH_TIMEOUT_MS = 15000;
  const IMAGE_ANALYZE_TIMEOUT_MS = 30000;
  const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const JPEG_MAGIC = [0xff, 0xd8, 0xff];

  const UNSUPPORTED_MIME_RE = /^(?:image\/svg\+xml|text\/html|application\/pdf|text\/plain)/i;

  function detectImageFormatFromBytes(bytes) {
    if (!bytes || typeof bytes.length !== "number" || bytes.length < 3) {
      return null;
    }
    if (
      bytes.length >= PNG_MAGIC.length &&
      PNG_MAGIC.every((b, idx) => bytes[idx] === b)
    ) {
      return "png";
    }
    if (JPEG_MAGIC.every((b, idx) => bytes[idx] === b)) {
      return "jpeg";
    }
    return null;
  }

  function validateImageBytes(bytes, contentType = "") {
    if (!bytes || bytes.length === 0) {
      return { ok: false, error: "Selected image is empty (0 bytes)." };
    }
    if (bytes.length > MAX_IMAGE_BYTES) {
      return {
        ok: false,
        error: `Image exceeds the 5 MB maximum limit (${(bytes.length / (1024 * 1024)).toFixed(2)} MB).`
      };
    }
    const cleanMime = String(contentType || "").split(";")[0].trim().toLowerCase();
    if (cleanMime && UNSUPPORTED_MIME_RE.test(cleanMime)) {
      return {
        ok: false,
        error: `Unsupported content type '${cleanMime}'. Only PNG and JPEG images are supported.`
      };
    }
    const format = detectImageFormatFromBytes(bytes);
    if (!format) {
      return {
        ok: false,
        error: "Unsupported or invalid image format. Only PNG and JPEG/JPG images are supported."
      };
    }
    return { ok: true, format, size: bytes.length };
  }

  function decodeBase64ToUint8Array(base64Str) {
    const binary = atob(base64Str);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  function parseDataUrlToBytes(dataUrl) {
    if (typeof dataUrl !== "string" || !dataUrl.startsWith("data:")) {
      throw new Error("Invalid data URL.");
    }
    const commaIdx = dataUrl.indexOf(",");
    if (commaIdx === -1) {
      throw new Error("Malformed image data URL.");
    }
    const header = dataUrl.slice(5, commaIdx).toLowerCase();
    const body = dataUrl.slice(commaIdx + 1);
    const mime = header.split(";")[0].trim();

    if (mime && UNSUPPORTED_MIME_RE.test(mime)) {
      throw new Error(`Unsupported data URL format '${mime}'. Only PNG and JPEG are supported.`);
    }
    if (!header.includes(";base64")) {
      throw new Error("Only base64-encoded PNG/JPEG data URLs are supported.");
    }
    // Quick upper-bound check before decoding base64 into memory
    const estimatedBytes = Math.floor((body.length * 3) / 4);
    if (estimatedBytes > MAX_IMAGE_BYTES + 64) {
      throw new Error("Data URL image exceeds the 5 MB maximum upload limit.");
    }
    let bytes;
    try {
      bytes = decodeBase64ToUint8Array(body);
    } catch {
      throw new Error("Failed to decode base64 image data URL.");
    }
    const check = validateImageBytes(bytes, mime);
    if (!check.ok) {
      throw new Error(check.error);
    }
    return { bytes, format: check.format };
  }

  async function readResponseBytesWithLimit(response, maxBytes = MAX_IMAGE_BYTES) {
    const contentLengthHeader = response.headers?.get?.("content-length");
    if (contentLengthHeader) {
      const declared = Number(contentLengthHeader);
      if (Number.isFinite(declared) && declared > maxBytes) {
        throw new Error("Remote image exceeds the 5 MB maximum upload limit.");
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength) {
          total += value.byteLength;
          if (total > maxBytes) {
            try {
              await reader.cancel();
            } catch {
              // ignore cancel error
            }
            throw new Error("Remote image exceeds the 5 MB maximum upload limit.");
          }
          chunks.push(value);
        }
      }
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return merged;
    }

    const buf = await response.arrayBuffer();
    const bytes = new Uint8Array(buf);
    if (bytes.byteLength > maxBytes) {
      throw new Error("Remote image exceeds the 5 MB maximum upload limit.");
    }
    return bytes;
  }

  async function ensureHostPermission(originUrl, chromeApi) {
    if (!chromeApi?.permissions?.contains || !chromeApi?.permissions?.request) {
      return;
    }
    const parsed = new URL(originUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return;
    }
    if (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost") {
      return;
    }
    const originPattern = `${parsed.origin}/*`;
    const hasPerm = await chromeApi.permissions.contains({ origins: [originPattern] });
    if (hasPerm) {
      return;
    }
    const granted = await chromeApi.permissions.request({ origins: [originPattern] });
    if (!granted) {
      throw new Error(
        `Permission to fetch image from ${parsed.hostname} was denied. Grant access when prompted to scan cross-origin images.`
      );
    }
  }

  async function retrieveBlobUrlFromTab(blobUrl, tabId, chromeApi) {
    if (!tabId || !chromeApi?.scripting?.executeScript) {
      throw new Error("Blob image URLs require active tab scripting access to read.");
    }
    const results = await chromeApi.scripting.executeScript({
      target: { tabId },
      args: [blobUrl, MAX_IMAGE_BYTES],
      func: async (targetBlobUrl, maxBytes) => {
        const resp = await fetch(targetBlobUrl);
        if (!resp.ok) {
          throw new Error(`Unable to read blob image (HTTP ${resp.status}).`);
        }
        const blob = await resp.blob();
        if (blob.size === 0) {
          throw new Error("Blob image is empty.");
        }
        if (blob.size > maxBytes) {
          throw new Error("Blob image exceeds the 5 MB maximum upload limit.");
        }
        const buf = await blob.arrayBuffer();
        const bytes = new Uint8Array(buf);
        let binary = "";
        for (let i = 0; i < bytes.length; i += 1) {
          binary += String.fromCharCode(bytes[i]);
        }
        return { base64: btoa(binary), mime: blob.type || "" };
      }
    });
    const payload = results?.[0]?.result;
    if (!payload || !payload.base64) {
      throw new Error("Failed to read blob image from the active page.");
    }
    const bytes = decodeBase64ToUint8Array(payload.base64);
    const check = validateImageBytes(bytes, payload.mime);
    if (!check.ok) {
      throw new Error(check.error);
    }
    return { bytes, format: check.format };
  }

  async function retrieveImageBytes({
    srcUrl,
    tabId = null,
    fetchFn = fetch,
    chromeApi = typeof chrome !== "undefined" ? chrome : null
  }) {
    if (!srcUrl || typeof srcUrl !== "string") {
      throw new Error("No image URL was provided.");
    }
    const trimmed = srcUrl.trim();

    if (trimmed.startsWith("data:")) {
      return parseDataUrlToBytes(trimmed);
    }

    if (trimmed.startsWith("blob:")) {
      return retrieveBlobUrlFromTab(trimmed, tabId, chromeApi);
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error("Selected image URL is invalid.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Unsupported image URL scheme '${parsed.protocol}'.`);
    }

    await ensureHostPermission(trimmed, chromeApi);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), IMAGE_FETCH_TIMEOUT_MS);
    try {
      const response = await fetchFn(trimmed, {
        method: "GET",
        signal: controller.signal
      });
      if (!response.ok) {
        if (response.status === 401 || response.status === 403) {
          throw new Error(
            `Access denied (HTTP ${response.status}) while retrieving image. Protected images cannot be fetched.`
          );
        }
        if (response.status === 404 || response.status === 410) {
          throw new Error(
            `Image URL is unavailable or expired (HTTP ${response.status}).`
          );
        }
        throw new Error(`Failed to retrieve image (HTTP ${response.status}).`);
      }

      const contentType = response.headers?.get?.("content-type") || "";
      const cleanMime = contentType.split(";")[0].trim().toLowerCase();
      if (cleanMime && UNSUPPORTED_MIME_RE.test(cleanMime)) {
        throw new Error(
          `Unsupported content type '${cleanMime}'. Only PNG and JPEG images are supported.`
        );
      }

      const bytes = await readResponseBytesWithLimit(response, MAX_IMAGE_BYTES);
      const check = validateImageBytes(bytes, contentType);
      if (!check.ok) {
        throw new Error(check.error);
      }
      return { bytes, format: check.format };
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new Error("Timed out while retrieving the selected image.");
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  function extractScreenshotApiError(status, body) {
    if (status === 413) {
      return "Image exceeds the backend 5 MB size limit (HTTP 413).";
    }
    if (status === 429) {
      return "Rate limit exceeded (HTTP 429). Please wait before scanning again.";
    }
    if (body && Array.isArray(body.detail) && body.detail[0]?.msg) {
      return body.detail[0].msg;
    }
    if (body && typeof body.detail === "string") {
      return body.detail;
    }
    return `Backend returned HTTP ${status}.`;
  }

  function isValidScreenshotApiResponse(data) {
    return Boolean(
      data &&
        typeof data === "object" &&
        typeof data.image_format === "string" &&
        typeof data.ocr_status === "string" &&
        Array.isArray(data.extracted_urls) &&
        data.report &&
        typeof data.report.incident_id === "string"
    );
  }

  async function uploadScreenshotToBackend({
    bytes,
    format,
    backendUrl,
    fetchFn = fetch,
    timeoutMs = IMAGE_ANALYZE_TIMEOUT_MS
  }) {
    const mime = format === "png" ? "image/png" : "image/jpeg";
    const ext = format === "png" ? "png" : "jpg";
    const formData = new FormData();
    formData.append("file", new Blob([bytes], { type: mime }), `web-image.${ext}`);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      let response;
      try {
        response = await fetchFn(`${backendUrl}/api/analyze/screenshot`, {
          method: "POST",
          body: formData,
          signal: controller.signal
        });
      } catch (err) {
        if (err && err.name === "AbortError") {
          throw new Error("PhishGuard backend screenshot analysis timed out.");
        }
        throw new Error(
          `Unable to reach PhishGuard backend at ${backendUrl}. Confirm FastAPI is running.`
        );
      }

      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(extractScreenshotApiError(response.status, payload));
      }
      if (!isValidScreenshotApiResponse(payload)) {
        throw new Error("Received an unexpected response format from PhishGuard backend.");
      }
      return payload;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    MAX_IMAGE_BYTES,
    IMAGE_FETCH_TIMEOUT_MS,
    IMAGE_ANALYZE_TIMEOUT_MS,
    detectImageFormatFromBytes,
    validateImageBytes,
    parseDataUrlToBytes,
    readResponseBytesWithLimit,
    retrieveImageBytes,
    uploadScreenshotToBackend,
    isValidScreenshotApiResponse
  };
});
