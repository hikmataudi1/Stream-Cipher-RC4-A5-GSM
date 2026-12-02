// Thin wrapper around the Flask JSON API. Failures become ApiError, so callers never
// have to deal with raw responses and a failed request cannot break the interface.
import {normalizePayload} from './input_normalization.js';

export class ApiError extends Error {
  constructor(message, field = null) {
    super(message);
    this.field = field;
  }
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new ApiError("Could not reach the local server. Check that python app.py is still running.");
  }
  let body = null;
  try {
    body = await response.json();
  } catch {
    throw new ApiError("The server sent an unreadable response.");
  }
  if (!response.ok) {
    const error = body && body.error ? body.error : {};
    const failure = new ApiError(error.message || "The request failed.", error.field || null);
    failure.warnings = body?.warnings || [];
    throw failure;
  }
  return body;
}

// Teaching and attack demos send fixed-shape data, so cipher input normalization does not apply.
const RAW_PATHS = new Set(["/api/simplified-rc4", "/api/simplified-a51", "/api/attacks/rc4-bias", "/api/attacks/a51-brute-force"]);

async function post(path, payload) {
  const normalized = RAW_PATHS.has(path) ? {payload, warnings: []} : normalizePayload(payload);
  // Keep the caller's snapshot aligned with the bytes used for history and export.
  Object.assign(payload, normalized.payload);
  try {
    const result = await request(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    result.warnings = [...normalized.warnings, ...(result.warnings || [])];
    return result;
  } catch (error) {
    error.warnings = [...normalized.warnings, ...(error.warnings || [])];
    throw error;
  }
}

export const api = {
  encrypt: (payload) => post("/api/encrypt", payload),
  decrypt: (payload) => post("/api/decrypt", payload),
  visualize: (payload) => post("/api/visualize", payload),
  simplifiedRc4: (payload) => post("/api/simplified-rc4", payload),
  simplifiedA51: (payload) => post("/api/simplified-a51", payload),
  rc4Bias: (payload) => post("/api/attacks/rc4-bias", payload),
  a51BruteForce: (payload) => post("/api/attacks/a51-brute-force", payload),
  examples: () => request("/api/examples"),
};
