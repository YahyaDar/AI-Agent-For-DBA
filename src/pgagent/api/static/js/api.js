export class ApiError extends Error {
  constructor(message, { status = 0, payload = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

export async function requestJson(path, options = {}) {
  const { method = "GET", body, signal } = options;
  const headers = { Accept: "application/json" };
  const init = { method, headers, signal };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(path, init);
  } catch (err) {
    throw new ApiError(err?.message || "Network request failed", { status: 0 });
  }

  const contentType = response.headers.get("content-type") || "";
  let payload = null;
  if (contentType.includes("application/json")) {
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
  } else {
    const text = await response.text().catch(() => "");
    payload = text || null;
  }

  if (!response.ok) {
    const detail =
      (payload && typeof payload === "object" && payload.detail) ||
      (typeof payload === "string" && payload) ||
      `HTTP ${response.status} ${response.statusText}`;
    throw new ApiError(String(detail), { status: response.status, payload });
  }

  return payload;
}

export function fetchSummary(verdictWindowHours = 24) {
  const params = new URLSearchParams({
    verdict_window_hours: String(verdictWindowHours),
  });
  return requestJson(`/summary?${params.toString()}`);
}

export function fetchHealth() {
  return requestJson("/health");
}

export function fetchChecks() {
  return requestJson("/checks");
}
