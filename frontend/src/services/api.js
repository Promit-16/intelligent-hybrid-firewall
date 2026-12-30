const TOKEN_KEY = "ifw_admin_token";

export const auth = {
  getToken: () => sessionStorage.getItem(TOKEN_KEY),

  setToken: (token) =>
    sessionStorage.setItem(TOKEN_KEY, token),

  clearToken: () =>
    sessionStorage.removeItem(TOKEN_KEY),
};

async function request(endpoint, options = {}) {
  const token = auth.getToken();
  const authorization = options.headers?.Authorization ||
    (token ? `Bearer ${token}` : null);

  const response = await fetch(`/api/${endpoint}`, {
    cache: "no-store",
    ...options,

    headers: {
      "Content-Type": "application/json",

      ...(token
        ? { Authorization: `Bearer ${token}` }
        : {}),

      ...options.headers,
    },
  });

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));

    // An older request must not clear a newer account's session.
    if (response.status === 401 &&
        endpoint !== "auth/login" &&
        endpoint !== "auth/register" &&
        auth.getToken() &&
        authorization === `Bearer ${auth.getToken()}`) {
      auth.clearToken();

      window.dispatchEvent(
        new Event("ifw-session-expired")
      );
    }

    const error = new Error(
      typeof data.detail === "string"
        ? data.detail
        : `API error: ${response.status}`
    );
    error.status = response.status;
    throw error;
  }

  return response.json();
}

export const api = {
  getRules: () =>
    request("manage/rules"),

  saveRules: (rules, revision) =>
    request("manage/rules", {
      method: "POST",
      body: JSON.stringify({
        rules,
        revision,
      }),
    }),

  getSettings: () =>
    request("manage/settings"),

  saveSettings: (values, revision) =>
    request("manage/settings", {
      method: "POST",
      body: JSON.stringify({
        values,
        revision,
      }),
    }),
 manualBlocks: () =>
    request("manual-blocks"),

    blockIP: (
    ip,
    reason,
    duration,
    mode = "simulation",
    confirm = false
  ) =>
    request("manual-blocks/block", {
      method: "POST",
      body: JSON.stringify({
        ip,
        reason,
        duration,
        mode,
        confirm,
      }),
    }),
  unblockIP: (id) =>
    request(`manual-blocks/${id}/unblock`, {
      method: "POST",
    }),

  setupStatus: (signal) =>
    request("auth/setup-status", { signal }),

  register: (username, password, confirmPassword, authorization) =>
    request("auth/register", {
      method: "POST",
      body: JSON.stringify({
        username,
        password,
        confirm_password: confirmPassword,
        ...authorization,
      }),
    }),

  login: (username, password) =>
    request("auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),

  me: () => request("auth/me"),

  logout: (token = auth.getToken()) =>
    request("auth/logout", {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }),

  health: () => request("health"),

  packets: (limit = 1000) =>
    request(`packets?limit=${limit}`),

  alerts: (limit = 1000) =>
    request(`alerts?limit=${limit}`),

  config: () => request("config"),

  engineStatus: () =>
    request("engine/status"),

  interfaces: () =>
    request("engine/interfaces"),

  startEngine: (iface = null) =>
    request("engine/start", {
      method: "POST",
      body: JSON.stringify({
        interface: iface,
      }),
    }),

  stopEngine: () =>
    request("engine/stop", {
      method: "POST",
    }),

  restartEngine: (iface = null) =>
    request("engine/restart", {
      method: "POST",
      body: JSON.stringify({
        interface: iface,
      }),
    }),
};

// Notifications use the same bearer session as all other protected APIs.
export const notificationApi = {
  list: () => request("notifications"),

  markAllRead: (throughId) => request("notifications/read", {
    method: "POST",
    body: JSON.stringify({ through_id: throughId }),
  }),

  clear: (throughId) => request("notifications/clear", {
    method: "POST",
    body: JSON.stringify({ through_id: throughId }),
  }),

  stream: async (signal, onSnapshot) => {
    const token = auth.getToken();
    if (!token) return false;

    const response = await fetch("/api/notifications/stream", {
      signal,
      cache: "no-store",
      headers: {
        Accept: "text/event-stream",
        Authorization: `Bearer ${token}`,
      },
    });

    if (response.status === 401) {
      if (auth.getToken() === token) {
        auth.clearToken();
        window.dispatchEvent(new Event("ifw-session-expired"));
      }
      return false;
    }

    if (!response.ok || !response.body ||
        !response.headers.get("content-type")?.includes("text/event-stream")) {
      throw new Error(`Notification stream unavailable (${response.status})`);
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    try {
      while (!signal.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        // The backend sends LF-delimited SSE; preserve partial chunks.
        let boundary;
        while ((boundary = buffer.indexOf("\n\n")) !== -1) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const line = frame.split("\n").find(line => line.startsWith("data: "));
          if (line && frame.startsWith("event: snapshot\n")) {
            onSnapshot(JSON.parse(line.slice(6)));
          }
        }
      }
    } finally {
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
    return !signal.aborted;
  },
};
