// Cambia esto si tu API corre en otro host/puerto.
const API_BASE = "http://localhost:8080";

const STEP_ORDER = ["register", "register-verify", "login", "login-verify", "dashboard"];

const state = {
  view: "register",
  pendingToken: null,
  accessToken: null,
  email: null,
};

let jwtCountdownInterval = null;

// ---------- Utilidades de red ----------

async function apiRequest(path, { method = "POST", body, token } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch (networkError) {
    throw new Error(
      `No se pudo conectar con la API en ${API_BASE}. ¿Está corriendo "docker compose up"?`
    );
  }

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.message || `Error ${response.status}`);
  }
  return data;
}

// ---------- Banner ----------

function setBanner(type, message) {
  const banner = document.getElementById("banner");
  if (!type || !message) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  banner.className = `banner ${type}`;
  banner.textContent = message;
}

function clearInputs(...ids) {
  ids.forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
}

// ---------- Vistas y stepper ----------

function showView(name) {
  state.view = name;
  document.querySelectorAll(".view").forEach((section) => {
    section.classList.toggle("active", section.id === `view-${name}`);
  });
  updateStepper(name);
  setBanner(null);
}

function updateStepper(currentView) {
  const idx = STEP_ORDER.indexOf(currentView);
  document.querySelectorAll("#stepper li").forEach((li, i) => {
    li.classList.remove("active", "done");
    if (i < idx) li.classList.add("done");
    else if (i === idx) li.classList.add("active");
  });
}

// ---------- Inspector de JWT ----------

function base64UrlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return atob(str);
}

function decodeJwtPayload(token) {
  const parts = token.split(".");
  if (parts.length < 2) return null;
  try {
    return JSON.parse(base64UrlDecode(parts[1]));
  } catch {
    return null;
  }
}

let currentInspectedToken = null;

function renderJwtPanel(token) {
  const payload = decodeJwtPayload(token);
  if (!payload) return;

  currentInspectedToken = token;

  const panel = document.getElementById("jwt-panel");
  const badge = document.getElementById("jwt-type-badge");
  const payloadEl = document.getElementById("jwt-payload");
  const expiryEl = document.getElementById("jwt-expiry");

  panel.hidden = false;
  badge.textContent = payload.purpose ? `${payload.type}:${payload.purpose}` : payload.type;
  payloadEl.textContent = JSON.stringify(payload, null, 2);

  if (jwtCountdownInterval) clearInterval(jwtCountdownInterval);

  const updateCountdown = () => {
    const remaining = payload.exp - Math.floor(Date.now() / 1000);
    if (remaining <= 0) {
      expiryEl.textContent = "expirado";
      clearInterval(jwtCountdownInterval);
      return;
    }
    const m = Math.floor(remaining / 60);
    const s = remaining % 60;
    expiryEl.textContent = `${m}m ${s.toString().padStart(2, "0")}s`;
  };
  updateCountdown();
  jwtCountdownInterval = setInterval(updateCountdown, 1000);
}

function hideJwtPanel() {
  document.getElementById("jwt-panel").hidden = true;
  document.getElementById("jwt-body").hidden = true;
  document.getElementById("jwt-toggle").setAttribute("aria-expanded", "false");
  if (jwtCountdownInterval) clearInterval(jwtCountdownInterval);
  currentInspectedToken = null;
}

document.getElementById("jwt-toggle").addEventListener("click", () => {
  const body = document.getElementById("jwt-body");
  const toggle = document.getElementById("jwt-toggle");
  const expanded = toggle.getAttribute("aria-expanded") === "true";
  toggle.setAttribute("aria-expanded", String(!expanded));
  body.hidden = expanded;
});

document.getElementById("jwt-copy").addEventListener("click", async () => {
  if (!currentInspectedToken) return;
  await navigator.clipboard.writeText(currentInspectedToken);
  const btn = document.getElementById("jwt-copy");
  const original = btn.textContent;
  btn.textContent = "Copiado";
  setTimeout(() => (btn.textContent = original), 1200);
});

// ---------- Mostrar/ocultar contraseña ----------

const EYE_ICON =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF_ICON =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.94 10.94 0 0112 20c-7 0-11-8-11-8a21.86 21.86 0 015.06-6.06M9.9 4.24A10.94 10.94 0 0112 4c7 0 11 8 11 8a21.86 21.86 0 01-3.22 4.36M14.12 14.12a3 3 0 11-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

document.querySelectorAll(".toggle-password").forEach((btn) => {
  btn.innerHTML = EYE_ICON;
  btn.addEventListener("click", () => {
    const input = document.getElementById(btn.dataset.target);
    const isHidden = input.type === "password";
    input.type = isHidden ? "text" : "password";
    btn.innerHTML = isHidden ? EYE_OFF_ICON : EYE_ICON;
    btn.setAttribute("aria-label", isHidden ? "Ocultar contraseña" : "Mostrar contraseña");
  });
});

// ---------- Navegación entre vistas (links "¿ya tienes cuenta?" etc.) ----------

document.querySelectorAll("[data-goto]").forEach((link) => {
  link.addEventListener("click", (e) => {
    e.preventDefault();
    hideJwtPanel();
    const target = link.dataset.goto;
    if (target === "register") clearInputs("reg-email", "reg-password", "reg-confirm");
    if (target === "login") clearInputs("login-email", "login-password");
    showView(target);
  });
});

// ---------- 1. Registro ----------

document.getElementById("form-register").addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = document.getElementById("reg-email").value.trim();
  const password = document.getElementById("reg-password").value;
  const confirm = document.getElementById("reg-confirm").value;

  if (password !== confirm) {
    setBanner("error", "Las contraseñas no coinciden.");
    return;
  }

  try {
    const data = await apiRequest("/api/auth/register", { body: { email, password } });
    state.pendingToken = data.pendingToken;
    state.email = email;
    document.getElementById("rv-email").textContent = email;
    clearInputs("rv-code");
    renderJwtPanel(data.pendingToken);
    showView("register-verify");
    setBanner("ok", data.message);
  } catch (err) {
    setBanner("error", err.message);
  }
});

// ---------- 2. Verificar registro ----------

document.getElementById("form-register-verify").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = document.getElementById("rv-code").value.trim();

  try {
    const data = await apiRequest("/api/auth/register/verify", {
      body: { pendingToken: state.pendingToken, code },
    });
    setBanner("ok", data.message);
    hideJwtPanel();
    document.getElementById("login-email").value = state.email || "";
    setTimeout(() => showView("login"), 1200);
  } catch (err) {
    setBanner("error", err.message);
  }
});

document.getElementById("btn-resend-register").addEventListener("click", async () => {
  try {
    const data = await apiRequest("/api/auth/register/resend", {
      body: { pendingToken: state.pendingToken },
    });
    setBanner("ok", data.message);
  } catch (err) {
    setBanner("error", err.message);
  }
});

// ---------- 3. Login ----------

document.getElementById("form-login").addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = document.getElementById("login-email").value.trim();
  const password = document.getElementById("login-password").value;

  try {
    const data = await apiRequest("/api/auth/login", { body: { email, password } });
    state.pendingToken = data.pendingToken;
    state.email = email;
    renderJwtPanel(data.pendingToken);

    if (data.nextStep === "register-verify") {
      document.getElementById("rv-email").textContent = email;
      clearInputs("rv-code");
      showView("register-verify");
    } else {
      document.getElementById("lv-email").textContent = email;
      clearInputs("lv-code");
      showView("login-verify");
    }
    setBanner("ok", data.message);
  } catch (err) {
    setBanner("error", err.message);
  }
});

// ---------- 4. Verificar login ----------

document.getElementById("form-login-verify").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = document.getElementById("lv-code").value.trim();

  try {
    const data = await apiRequest("/api/auth/login/verify", {
      body: { pendingToken: state.pendingToken, code },
    });
    state.accessToken = data.accessToken;
    renderJwtPanel(data.accessToken);

    const me = await apiRequest("/api/me", { method: "GET", token: state.accessToken });
    document.getElementById("dash-message").textContent = me.message;
    showView("dashboard");
  } catch (err) {
    setBanner("error", err.message);
  }
});

document.getElementById("btn-resend-login").addEventListener("click", async () => {
  try {
    const data = await apiRequest("/api/auth/login/resend", {
      body: { pendingToken: state.pendingToken },
    });
    setBanner("ok", data.message);
  } catch (err) {
    setBanner("error", err.message);
  }
});

// ---------- 5. Logout local ----------

document.getElementById("btn-logout").addEventListener("click", () => {
  state.pendingToken = null;
  state.accessToken = null;
  hideJwtPanel();
  clearInputs("login-password", "reg-email", "reg-password", "reg-confirm");
  showView("login");
});

// ---------- Estado inicial ----------

showView("register");
