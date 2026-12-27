const state = {
  token: null,
  username: null,
  lastShares: [],
};

function toast(msg, isErr = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.borderColor = isErr ? "#f87171" : "#38bdf8";
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
}

async function api(path, opts = {}) {
  const headers = opts.headers || {};
  if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
  const res = await fetch(path, { ...opts, headers });
  if (!res.ok) {
    let detail = res.statusText;
    try { const j = await res.json(); detail = j.detail || detail; } catch {}
    throw new Error(detail);
  }
  return res;
}

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "ledger") refreshLedger();
    if (btn.dataset.tab === "ml") refreshAlerts();
  });
});

async function refreshHealth() {
  try {
    const data = await (await api("/api/health")).json();
    document.getElementById("hdr-tree-size").textContent = data.merkle_tree_size;
    document.getElementById("hdr-root").textContent = data.merkle_root.slice(0, 18) + "...";
    document.getElementById("hdr-user").textContent = state.username || "Locked";
  } catch {}
}

// Auth
document.getElementById("btn-register").addEventListener("click", async () => {
  try {
    const username = document.getElementById("auth-user").value.trim();
    const password = document.getElementById("auth-pass").value;
    const data = await (await api("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    })).json();
    toast(`Registered '${data.username}' with Argon2id + wrapped RSA/Ed25519 keys.`);
    refreshHealth();
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-login").addEventListener("click", async () => {
  try {
    const username = document.getElementById("auth-user").value.trim();
    const password = document.getElementById("auth-pass").value;
    const data = await (await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    })).json();
    state.token = data.access_token;
    state.username = data.user.username;
    toast(`Logged in as ${state.username}. Private keys unwrapped in RAM.`);
    refreshHealth();
    refreshDocs();
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-logout").addEventListener("click", () => {
  state.token = null;
  state.username = null;
  document.getElementById("docs-tbody").innerHTML = '<tr><td colspan="6" class="muted center">Session locked.</td></tr>';
  refreshHealth();
  toast("Session locked.");
});

// Shamir Secret Sharing
document.getElementById("btn-shamir-split").addEventListener("click", async () => {
  try {
    const data = await (await api("/api/auth/recovery/split", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threshold: 2, total_shares: 3 }),
    })).json();
    state.lastShares = data.shares;
    document.getElementById("shamir-output").textContent = JSON.stringify(data, null, 2);
    toast("Generated 2-of-3 GF(2^8) Shamir shares.");
    refreshHealth();
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-shamir-verify").addEventListener("click", async () => {
  try {
    if (state.lastShares.length < 2) throw new Error("Generate shares first.");
    const subset = [state.lastShares[0], state.lastShares[2]];
    const data = await (await api("/api/auth/recovery/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ shares: subset }),
    })).json();
    toast(`Lagrange reconstruction from Share #1 + Share #3: verified=${data.verified}`);
  } catch (e) { toast(e.message, true); }
});

// Browser-side WebCrypto E2EE helpers (PBKDF2-SHA256 + AES-256-GCM)
// Plaintext & passphrase NEVER leave the browser when enabled.
async function webCryptoDeriveKey(passphrase, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function webCryptoEncryptBytes(plainBytes, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await webCryptoDeriveKey(passphrase, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plainBytes));
  const out = new Uint8Array(16 + 12 + ct.length);
  out.set(salt, 0);
  out.set(iv, 16);
  out.set(ct, 28);
  return out;
}

async function webCryptoDecryptBytes(packedBytes, passphrase) {
  const salt = packedBytes.slice(0, 16);
  const iv = packedBytes.slice(16, 28);
  const ct = packedBytes.slice(28);
  const key = await webCryptoDeriveKey(passphrase, salt);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
}

// Upload & SSE
document.getElementById("btn-upload").addEventListener("click", async () => {
  try {
    const fileInput = document.getElementById("upload-file");
    if (!fileInput.files.length) throw new Error("Choose a file first.");
    const file = fileInput.files[0];
    const useE2ee = document.getElementById("e2ee-toggle").checked;
    const fd = new FormData();

    if (useE2ee) {
      const pass = document.getElementById("e2ee-pass").value;
      if (!pass || pass.length < 6) throw new Error("Enter a client E2EE passphrase (min 6 chars).");
      const raw = new Uint8Array(await file.arrayBuffer());
      const encrypted = await webCryptoEncryptBytes(raw, pass);
      fd.append("file", new Blob([encrypted]), `${file.name}.zk.enc`);
    } else {
      fd.append("file", file);
    }

    fd.append("tags", document.getElementById("upload-tags").value);
    const data = await (await api("/api/documents/upload", { method: "POST", body: fd })).json();
    toast(`${useE2ee ? "[WebCrypto E2EE] " : ""}Encrypted '${data.filename}' (v${data.version}, X25519+ML-KEM-768).`);
    refreshDocs();
    refreshHealth();
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-sse-search").addEventListener("click", async () => {
  try {
    const q = document.getElementById("sse-query").value.trim();
    const data = await (await api(`/api/documents/search?q=${encodeURIComponent(q)}`)).json();
    document.getElementById("sse-output").textContent = JSON.stringify(data, null, 2);
    refreshHealth();
  } catch (e) { toast(e.message, true); }
});

async function refreshDocs() {
  if (!state.token) return;
  try {
    const data = await (await api("/api/documents")).json();
    const rows = [];
    for (const d of data.owned) {
      rows.push(`<tr>
        <td>${d.id}</td>
        <td><strong>${d.filename}</strong></td>
        <td>v${d.version}</td>
        <td>${d.size_bytes} B</td>
        <td>Owner (${d.shared_with_count} shares)</td>
        <td>
          <button class="btn sm primary" onclick="downloadDoc(${d.id}, '${d.filename}')">Download</button>
          <button class="btn sm secondary" onclick="shareDoc(${d.id})">Share</button>
          <button class="btn sm danger" onclick="revokeDoc(${d.id})">Revoke &amp; Rotate</button>
        </td>
      </tr>`);
    }
    for (const d of data.shared_with_me) {
      rows.push(`<tr>
        <td>${d.id}</td>
        <td><strong>${d.filename}</strong></td>
        <td>v${d.version}</td>
        <td>${d.size_bytes} B</td>
        <td>Shared by ${d.owner_username}</td>
        <td><button class="btn sm primary" onclick="downloadDoc(${d.id}, '${d.filename}')">Download</button></td>
      </tr>`);
    }
    document.getElementById("docs-tbody").innerHTML = rows.length
      ? rows.join("")
      : '<tr><td colspan="6" class="muted center">No documents yet. Upload one above!</td></tr>';
  } catch (e) { toast(e.message, true); }
}

window.downloadDoc = async (id, filename) => {
  try {
    const res = await api(`/api/documents/${id}/download`);
    let blob = await res.blob();
    let outName = filename;
    if (filename.endsWith(".zk.enc")) {
      const pass = prompt("This file is Browser-Side WebCrypto E2EE encrypted. Enter your client passphrase:");
      if (!pass) return;
      const packed = new Uint8Array(await blob.arrayBuffer());
      const decrypted = await webCryptoDecryptBytes(packed, pass);
      blob = new Blob([decrypted]);
      outName = filename.replace(/\.zk\.enc$/, "");
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = outName; a.click();
    URL.revokeObjectURL(url);
    toast(`Decrypted '${outName}' — AEAD=${res.headers.get("X-SecureVault-AEAD-Verified")} Ed25519=${res.headers.get("X-SecureVault-Signature-Verified")}`);
    refreshHealth();
  } catch (e) { toast("Decryption failed: " + e.message, true); }
};

window.shareDoc = async (id) => {
  const target = prompt("Enter recipient username to share with:");
  if (!target) return;
  try {
    await api(`/api/documents/${id}/share`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_username: target }),
    });
    toast(`Created RSA-OAEP DEK envelope for '${target}'.`);
    refreshDocs();
    refreshHealth();
  } catch (e) { toast(e.message, true); }
};

window.revokeDoc = async (id) => {
  const target = prompt("Enter username to revoke (triggers DEK rotation & re-encryption):");
  if (!target) return;
  try {
    const data = await (await api(`/api/documents/${id}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_username: target }),
    })).json();
    toast(`Revoked '${target}' & rotated DEK -> v${data.new_version}.`);
    refreshDocs();
    refreshHealth();
  } catch (e) { toast(e.message, true); }
};

document.getElementById("btn-refresh-docs").addEventListener("click", refreshDocs);

// Merkle Ledger
async function refreshLedger() {
  try {
    const data = await (await api("/api/ledger/events?limit=40")).json();
    document.getElementById("ledger-tbody").innerHTML = data.events.map((e) => `
      <tr>
        <td>#${e.seq}</td>
        <td>${e.actor_username}</td>
        <td><code>${e.action}</code></td>
        <td>${e.target_doc_id ?? "—"}</td>
        <td><code>${e.entry_hash.slice(0, 20)}...</code></td>
        <td><button class="btn sm secondary" onclick="fetchProof(${e.seq})">Proof</button></td>
      </tr>
    `).join("");
    refreshHealth();
  } catch (e) { toast(e.message, true); }
}

window.fetchProof = async (seq) => {
  try {
    const data = await (await api(`/api/ledger/proof/inclusion/${seq}`)).json();
    document.getElementById("merkle-proof-out").textContent = JSON.stringify(data, null, 2);
  } catch (e) { toast(e.message, true); }
};

document.getElementById("btn-verify-ledger").addEventListener("click", async () => {
  try {
    const data = await (await api("/api/ledger/verify")).json();
    document.getElementById("ledger-verify-out").textContent = JSON.stringify(data, null, 2);
    toast(data.valid ? "Ledger integrity 100% verified!" : "TAMPERING DETECTED!", !data.valid);
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-anchor-root").addEventListener("click", async () => {
  try {
    const data = await (await api("/api/ledger/anchor", { method: "POST" })).json();
    document.getElementById("ledger-verify-out").textContent = JSON.stringify(data, null, 2);
    toast(`Anchored Merkle root batch #${data.batch_id} (size=${data.tree_size}).`);
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-refresh-ledger").addEventListener("click", refreshLedger);

// ML UEBA
async function refreshAlerts() {
  try {
    const data = await (await api("/api/ml/alerts")).json();
    document.getElementById("alerts-tbody").innerHTML = data.alerts.length
      ? data.alerts.map((a) => `
          <tr>
            <td>#${a.audit_seq}</td>
            <td>${a.actor_username}</td>
            <td><code>${a.action}</code></td>
            <td><strong>${a.risk_score}</strong></td>
            <td><span class="sev ${a.severity}">${a.severity}</span></td>
            <td><code>${a.recommended_action}</code></td>
            <td>${a.top_contributors.map((c) => `${c.feature} (${c.z_score >= 0 ? "+" : ""}${c.z_score}σ)`).join(", ")}</td>
          </tr>
        `).join("")
      : '<tr><td colspan="7" class="muted center">No anomalous events detected yet.</td></tr>';
  } catch (e) { toast(e.message, true); }
}

document.getElementById("btn-run-sim").addEventListener("click", async () => {
  try {
    toast("Running UEBA attack simulation across 4 threat classes...");
    const data = await (await api("/api/ml/evaluate-simulation", { method: "POST" })).json();
    document.getElementById("m-roc").textContent = data.ensemble_roc_auc.toFixed(4);
    document.getElementById("m-pr").textContent = data.ensemble_pr_auc.toFixed(4);
    document.getElementById("m-f1").textContent = data.f1_score.toFixed(4);
    document.getElementById("m-fpr").textContent = (data.fpr_at_95_tpr * 100).toFixed(2) + "%";
    const { roc_curve, ...summary } = data;
    document.getElementById("ml-sim-details").textContent = JSON.stringify(summary, null, 2);
    toast("Simulation benchmark complete!");
  } catch (e) { toast(e.message, true); }
});

document.getElementById("btn-refresh-alerts").addEventListener("click", refreshAlerts);

refreshHealth();
