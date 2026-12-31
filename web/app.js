const state = {
  token: null,
  username: null,
  authMode: "login",
  shares: [],
  shareAction: null,
  explorerBaseUrl: "",
};

function escHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(msg, isErr = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.borderColor = isErr ? "rgba(244,63,94,0.6)" : "rgba(16,185,129,0.5)";
  el.classList.remove("hidden");
  clearTimeout(window._t);
  window._t = setTimeout(() => el.classList.add("hidden"), 3500);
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

// =========================================================================
// WebCrypto Browser-Side E2EE (PBKDF2-SHA256 + AES-256-GCM)
// =========================================================================
async function deriveWebCryptoKey(passphrase, salt) {
  const km = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" },
    km, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}
async function webCryptoEncrypt(bytes, pass) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveWebCryptoKey(pass, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes));
  const out = new Uint8Array(28 + ct.length);
  out.set(salt, 0); out.set(iv, 16); out.set(ct, 28);
  return out;
}
async function webCryptoDecrypt(packed, pass) {
  const key = await deriveWebCryptoKey(pass, packed.slice(0, 16));
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: packed.slice(16, 28) }, key, packed.slice(28)));
}

// =========================================================================
// Auth Gate
// =========================================================================
function setAuthMode(mode) {
  state.authMode = mode;
  document.getElementById("mode-login").classList.toggle("active", mode === "login");
  document.getElementById("mode-register").classList.toggle("active", mode === "register");
  document.getElementById("auth-title").textContent = mode === "login" ? "Unlock your vault" : "Create your vault";
  document.getElementById("auth-submit").textContent = mode === "login" ? "Sign In & Unwrap Keys" : "Create Post-Quantum Account";
}
document.getElementById("mode-login").onclick = () => setAuthMode("login");
document.getElementById("mode-register").onclick = () => setAuthMode("register");

document.getElementById("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = document.getElementById("auth-username").value.trim();
  const password = document.getElementById("auth-password").value;
  try {
    if (state.authMode === "register") {
      await api("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      toast("Account created with X25519 + ML-KEM-768 keys. Signing you in...");
    }
    const data = await (await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    })).json();
    state.token = data.access_token;
    state.username = data.user.username;
    enterWorkspace();
  } catch (err) { toast(err.message, true); }
});

function enterWorkspace() {
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  document.getElementById("sb-username").textContent = state.username;
  document.getElementById("sb-avatar").textContent = state.username[0] || "U";
  refreshHealth();
  refreshDocs();
}

document.getElementById("btn-signout").onclick = () => {
  state.token = null; state.username = null; state.shares = [];
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
  document.getElementById("auth-password").value = "";
  toast("Vault locked.");
};

// Navigation
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`view-${btn.dataset.view}`).classList.add("active");
    if (btn.dataset.view === "vault") refreshDocs();
    if (btn.dataset.view === "ledger") refreshLedger();
    if (btn.dataset.view === "ml") refreshAlerts();
  };
});

async function refreshHealth() {
  try {
    const h = await (await api("/api/health")).json();
    state.explorerBaseUrl = h.evm.explorer_base_url || "";
    const shortAddr = h.evm.contract_address.slice(0, 10) + "…" + h.evm.contract_address.slice(-6);
    document.getElementById("auth-evm-badge").textContent = `Live EVM · AuditAnchor ${shortAddr}`;
    document.getElementById("sb-chain").textContent = h.evm.chain_name;
    document.getElementById("sb-contract").textContent = shortAddr;
    document.getElementById("st-entries").textContent = h.merkle_tree_size;
    document.getElementById("st-batches").textContent = h.evm.onchain_batch_count;
    document.getElementById("st-block").textContent = `EVM Block #${h.evm.latest_block}`;
    document.getElementById("st-root").textContent = h.merkle_root.slice(0, 26) + "…";
    document.getElementById("st-contract").textContent = `Contract ${shortAddr}`;
  } catch {}
}

// =========================================================================
// VIEW 1: VAULT + SSE + UPLOAD MODAL
// =========================================================================
function fmtSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}

async function refreshDocs(filterResults = null) {
  if (!state.token) return;
  const body = document.getElementById("docs-body");
  try {
    if (filterResults !== null) {
      renderDocRows(filterResults.map((d) => ({ ...d, isOwner: true, shared_with_count: 0 })), body, "No documents matched that blind-index trapdoor.");
      return;
    }
    const data = await (await api("/api/documents")).json();
    const all = [
      ...data.owned.map((d) => ({ ...d, isOwner: true })),
      ...data.shared_with_me.map((d) => ({ ...d, isOwner: false })),
    ];
    renderDocRows(all, body, "Your vault is empty. Click '+ Upload Document' to encrypt your first file.");
  } catch (e) { toast(e.message, true); }
}

function renderDocRows(items, tbody, emptyMsg) {
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-state">${emptyMsg}</td></tr>`;
    return;
  }
  tbody.innerHTML = items.map((d) => {
    const isZk = d.filename.endsWith(".zk.enc");
    let sizeHtml = `<span class="muted">${fmtSize(d.size_bytes)}</span>`;
    if (d.is_compressed && d.compressed_size_bytes && d.compressed_size_bytes < d.size_bytes) {
      const pct = Math.round((1 - d.compressed_size_bytes / d.size_bytes) * 100);
      sizeHtml = `<span>${fmtSize(d.compressed_size_bytes)}</span> <span class="tag green" title="Original: ${fmtSize(d.size_bytes)}">-${pct}% zlib</span>`;
    }
    const safeName = escHtml(d.filename);
    const safeOwner = escHtml(d.owner_username || "");
    const jsSafeName = d.filename.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
    return `<tr>
      <td>
        <div class="doc-title">
          <span>${safeName}</span>
          ${isZk ? '<span class="tag indigo">WebCrypto E2EE</span>' : '<span class="tag green">X-Wing PQC</span>'}
        </div>
      </td>
      <td><span class="tag">v${d.version}</span></td>
      <td>${sizeHtml}</td>
      <td class="muted">${d.isOwner ? `Owner${d.shared_with_count ? ` · ${d.shared_with_count} shared` : ""}` : `Shared by ${safeOwner}`}</td>
      <td class="right">
        <button class="btn btn-ghost-sm" onclick="downloadDoc(${d.id}, '${jsSafeName}')">Download</button>
        ${d.isOwner ? `
          <button class="btn btn-ghost-sm" onclick="openShareModal('share', ${d.id})">Share</button>
          <button class="btn btn-danger-ghost" onclick="openShareModal('revoke', ${d.id})">Revoke</button>
        ` : ""}
      </td>
    </tr>`;
  }).join("");
}

// SSE Blind-Index Search
const sseInput = document.getElementById("sse-input");
let searchTimer;
sseInput.addEventListener("input", () => {
  clearTimeout(searchTimer);
  const q = sseInput.value.trim();
  const clearBtn = document.getElementById("btn-sse-clear");
  const pill = document.getElementById("sse-pill");
  if (!q) {
    clearBtn.classList.add("hidden"); pill.classList.add("hidden");
    refreshDocs(); return;
  }
  clearBtn.classList.remove("hidden");
  searchTimer = setTimeout(async () => {
    try {
      const data = await (await api(`/api/documents/search?q=${encodeURIComponent(q)}`)).json();
      const trap = data.results[0]?.matched_trapdoor;
      pill.textContent = trap ? `Trapdoor: ${trap.slice(0, 14)}…` : "0 blind-index hits";
      pill.classList.remove("hidden");
      refreshDocs(data.results);
      refreshHealth();
    } catch {}
  }, 260);
});
document.getElementById("btn-sse-clear").onclick = () => {
  sseInput.value = ""; sseInput.dispatchEvent(new Event("input"));
};

// Upload Modal
document.getElementById("btn-open-upload").onclick = () => {
  document.getElementById("upload-modal").classList.remove("hidden");
};
document.getElementById("modal-file").onchange = (e) => {
  const f = e.target.files[0];
  document.getElementById("dropzone-label").textContent = f ? `${f.name} (${fmtSize(f.size)})` : "Click to choose a file";
};
document.getElementById("modal-e2ee").onchange = (e) => {
  document.getElementById("modal-e2ee-pass").classList.toggle("hidden", !e.target.checked);
};

document.getElementById("btn-confirm-upload").onclick = async () => {
  const fileEl = document.getElementById("modal-file");
  if (!fileEl.files.length) return toast("Select a file first.", true);
  const file = fileEl.files[0];
  const useE2ee = document.getElementById("modal-e2ee").checked;
  const fd = new FormData();
  try {
    if (useE2ee) {
      const pass = document.getElementById("modal-e2ee-pass").value;
      if (!pass || pass.length < 6) return toast("Enter an E2EE passphrase (min 6 chars).", true);
      const enc = await webCryptoEncrypt(new Uint8Array(await file.arrayBuffer()), pass);
      fd.append("file", new Blob([enc]), `${file.name}.zk.enc`);
    } else {
      fd.append("file", file);
    }
    fd.append("tags", document.getElementById("modal-tags").value);
    fd.append("compress", document.getElementById("modal-compress").checked ? "true" : "false");
    const uploaded = await (await api("/api/documents/upload", { method: "POST", body: fd })).json();
    closeModal("upload-modal");
    fileEl.value = "";
    document.getElementById("dropzone-label").textContent = "Click to choose a file";
    document.getElementById("modal-tags").value = "";
    const compMsg = uploaded.is_compressed ? ` (zlib -${uploaded.compression_savings_pct}%)` : "";
    toast(`Document encrypted & stored${compMsg}.`);
    refreshDocs(); refreshHealth();
  } catch (e) { toast(e.message, true); }
};

window.downloadDoc = async (id, filename) => {
  try {
    const res = await api(`/api/documents/${id}/download`);
    let blob = await res.blob();
    let out = filename;
    if (filename.endsWith(".zk.enc")) {
      const pass = prompt("Enter your browser-side E2EE passphrase:");
      if (!pass) return;
      blob = new Blob([await webCryptoDecrypt(new Uint8Array(await blob.arrayBuffer()), pass)]);
      out = filename.replace(/\.zk\.enc$/, "");
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = out; a.click();
    URL.revokeObjectURL(url);
    toast(`Decrypted '${out}' (AEAD + Ed25519 verified).`);
    refreshHealth();
  } catch (e) { toast("Decryption failed: " + e.message, true); }
};

window.openShareModal = (type, docId) => {
  state.shareAction = { type, docId };
  document.getElementById("share-modal-title").textContent = type === "share" ? "Share Document" : "Revoke Access & Rotate Key";
  document.getElementById("share-modal-desc").textContent = type === "share"
    ? "Wraps a dedicated Post-Quantum X25519 + ML-KEM-768 DEK envelope for this recipient."
    : "Deletes recipient's envelope, generates a fresh DEK, and re-encrypts the file to a new version.";
  document.getElementById("share-username").value = "";
  document.getElementById("share-modal").classList.remove("hidden");
};

document.getElementById("btn-confirm-share").onclick = async () => {
  const target_username = document.getElementById("share-username").value.trim();
  if (!target_username) return;
  const { type, docId } = state.shareAction;
  try {
    const data = await (await api(`/api/documents/${docId}/${type}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_username }),
    })).json();
    closeModal("share-modal");
    toast(type === "share" ? `Shared with ${target_username}.` : `Revoked ${target_username} & rotated to v${data.new_version}.`);
    refreshDocs(); refreshHealth();
  } catch (e) { toast(e.message, true); }
};

window.closeModal = (id) => document.getElementById(id).classList.add("hidden");
window.closeDrawer = () => document.getElementById("proof-drawer").classList.add("hidden");

// =========================================================================
// VIEW 2: AUDIT & REAL EVM ON-CHAIN VERIFICATION
// =========================================================================
async function refreshLedger() {
  refreshHealth();
  try {
    const data = await (await api("/api/ledger/events?limit=40")).json();
    const tbody = document.getElementById("ledger-body");
    tbody.innerHTML = data.events.map((e) => `
      <tr>
        <td><code>#${e.seq}</code></td>
        <td>${escHtml(e.actor_username)}</td>
        <td><span class="tag">${escHtml(e.action)}</span></td>
        <td class="muted"><code>${escHtml(e.entry_hash.slice(0, 18))}…</code></td>
        <td class="right"><button class="btn btn-ghost-sm" onclick="inspectProof(${e.seq})">Verify Proof</button></td>
      </tr>
    `).join("");
  } catch (e) { toast(e.message, true); }
}

document.getElementById("btn-verify-chain").onclick = async () => {
  try {
    const r = await (await api("/api/ledger/verify")).json();
    document.getElementById("st-integrity").textContent = r.valid
      ? `Verified (${r.entries_verified} entries, ${r.anchors_verified} anchors)`
      : `TAMPERED: ${r.errors[0]}`;
    toast(r.valid ? "Hash chain, Ed25519 signatures & anchors 100% valid!" : "Integrity violation detected!", !r.valid);
  } catch (e) { toast(e.message, true); }
};

document.getElementById("btn-anchor-evm").onclick = async () => {
  try {
    const r = await (await api("/api/ledger/anchor", { method: "POST" })).json();
    toast(`Anchored Batch #${r.onchain_batch_id} on EVM Block #${r.block_number} (${r.gas_used} gas).`);
    refreshLedger();
  } catch (e) { toast(e.message, true); }
};

window.inspectProof = async (seq) => {
  const drawer = document.getElementById("proof-drawer");
  const content = document.getElementById("drawer-content");
  document.getElementById("drawer-title").textContent = `Audit Event #${seq} — Cryptographic Proof`;
  content.innerHTML = `<p class="muted">Querying off-chain Merkle tree &amp; AuditAnchor.sol on EVM...</p>`;
  drawer.classList.remove("hidden");
  try {
    const off = await (await api(`/api/ledger/proof/inclusion/${seq}`)).json();
    const on = await (await api(`/api/ledger/verify-onchain/${seq}`)).json();
    content.innerHTML = `
      <div class="kv-box">
        <div class="kv"><span>Off-Chain RFC 6962 Proof</span><span class="tag ${off.verified_independently ? 'green' : 'rose'}">${off.verified_independently ? 'VALID' : 'INVALID'}</span></div>
        <div class="kv"><span>On-Chain EVM (AuditAnchor.sol)</span><span class="tag ${on.onchain_verified ? 'green' : 'amber'}">${on.anchored ? (on.onchain_verified ? 'VERIFIED ON-CHAIN' : 'FAILED') : 'NOT ANCHORED YET'}</span></div>
        ${on.anchored ? `
          <div class="kv"><span>Contract</span><code>${on.contract_address}</code></div>
          <div class="kv"><span>EVM Block</span><code>#${on.block_number}</code></div>
          <div class="kv"><span>Tx Hash</span><code>${on.tx_hash.slice(0, 22)}…</code></div>
          ${state.explorerBaseUrl ? `<a class="btn btn-secondary btn-full" href="${state.explorerBaseUrl}/tx/${on.tx_hash}" target="_blank" rel="noopener">View Transaction on Explorer ↗</a>` : `<span class="muted sm">Running on local py-evm. Deploy via <code>contracts/deploy_testnet.py</code> for live BscScan/Etherscan links.</span>`}
        ` : `<p class="muted sm">Click <strong>Anchor Root to EVM</strong> to commit this event's Merkle root to Solidity and verify on-chain.</p>`}
      </div>
      <div class="kv-box">
        <div class="kv"><span>Tree Size</span><code>${off.proof.tree_size}</code></div>
        <div class="kv"><span>Audit Path Length</span><code>${off.proof.audit_path.length} hashes (O(log N))</code></div>
        <div class="kv"><span>Leaf Hash</span><code>${off.proof.leaf_hash.slice(0, 26)}…</code></div>
        <div class="kv"><span>Merkle Root</span><code>${off.proof.root_hash.slice(0, 26)}…</code></div>
      </div>
      <button class="btn btn-primary btn-full" onclick="downloadProofBundle(${seq})">Download .aegisproof.json (Offline Verifier)</button>
    `;
  } catch (e) { content.innerHTML = `<p class="muted">${escHtml(e.message)}</p>`; }
};

window.downloadProofBundle = async (seq) => {
  try {
    const res = await (await api(`/api/ledger/proof-bundle/${seq}`)).json();
    const blob = new Blob([JSON.stringify(res.bundle, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `event-${seq}.aegisproof.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast(`Exported standalone .aegisproof.json (offline valid=${res.offline_verification.valid}).`);
  } catch (e) { toast(e.message, true); }
};

// =========================================================================
// VIEW 3: THREAT MONITOR (AI UEBA)
// =========================================================================
async function refreshAlerts() {
  try {
    const data = await (await api("/api/ml/alerts")).json();
    const tbody = document.getElementById("alerts-body");
    if (!data.alerts.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No anomalous behavior detected in live vault telemetry.</td></tr>`;
      return;
    }
    tbody.innerHTML = data.alerts.map((a) => `
      <tr>
        <td><code>#${a.audit_seq}</code></td>
        <td>${escHtml(a.actor_username)}</td>
        <td><span class="tag">${escHtml(a.action)}</span></td>
        <td><span class="tag ${a.severity === 'CRITICAL' || a.severity === 'HIGH' ? 'rose' : 'amber'}">${a.risk_score} · ${escHtml(a.severity)}</span></td>
        <td><code>${escHtml(a.recommended_action)}</code></td>
        <td class="muted sm">${a.top_contributors.map((c) => `${escHtml(c.feature)} (${c.recon_error_share !== undefined ? `${Math.round(c.recon_error_share * 100)}% MSE, ` : ""}${c.z_score >= 0 ? "+" : ""}${c.z_score}σ)`).join(" · ")}</td>
      </tr>
    `).join("");
  } catch {}
}

document.getElementById("btn-run-eval").onclick = async () => {
  toast("Evaluating Isolation Forest + Neural Autoencoder across 5 attack classes...");
  try {
    const m = await (await api("/api/ml/evaluate-simulation", { method: "POST" })).json();
    document.getElementById("ml-roc").textContent = m.ensemble_roc_auc.toFixed(4);
    document.getElementById("ml-pr").textContent = m.ensemble_pr_auc.toFixed(4);
    document.getElementById("ml-f1").textContent = m.f1_score.toFixed(4);
    document.getElementById("ml-fpr").textContent = `${(m.fpr_at_95_tpr * 100).toFixed(2)}%`;

    document.getElementById("attack-bars").innerHTML = Object.entries(m.per_attack_recall).map(([name, val]) => `
      <div class="bar-row">
        <div class="bar-meta"><span>${name.replace(/_/g, " ")}</span><strong>${(val * 100).toFixed(1)}%</strong></div>
        <div class="bar-track"><div class="bar-fill" style="width:${(val * 100).toFixed(1)}%"></div></div>
      </div>
    `).join("");

    document.getElementById("ablation-body").innerHTML = Object.entries(m.model_ablation).map(([model, sc]) => `
      <tr><td>${model}</td><td class="right"><code>${sc.roc_auc.toFixed(4)}</code></td><td class="right"><code>${sc.pr_auc.toFixed(4)}</code></td></tr>
    `).join("");

    document.getElementById("ml-benchmark-panel").classList.remove("hidden");
    toast("5-attack UEBA benchmark complete.");
  } catch (e) { toast(e.message, true); }
};

// =========================================================================
// VIEW 4: SHAMIR THRESHOLD KEY RECOVERY
// =========================================================================
document.getElementById("btn-gen-shares").onclick = async () => {
  try {
    const data = await (await api("/api/auth/recovery/split", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threshold: 2, total_shares: 3 }),
    })).json();
    state.shares = data.shares;
    document.getElementById("shares-empty").classList.add("hidden");
    document.getElementById("btn-test-recover").classList.remove("hidden");
    const grid = document.getElementById("shares-grid");
    grid.classList.remove("hidden");
    grid.innerHTML = data.shares.map((tok, i) => `
      <div class="share-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>Share #${i + 1} of 3</strong>
          <span class="tag green">GF(2⁸)</span>
        </div>
        <div class="share-token">${tok}</div>
        <button class="btn btn-secondary" onclick="navigator.clipboard.writeText('${tok}');toast('Copied Share #${i + 1}')">Copy Share</button>
      </div>
    `).join("");
    toast("Generated 2-of-3 Shamir recovery shares.");
    refreshHealth();
  } catch (e) { toast(e.message, true); }
};

document.getElementById("btn-test-recover").onclick = async () => {
  try {
    const r = await (await api("/api/auth/recovery/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ shares: [state.shares[0], state.shares[2]] }),
    })).json();
    toast(r.verified ? "Lagrange reconstruction from Share #1 + Share #3 VERIFIED!" : "Verification failed.", !r.verified);
  } catch (e) { toast(e.message, true); }
};

refreshHealth();
