/* ─────────────────────────────────────────────────────────────────────────────
   ChainLens – app.js
   Complete client-side logic for the web visualizer
   ───────────────────────────────────────────────────────────────────────────── */

"use strict";

// ── State ─────────────────────────────────────────────────────────────────────
let currentData = null;

// ── Tab switching ─────────────────────────────────────────────────────────────
function switchTab(tab) {
    document.getElementById("tab-tx").style.display = tab === "tx" ? "" : "none";
    document.getElementById("tab-block").style.display = tab === "block" ? "" : "none";
    document.getElementById("nav-tx").classList.toggle("active", tab === "tx");
    document.getElementById("nav-block").classList.toggle("active", tab === "block");
}

function switchInputTab(mode) {
    document.getElementById("input-fixture").style.display = mode === "fixture" ? "" : "none";
    document.getElementById("input-raw").style.display = mode === "raw" ? "" : "none";
    document.getElementById("itab-fixture").classList.toggle("active", mode === "fixture");
    document.getElementById("itab-raw").classList.toggle("active", mode === "raw");
}

// ── Load example fixture ───────────────────────────────────────────────────────
function loadExample() {
    const example = {
        "network": "mainnet",
        "raw_tx": "020000000001017de80e0c97cd3fd5f4e047c6f9a24e1ceff617b9bfbf2b5f5dc70f4a3f0a4e700000000000fdffffff02409c000000000000160014fc540d33cbc52f3dba7b40d20f73c0098f5a22e9c27000000000000160014fc540d33cbc52f3dba7b40d20f73c0098f5a22e024730440220743b7e5a55e9b3c7b21eb0f13d93a85b3c5ff38b1c3cd21d2b7a5cab5e52cd602205f7d2a0e2c1df1a5b7e9c0cbb00e9efcfe15d73d24c2de2e820e2b0b0c7d24e012103a76fc7e1a28e2f84a787bf0c6a6e4e3c6e9e3e748de3fca7a7e4dcd4c6f3a5c26c18000",
        "prevouts": [
            {
                "txid": "e7a4f0a3f470c75d5f2bbfbfb917f6ef1c4ea2f9c647e0f4d53fcd970c0e87d",
                "vout": 0,
                "value_sats": 80000,
                "script_pubkey_hex": "0014fc540d33cbc52f3dba7b40d20f73c0098f5a22e"
            }
        ]
    };
    document.getElementById("fixture-input").value = JSON.stringify(example, null, 2);
    switchInputTab("fixture");
}

// ── Core: analyze transaction ─────────────────────────────────────────────────
async function analyzeTransaction() {
    clearResults();
    showLoading(true);
    hideError("tx-error");

    let body = {};

    const fixtureActive = document.getElementById("itab-fixture").classList.contains("active");
    if (fixtureActive) {
        const raw = document.getElementById("fixture-input").value.trim();
        if (!raw) { showError("tx-error", "Please paste a fixture JSON."); showLoading(false); return; }
        try { body = JSON.parse(raw); }
        catch (e) { showError("tx-error", "Invalid JSON: " + e.message); showLoading(false); return; }
    } else {
        const rawTx = document.getElementById("raw-tx-input").value.trim();
        const network = document.getElementById("network-select").value;
        const prevRaw = document.getElementById("prevouts-input").value.trim();
        if (!rawTx) { showError("tx-error", "raw_tx hex is required."); showLoading(false); return; }
        let prevouts = [];
        if (prevRaw) {
            try { prevouts = JSON.parse(prevRaw); }
            catch (e) { showError("tx-error", "Prevouts JSON invalid: " + e.message); showLoading(false); return; }
        }
        body = { raw_tx: rawTx, prevouts, network };
    }

    try {
        const res = await fetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
        });
        const data = await res.json();
        showLoading(false);

        if (!data.ok) {
            showError("tx-error", `[${data.error?.code}] ${data.error?.message}`);
            return;
        }

        currentData = data;
        renderTxResults(data);
        document.getElementById("tx-results").style.display = "";
        document.getElementById("tx-results").scrollIntoView({ behavior: "smooth", block: "start" });

    } catch (e) {
        showLoading(false);
        showError("tx-error", "Network error: " + e.message);
    }
}

// ── Render transaction results ────────────────────────────────────────────────
function renderTxResults(d) {
    renderStoryBar(d);
    renderFlowDiagram(d);
    renderStatsGrid(d);
    renderSegwitSavings(d);
    renderTimelocks(d);
    renderWarnings(d);
    renderVin(d);
    renderVout(d);
    renderTechDetails(d);
}

// ── Story Bar ─────────────────────────────────────────────────────────────────
function renderStoryBar(d) {
    const fee = d.fee_sats != null ? formatSats(d.fee_sats) : "N/A";
    const feeR = d.fee_rate_sat_vb != null ? d.fee_rate_sat_vb.toFixed(2) + " sat/vB" : "N/A";
    const segwit = d.segwit ? "SegWit ✓" : "Legacy";
    const rbf = d.rbf_signaling ? "⚠ Replaceable" : "Not replaceable";

    const cards = [
        { emoji: "💸", label: "Fee", value: fee, sub: feeR, accent: "accent-btc" },
        { emoji: "⚖️", label: "Size", value: d.vbytes + " vB", sub: d.weight + " WU", accent: "" },
        { emoji: "🔗", label: "Type", value: segwit, sub: `v${d.version} · locktime ${d.locktime}`, accent: "accent-blue" },
        { emoji: "📡", label: "RBF", value: rbf, sub: d.rbf_signaling ? "Can be replaced in mempool" : "Standard sequence", accent: d.rbf_signaling ? "accent-red" : "accent-green" },
    ];

    document.getElementById("story-bar").innerHTML = cards.map(c => `
    <div class="story-card ${c.accent}" title="${c.sub}">
      <div class="story-emoji">${c.emoji}</div>
      <div class="story-label">${c.label}</div>
      <div class="story-value">${c.value}</div>
      <div class="story-sub">${c.sub}</div>
    </div>
  `).join("");
}

// ── Flow Diagram ──────────────────────────────────────────────────────────────
function renderFlowDiagram(d) {
    const inputsHtml = d.vin.map((inp, i) => {
        const sats = inp.prevout ? formatSats(inp.prevout.value_sats) : "?";
        const addr = inp.address ? shortAddr(inp.address) : `${inp.txid.slice(0, 8)}…:${inp.vout}`;
        return `
      <div class="flow-node">
        <div class="io-type-badge io-type-badge-sm stype-${inp.script_type}">${fmtType(inp.script_type)}</div>
        <div class="flow-node-sats">${sats}</div>
        <div class="flow-node-addr">${addr}</div>
      </div>`;
    }).join("");

    const outputsHtml = d.vout.map((out, i) => {
        const addr = out.address ? shortAddr(out.address) : "No address";
        return `
      <div class="flow-node">
        <div class="io-type-badge io-type-badge-sm stype-${out.script_type}">${fmtType(out.script_type)}</div>
        <div class="flow-node-sats">${formatSats(out.value_sats)}</div>
        <div class="flow-node-addr">${addr}</div>
      </div>`;
    }).join("");

    const feeHtml = d.fee_sats != null ? `
    <div class="fee-node">
      <div class="fee-node-label">⛏ Miner Fee</div>
      <div class="fee-node-sats">${formatSats(d.fee_sats)}</div>
      <div style="font-size:0.72rem;color:var(--text-3);margin-top:2px">${d.fee_rate_sat_vb} sat/vB</div>
    </div>` : "";

    document.getElementById("flow-diagram").innerHTML = `
    <div class="flow-col">
      <div class="flow-col-label">📥 Inputs (${d.vin.length})</div>
      ${inputsHtml}
    </div>
    <div class="flow-arrows">
      <svg class="arrow-svg" width="40" height="40" viewBox="0 0 40 40" fill="none">
        <path d="M8 20 L30 20 M22 12 L30 20 L22 28" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div style="font-size:0.72rem;color:var(--text-3);text-align:center">
        Total: ${d.total_input_sats != null ? formatSats(d.total_input_sats) : "?"}
      </div>
      ${feeHtml}
    </div>
    <div class="flow-col">
      <div class="flow-col-label">📤 Outputs (${d.vout.length})</div>
      ${outputsHtml}
    </div>
  `;
}

// ── Stats Grid ────────────────────────────────────────────────────────────────
function renderStatsGrid(d) {
    const stats = [
        { label: "TXID (short)", value: d.txid.slice(0, 8) + "…" + d.txid.slice(-8), unit: "64 hex chars" },
        { label: "Version", value: d.version, unit: "" },
        { label: "Inputs", value: d.vin.length, unit: "" },
        { label: "Outputs", value: d.vout.length, unit: "" },
        { label: "Size", value: d.size_bytes, unit: "bytes" },
        { label: "vBytes", value: d.vbytes, unit: "virtual bytes" },
        { label: "Weight", value: d.weight, unit: "WU" },
        { label: "Locktime", value: d.locktime, unit: d.locktime_type },
    ];
    document.getElementById("stats-grid").innerHTML = stats.map(s => `
    <div class="stat-card" title="${s.unit}">
      <div class="stat-label">${s.label}</div>
      <div class="stat-value">${s.value}</div>
      <div class="stat-unit">${s.unit}</div>
    </div>
  `).join("");
}

// ── SegWit Savings ────────────────────────────────────────────────────────────
function renderSegwitSavings(d) {
    const el = document.getElementById("segwit-savings-section");
    if (!d.segwit_savings) { el.innerHTML = ""; return; }
    const s = d.segwit_savings;
    el.innerHTML = `
    <div class="card savings-card">
      <h2 class="card-title">🏋 SegWit Discount</h2>
      <p style="font-size:0.85rem;color:var(--text-2);margin-bottom:12px">
        Witness data (signatures/keys) gets a 75% discount in fee calculations.<br>
        This transaction saves <strong style="color:var(--green)">${s.savings_pct}%</strong> compared to a hypothetical legacy version.
      </p>
      <div class="savings-bar-wrap">
        <div class="savings-bar" style="width:${s.savings_pct}%">
          <span class="savings-bar-label">${s.savings_pct}% saved</span>
        </div>
      </div>
      <div class="savings-legend">
        <div class="legend-item">
          <div class="legend-dot" style="background:var(--green)"></div>
          <span style="font-size:0.82rem;color:var(--text-2)">Actual weight: <strong>${s.weight_actual} WU</strong></span>
        </div>
        <div class="legend-item">
          <div class="legend-dot" style="background:var(--red);opacity:0.5"></div>
          <span style="font-size:0.82rem;color:var(--text-2)">Without SegWit: <strong>${s.weight_if_legacy} WU</strong></span>
        </div>
        <div class="legend-item">
          <div class="legend-dot" style="background:var(--blue)"></div>
          <span style="font-size:0.82rem;color:var(--text-2)">Witness bytes: <strong>${s.witness_bytes}</strong></span>
        </div>
        <div class="legend-item">
          <div class="legend-dot" style="background:var(--text-3)"></div>
          <span style="font-size:0.82rem;color:var(--text-2)">Non-witness bytes: <strong>${s.non_witness_bytes}</strong></span>
        </div>
      </div>
    </div>`;
}

// ── Timelocks ─────────────────────────────────────────────────────────────────
function renderTimelocks(d) {
    const card = document.getElementById("timelock-card");
    const body = document.getElementById("timelock-body");

    const hasAbs = d.locktime_type && d.locktime_type !== "none";
    const rbf = d.rbf_signaling;
    const relAny = d.vin && d.vin.some(v => v.relative_timelock?.enabled);

    if (!hasAbs && !rbf && !relAny) { card.style.display = "none"; return; }
    card.style.display = "";

    let html = '<div class="tl-grid">';
    if (hasAbs) {
        html += `
      <div class="tl-item">
        <div class="tl-key">Absolute Locktime</div>
        <div class="tl-val">${d.locktime_value}</div>
        <div style="font-size:0.75rem;color:var(--text-3);margin-top:4px">${d.locktime_type === "block_height" ? "Block height — tx cannot be mined before block " + d.locktime_value : "Unix timestamp — tx cannot be mined before " + new Date(d.locktime_value * 1000).toUTCString()}</div>
      </div>`;
    }
    if (rbf) {
        html += `
      <div class="tl-item" style="border-color:rgba(59,130,246,0.25)">
        <div class="tl-key">RBF Status</div>
        <div class="tl-val" style="color:var(--blue)">Signaling</div>
        <div style="font-size:0.75rem;color:var(--text-3);margin-top:4px">This tx can be replaced in the mempool with a higher-fee version (BIP125)</div>
      </div>`;
    }
    if (relAny) {
        d.vin.forEach((v, i) => {
            const rt = v.relative_timelock;
            if (rt?.enabled) {
                html += `
          <div class="tl-item" style="border-color:rgba(234,179,8,0.25)">
            <div class="tl-key">Input ${i} Relative Lock</div>
            <div class="tl-val" style="color:var(--yellow)">${rt.value} ${rt.type}</div>
            <div style="font-size:0.75rem;color:var(--text-3);margin-top:4px">This input has a relative ${rt.type === "blocks" ? rt.value + "-block" : rt.value + "-second"} maturity requirement (BIP68)</div>
          </div>`;
            }
        });
    }
    html += "</div>";
    body.innerHTML = html;
}

// ── Warnings ──────────────────────────────────────────────────────────────────
function renderWarnings(d) {
    const el = document.getElementById("warnings-section");
    if (!d.warnings || d.warnings.length === 0) { el.innerHTML = ""; return; }

    const tooltips = {
        HIGH_FEE: "The fee is unusually high (>1M sats or >200 sat/vB). Double-check before broadcasting.",
        DUST_OUTPUT: "One or more outputs are below the dust threshold (546 sats). These may be rejected by nodes.",
        RBF_SIGNALING: "This transaction signals BIP125 Replace-By-Fee — it can be replaced in the mempool.",
        UNKNOWN_OUTPUT_SCRIPT: "An output uses an unrecognised script pattern.",
    };
    const icons = { HIGH_FEE: "🚨", DUST_OUTPUT: "🌫", RBF_SIGNALING: "🔄", UNKNOWN_OUTPUT_SCRIPT: "❓" };

    el.innerHTML = `
    <div class="warnings-bar">
      ${d.warnings.map(w => `
        <div class="warning-pill ${w.code}" title="${tooltips[w.code] || w.code}">
          <span>${icons[w.code] || "⚠"}</span>
          <span>${w.code.replace(/_/g, " ")}</span>
        </div>
      `).join("")}
    </div>`;
}

// ── Inputs ────────────────────────────────────────────────────────────────────
function renderVin(d) {
    document.getElementById("inputs-count").textContent = d.vin.length;
    document.getElementById("inputs-body").innerHTML = d.vin.map((inp, i) => {
        const prevSats = inp.prevout ? formatSats(inp.prevout.value_sats) : "N/A";
        const addr = inp.address || "No address";
        const rtHtml = inp.relative_timelock?.enabled
            ? `<div class="io-detail-row"><span class="io-detail-key">Relative Lock</span><span class="io-detail-val" style="color:var(--yellow)">${inp.relative_timelock.value} ${inp.relative_timelock.type}</span></div>`
            : "";
        const witnessHtml = inp.witness && inp.witness.length
            ? `<div class="io-detail-row">
           <span class="io-detail-key">Witness items</span>
           <span class="io-detail-val">${inp.witness.map((w, j) => `<span class="witness-item" title="Item ${j}: ${w.length / 2} bytes">[${j}]: ${shortHex(w, 12)}</span>`).join("")}</span>
         </div>`
            : "";
        const scriptSigHtml = inp.script_sig_hex
            ? `<div class="io-detail-row"><span class="io-detail-key">ScriptSig</span><span class="io-detail-val">${shortHex(inp.script_sig_hex, 20)}</span></div>`
            : "";
        const asmHtml = inp.script_asm
            ? `<div class="io-detail-row"><span class="io-detail-key">ASM</span><span class="io-detail-val" style="color:var(--text-3)">${inp.script_asm}</span></div>`
            : "";
        const wsHtml = inp.witness_script_asm
            ? `<div class="io-detail-row"><span class="io-detail-key">WitnessScript</span><span class="io-detail-val" style="color:var(--text-3)">${inp.witness_script_asm}</span></div>`
            : "";

        return `
      <div class="io-item">
        <div class="io-header">
          <div class="io-index">${i}</div>
          <span class="io-type-badge stype-${inp.script_type}">${fmtType(inp.script_type)}</span>
          <span class="io-sats">${prevSats}</span>
        </div>
        <div class="io-addr">${addr}</div>
        <div class="io-detail-row" style="margin-top:10px">
          <span class="io-detail-key">Spending</span>
          <span class="io-detail-val">${inp.txid.slice(0, 12)}…:${inp.vout}</span>
          <span class="io-detail-key" style="margin-left:12px">Sequence</span>
          <span class="io-detail-val">0x${inp.sequence.toString(16).toUpperCase().padStart(8, "0")}</span>
        </div>
        ${rtHtml}${witnessHtml}${scriptSigHtml}${asmHtml}${wsHtml}
        <div class="hex-toggle" onclick="toggleHex(this)">▶ Show raw prevout script</div>
        <div class="hex-block" style="display:none">${inp.prevout?.script_pubkey_hex || "N/A"}</div>
      </div>`;
    }).join("");
}

// ── Outputs ───────────────────────────────────────────────────────────────────
function renderVout(d) {
    document.getElementById("outputs-count").textContent = d.vout.length;
    document.getElementById("outputs-body").innerHTML = d.vout.map((out, i) => {
        const addr = out.address || "No address";
        let extra = "";
        if (out.script_type === "op_return") {
            extra = `
        <div class="io-detail-row" style="margin-top:8px">
          <span class="io-detail-key">OP_RETURN Data</span>
          <span class="io-detail-val">${out.op_return_data_hex ? shortHex(out.op_return_data_hex, 24) : "(empty)"}</span>
        </div>
        <div class="io-detail-row">
          <span class="io-detail-key">UTF-8</span>
          <span class="io-detail-val">${out.op_return_data_utf8 != null ? escHtml(out.op_return_data_utf8) : "(binary)"}</span>
          <span class="io-detail-key" style="margin-left:12px">Protocol</span>
          <span class="io-detail-val" style="color:var(--btc)">${out.op_return_protocol}</span>
        </div>`;
        }
        const asmHtml = out.script_asm
            ? `<div class="io-detail-row"><span class="io-detail-key">ASM</span><span class="io-detail-val" style="color:var(--text-3)">${out.script_asm}</span></div>`
            : "";

        return `
      <div class="io-item">
        <div class="io-header">
          <div class="io-index">${i}</div>
          <span class="io-type-badge stype-${out.script_type}">${fmtType(out.script_type)}</span>
          <span class="io-sats">${formatSats(out.value_sats)}</span>
          ${out.value_sats < 546 && out.script_type !== "op_return" ? '<span style="color:var(--yellow);font-size:0.75rem">⚠ DUST</span>' : ""}
        </div>
        <div class="io-addr">${addr}</div>
        ${asmHtml}${extra}
        <div class="hex-toggle" onclick="toggleHex(this)">▶ Show scriptPubKey</div>
        <div class="hex-block" style="display:none">${out.script_pubkey_hex}</div>
      </div>`;
    }).join("");
}

// ── Tech Details ──────────────────────────────────────────────────────────────
function renderTechDetails(d) {
    const rows = [
        ["TXID", d.txid],
        ["WTXID", d.wtxid || "(same as txid — legacy)"],
        ["Version", d.version],
        ["Locktime", d.locktime],
        ["SegWit", d.segwit ? "Yes (BIP141)" : "No"],
        ["Size (bytes)", d.size_bytes],
        ["Weight (WU)", d.weight],
        ["vBytes", d.vbytes],
        ["Total Input", d.total_input_sats != null ? d.total_input_sats + " sats" : "N/A"],
        ["Total Output", d.total_output_sats + " sats"],
        ["Fee", d.fee_sats != null ? d.fee_sats + " sats" : "N/A"],
        ["Fee Rate", d.fee_rate_sat_vb != null ? d.fee_rate_sat_vb + " sat/vB" : "N/A"],
        ["RBF Signaling", d.rbf_signaling ? "Yes (BIP125)" : "No"],
        ["Locktime Type", d.locktime_type],
        ["Network", d.network],
    ];
    document.getElementById("tech-body").innerHTML = `
    <table class="tech-table">
      ${rows.map(([k, v]) => `<tr><td>${k}</td><td>${escHtml(String(v))}</td></tr>`).join("")}
    </table>
  `;
}

// ── Block analysis ────────────────────────────────────────────────────────────
async function analyzeBlock() {
    const blkFile = document.getElementById("blk-file").files[0];
    if (!blkFile) { showError("block-error", "Please select a blk*.dat file."); return; }

    showLoading(true);
    hideError("block-error");
    document.getElementById("block-results").style.display = "none";

    const fd = new FormData();
    fd.append("blk", blkFile);
    const revFile = document.getElementById("rev-file").files[0];
    const xorFile = document.getElementById("xor-file").files[0];
    if (revFile) fd.append("rev", revFile);
    if (xorFile) fd.append("xor", xorFile);

    try {
        const res = await fetch("/api/analyze-block", { method: "POST", body: fd });
        const data = await res.json();
        showLoading(false);

        if (!data.ok) {
            showError("block-error", `[${data.error?.code}] ${data.error?.message}`);
            return;
        }
        renderBlockResults(data.blocks);
        document.getElementById("block-results").style.display = "";

    } catch (e) {
        showLoading(false);
        showError("block-error", "Error: " + e.message);
    }
}

function renderBlockResults(blocks) {
    const el = document.getElementById("block-results");
    el.innerHTML = blocks.map((b, bi) => {
        if (!b.ok) return `<div class="card" style="border-color:var(--red)"><div class="card-title" style="color:var(--red)">❌ Block ${bi} Error: ${b.error?.code}</div><div style="color:var(--text-2);font-size:0.82rem">${b.error?.message}</div></div>`;
        const bh = b.block_header;
        const stats = b.block_stats;
        return `
      <div class="card block-header-card" style="${!b.ok || (bh && !bh.merkle_root_valid) ? 'border-color:var(--red)' : ''}">
        <h2 class="card-title">⛏ Block ${bi} — ${bh?.block_hash?.slice(0, 16)}…</h2>
        <div class="tl-grid">
          <div class="tl-item"><div class="tl-key">Block Hash</div><div class="tl-val" style="font-size:0.72rem;word-break:break-all">${bh?.block_hash || "?"}</div></div>
          <div class="tl-item"><div class="tl-key">Tx Count</div><div class="tl-val">${b.tx_count}</div></div>
          <div class="tl-item"><div class="tl-key">Total Fees</div><div class="tl-val">${formatSats(stats?.total_fees_sats)}</div></div>
          <div class="tl-item"><div class="tl-key">Total Weight</div><div class="tl-val">${stats?.total_weight} WU</div></div>
          <div class="tl-item"><div class="tl-key">Avg Fee Rate</div><div class="tl-val">${stats?.avg_fee_rate_sat_vb} sat/vB</div></div>
          <div class="tl-item"><div class="tl-key">Merkle Valid</div><div class="tl-val" style="color:${bh?.merkle_root_valid ? 'var(--green)' : 'var(--red)'}">${bh?.merkle_root_valid ? "✓ Valid" : "✗ MISMATCH"}</div></div>
          <div class="tl-item"><div class="tl-key">Coinbase Height</div><div class="tl-val">${b.coinbase?.bip34_height ?? "?"}</div></div>
          <div class="tl-item"><div class="tl-key">Timestamp</div><div class="tl-val" style="font-size:0.8rem">${new Date(bh?.timestamp * 1000).toUTCString()}</div></div>
        </div>
        <details style="margin-top:16px">
          <summary style="cursor:pointer;font-size:0.85rem;color:var(--btc);font-weight:600">Show all ${b.tx_count} transactions</summary>
          <div class="block-tx-list" style="margin-top:12px">
            ${(b.transactions || []).map((tx, ti) => `
              <div class="block-tx-item">
                <div class="block-tx-header" onclick="this.nextElementSibling.style.display=this.nextElementSibling.style.display==='none'?'':'none'">
                  <div class="io-index">${ti}</div>
                  <span class="io-type-badge stype-${tx.segwit ? 'p2wpkh' : 'p2pkh'}" style="font-size:0.65rem">${tx.segwit ? "SegWit" : "Legacy"}</span>
                  <span style="font-family:var(--mono);font-size:0.78rem;color:var(--text-2)">${tx.txid?.slice(0, 20)}…</span>
                  <span style="font-size:0.78rem;color:var(--text-2);margin-left:auto">${tx.vin?.length}in / ${tx.vout?.length}out · ${tx.vbytes}vB${tx.fee_sats != null ? ' · fee ' + formatSats(tx.fee_sats) : ''}</span>
                </div>
                <div class="block-tx-body" style="display:none">
                  <div style="font-family:var(--mono);font-size:0.78rem;color:var(--text-3);word-break:break-all">TXID: ${tx.txid}</div>
                </div>
              </div>
            `).join("")}
          </div>
        </details>
      </div>`;
    }).join("");
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function formatSats(n) {
    if (n == null) return "N/A";
    if (n >= 1e8) return (n / 1e8).toFixed(8) + " BTC";
    return n.toLocaleString() + " sats";
}

function shortAddr(addr) {
    if (!addr) return "";
    if (addr.length <= 20) return addr;
    return addr.slice(0, 10) + "…" + addr.slice(-8);
}

function shortHex(hex, maxBytes = 16) {
    if (!hex) return "";
    if (hex.length / 2 <= maxBytes) return hex;
    const shown = maxBytes * 2;
    return hex.slice(0, shown) + "…(" + (hex.length / 2) + " bytes)";
}

function fmtType(t) {
    if (!t) return "unknown";
    const map = {
        p2pkh: "P2PKH", p2sh: "P2SH", p2wpkh: "P2WPKH", p2wsh: "P2WSH", p2tr: "P2TR",
        "p2sh-p2wpkh": "P2SH-P2WPKH", "p2sh-p2wsh": "P2SH-P2WSH",
        p2tr_keypath: "P2TR KeyPath", p2tr_scriptpath: "P2TR ScriptPath",
        op_return: "OP_RETURN", unknown: "Unknown", coinbase: "Coinbase"
    };
    return map[t] || t.toUpperCase();
}

function escHtml(s) {
    return String(s)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

function toggleHex(el) {
    const block = el.nextElementSibling;
    const hidden = block.style.display === "none";
    block.style.display = hidden ? "" : "none";
    el.textContent = (hidden ? "▼ " : "▶ ") + el.textContent.slice(2);
}

function toggleTech() {
    const body = document.getElementById("tech-body");
    const tog = document.getElementById("tech-toggle");
    const hidden = body.style.display === "none";
    body.style.display = hidden ? "" : "none";
    tog.textContent = hidden ? "▲ Hide" : "▼ Show";
}

function clearResults() {
    document.getElementById("tx-results").style.display = "none";
    document.getElementById("block-results").style.display = "none";
}

function showLoading(v) {
    document.getElementById("loading").style.display = v ? "" : "none";
}

function showError(id, msg) {
    const el = document.getElementById(id);
    el.innerHTML = "❌ " + escHtml(msg);
    el.style.display = "";
}

function hideError(id) {
    const el = document.getElementById(id);
    el.innerHTML = "";
    el.style.display = "none";
}

function updateFileName(inputId, labelId) {
    const files = document.getElementById(inputId).files;
    if (files.length) document.getElementById(labelId).textContent = files[0].name;
}

// ── Enter key support ─────────────────────────────────────────────────────────
document.addEventListener("keydown", function (e) {
    if (e.ctrlKey && e.key === "Enter") analyzeTransaction();
});
