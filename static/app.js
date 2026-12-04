/* CyberKRR Frontend Controller — Zero External Dependencies */

const state = {
  ontologyData: null,
  entitiesByCat: {},
  entityMap: {},
  rules: [],
  scenarios: [],
  currentScenario: {
    id: "CUSTOM",
    title: "Custom Scenario",
    asset_vulnerabilities: {},
    observed_indicators: {},
    active_controls: {},
    network_links: [],
  },
  focusedAsset: "",
  latestAnalysis: null,
};

// ---------------- Initialization ----------------
async function init() {
  setupTabs();
  const [ontRes, scenRes] = await Promise.all([
    fetch("/api/ontology").then((r) => r.json()),
    fetch("/api/scenarios").then((r) => r.json()),
  ]);

  state.ontologyData = ontRes.ontology;
  state.entitiesByCat = ontRes.entities_by_category;
  state.rules = ontRes.rules;
  state.scenarios = scenRes.scenarios;

  for (const ent of state.ontologyData.entities) {
    state.entityMap[ent.id] = ent;
  }

  populateSelectors();
  renderOntologyAndRules();
  renderTestCardsSkeleton();

  // Load TC-01 by default so the user immediately sees a rich working KRR demonstration
  if (state.scenarios.length > 0) {
    loadScenarioById(state.scenarios[0].id);
  }
  await runAnalysis();
  await runAllTests();
}

function setupTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
}

function populateSelectors() {
  const scenSel = document.getElementById("scenario-select");
  scenSel.innerHTML = `<option value="CUSTOM">-- Custom Scenario --</option>` +
    state.scenarios.map((s) => `<option value="${s.id}">${escapeHtml(s.title)}</option>`).join("");

  scenSel.addEventListener("change", async () => {
    if (scenSel.value !== "CUSTOM") {
      loadScenarioById(scenSel.value);
      await runAnalysis();
    }
  });

  const assets = state.entitiesByCat.Asset || [];
  const assetSel = document.getElementById("asset-focus-select");
  const linkSrc = document.getElementById("link-src");
  const linkDst = document.getElementById("link-dst");
  const assetOpts = assets.map((a) => `<option value="${a.id}">${escapeHtml(a.label)} (${a.class_id})</option>`).join("");

  assetSel.innerHTML = assetOpts;
  linkSrc.innerHTML = assetOpts;
  linkDst.innerHTML = assetOpts;
  if (assets.length > 1) linkDst.selectedIndex = 2 < assets.length ? 2 : 1;

  state.focusedAsset = assets[0]?.id || "";
  assetSel.addEventListener("change", () => {
    state.focusedAsset = assetSel.value;
    renderAssetChecklists();
  });

  document.getElementById("btn-add-link").addEventListener("click", () => {
    const s = linkSrc.value;
    const d = linkDst.value;
    if (s && d && s !== d) {
      const exists = state.currentScenario.network_links.some(([a, b]) => a === s && b === d);
      if (!exists) {
        state.currentScenario.network_links.push([s, d]);
        markCustomScenario();
        renderNetworkLinks();
      }
    }
  });

  document.getElementById("btn-reset-scenario").addEventListener("click", async () => {
    state.currentScenario = {
      id: "CUSTOM",
      title: "Custom Scenario",
      asset_vulnerabilities: {},
      observed_indicators: {},
      active_controls: {},
      network_links: [],
    };
    scenSel.value = "CUSTOM";
    document.getElementById("scenario-desc").textContent = "Blank custom workspace. Assert facts below and run KRR inference.";
    renderAssetChecklists();
    renderNetworkLinks();
    await runAnalysis();
  });

  document.getElementById("btn-run-analysis").addEventListener("click", runAnalysis);
  document.getElementById("btn-simulate-top").addEventListener("click", simulateTopRecommendation);
  document.getElementById("trace-filter").addEventListener("change", renderTrace);
  document.getElementById("btn-download-ttl").addEventListener("click", downloadTurtle);
  document.getElementById("triple-search").addEventListener("input", renderTriplesTable);
  document.getElementById("btn-run-all-tests").addEventListener("click", runAllTests);

  // Backward-chaining prover selectors
  const provePred = document.getElementById("prove-predicate");
  const proveArg1 = document.getElementById("prove-arg1");
  const proveArg2 = document.getElementById("prove-arg2");
  proveArg1.innerHTML = assets.map((a) => `<option value="${a.id}">${escapeHtml(a.label)}</option>`).join("");

  const syncProveArg2 = () => {
    const pred = provePred.value;
    const list = pred === "RecommendControl"
      ? (state.entitiesByCat.DefensiveControl || [])
      : (state.entitiesByCat.AttackTechnique || []);
    proveArg2.innerHTML = list.map((x) => `<option value="${x.id}">${escapeHtml(x.label)}</option>`).join("");
  };
  provePred.addEventListener("change", syncProveArg2);
  syncProveArg2();

  document.getElementById("btn-prove").addEventListener("click", runBackwardProver);
}

function loadScenarioById(id) {
  const sc = state.scenarios.find((s) => s.id === id);
  if (!sc) return;
  state.currentScenario = JSON.parse(JSON.stringify(sc));
  document.getElementById("scenario-select").value = sc.id;
  document.getElementById("scenario-desc").textContent = sc.description;

  const firstAsset =
    Object.keys(sc.asset_vulnerabilities || {})[0] ||
    Object.keys(sc.observed_indicators || {})[0] ||
    (state.entitiesByCat.Asset?.[0]?.id || "");
  if (firstAsset) {
    state.focusedAsset = firstAsset;
    document.getElementById("asset-focus-select").value = firstAsset;
  }
  renderAssetChecklists();
  renderNetworkLinks();
}

function markCustomScenario() {
  state.currentScenario.id = "CUSTOM";
  document.getElementById("scenario-select").value = "CUSTOM";
}

function renderAssetChecklists() {
  const asset = state.focusedAsset;
  const vulns = state.entitiesByCat.Vulnerability || [];
  const inds = state.entitiesByCat.Indicator || [];
  const ctrls = state.entitiesByCat.DefensiveControl || [];

  const activeV = new Set(state.currentScenario.asset_vulnerabilities[asset] || []);
  const activeI = new Set(state.currentScenario.observed_indicators[asset] || []);
  const activeC = new Set(state.currentScenario.active_controls[asset] || []);

  renderCheckGroup("vuln-checkboxes", vulns, activeV, (id, checked) => {
    toggleMapItem(state.currentScenario.asset_vulnerabilities, asset, id, checked);
  });
  renderCheckGroup("ind-checkboxes", inds, activeI, (id, checked) => {
    toggleMapItem(state.currentScenario.observed_indicators, asset, id, checked);
  });
  renderCheckGroup("ctrl-checkboxes", ctrls, activeC, (id, checked) => {
    toggleMapItem(state.currentScenario.active_controls, asset, id, checked);
  });

  document.getElementById("count-vulns").textContent = countTotal(state.currentScenario.asset_vulnerabilities);
  document.getElementById("count-inds").textContent = countTotal(state.currentScenario.observed_indicators);
  document.getElementById("count-ctrls").textContent = countTotal(state.currentScenario.active_controls);
}

function renderCheckGroup(containerId, items, activeSet, onToggle) {
  const el = document.getElementById(containerId);
  el.innerHTML = items.map((item) => `
    <label class="check-item">
      <input type="checkbox" value="${item.id}" ${activeSet.has(item.id) ? "checked" : ""} />
      <span>${escapeHtml(item.label)}</span>
    </label>
  `).join("");
  el.querySelectorAll("input").forEach((inp) => {
    inp.addEventListener("change", () => {
      markCustomScenario();
      onToggle(inp.value, inp.checked);
      renderAssetChecklists();
    });
  });
}

function toggleMapItem(mapObj, asset, itemId, checked) {
  const arr = mapObj[asset] || [];
  if (checked && !arr.includes(itemId)) arr.push(itemId);
  if (!checked) {
    const idx = arr.indexOf(itemId);
    if (idx >= 0) arr.splice(idx, 1);
  }
  if (arr.length > 0) mapObj[asset] = arr;
  else delete mapObj[asset];
}

function countTotal(mapObj) {
  return Object.values(mapObj || {}).reduce((acc, list) => acc + list.length, 0);
}

function renderNetworkLinks() {
  const container = document.getElementById("network-links-list");
  const links = state.currentScenario.network_links || [];
  if (!links.length) {
    container.innerHTML = `<span class="muted-note">No lateral network links asserted.</span>`;
    return;
  }
  container.innerHTML = links.map(([a, b], idx) => `
    <span class="chip">
      ${escapeHtml(shortLabel(a))} &rarr; ${escapeHtml(shortLabel(b))}
      <button type="button" data-idx="${idx}" title="Remove link">&times;</button>
    </span>
  `).join("");
  container.querySelectorAll("button").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.currentScenario.network_links.splice(Number(btn.dataset.idx), 1);
      markCustomScenario();
      renderNetworkLinks();
    });
  });
}

// ---------------- Core KRR Analysis Execution ----------------
async function runAnalysis() {
  document.getElementById("whatif-banner").classList.add("hidden");
  const res = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(state.currentScenario),
  });
  const data = await res.json();
  state.latestAnalysis = data;
  renderAnalysis(data);
}

function renderAnalysis(data) {
  const v = data.verdict;
  const vCard = document.getElementById("verdict-card");
  vCard.className = `panel verdict-panel ${v.status}`;
  document.getElementById("verdict-pill").textContent = v.status;
  document.getElementById("verdict-title").textContent = v.label;
  document.getElementById("verdict-summary").textContent = v.summary;
  document.getElementById("verdict-score").textContent = v.risk_score;

  const m = data.metrics;
  document.getElementById("m-active").textContent = m.active_threats_count;
  document.getElementById("m-exposed").textContent = m.exposed_count;
  document.getElementById("m-suspected").textContent = m.suspected_count;
  document.getElementById("m-defeated").textContent = m.defeated_rules;
  document.getElementById("m-chains").textContent = m.attack_chains_count;
  document.getElementById("m-steps").textContent = m.total_steps_fired;

  // Attack chains
  const chainsEl = document.getElementById("attack-chains-list");
  const paths = data.derived_facts.attack_paths || [];
  if (!paths.length) {
    chainsEl.innerHTML = `<div class="item-card"><p>No multi-stage attack chains inferred in this scenario.</p></div>`;
  } else {
    chainsEl.innerHTML = paths.map((p) => `
      <div class="item-card">
        <h4>
          <span>${escapeHtml(p.path_id)} (${p.length} stages)</span>
          <span class="badge ${p.crosses_assets ? "badge-danger" : "badge-warn"}">
            ${p.crosses_assets ? "Lateral Propagation" : "Local Escalation"}
          </span>
        </h4>
        <p>${escapeHtml(p.summary)}</p>
      </div>
    `).join("");
  }

  // Abductive preview & full list
  const abduced = data.abductive_hypotheses || [];
  const abdHtml = !abduced.length
    ? `<div class="item-card"><p>No observed indicators requiring abductive diagnosis.</p></div>`
    : abduced.map((h) => `
      <div class="item-card">
        <h4>
          <span>${escapeHtml(h.technique_label)}</span>
          <span class="badge badge-purple">Plausibility ${Math.round(h.plausibility * 100)}%</span>
        </h4>
        <p>${escapeHtml(h.explanation)}</p>
      </div>
    `).join("");
  document.getElementById("abduction-preview").innerHTML = abdHtml;
  document.getElementById("abduction-full-list").innerHTML = abdHtml;

  // Recommendations
  const recsEl = document.getElementById("recommendations-list");
  const recs = data.recommendations || [];
  const simBtn = document.getElementById("btn-simulate-top");
  simBtn.disabled = recs.length === 0;
  if (!recs.length) {
    recsEl.innerHTML = `<div class="item-card"><p>No control gaps detected. Current defensive posture covers observed risks.</p></div>`;
  } else {
    recsEl.innerHTML = recs.map((r) => `
      <div class="item-card">
        <h4>
          <span>${escapeHtml(r.control_label)} <small class="muted-note">(${escapeHtml(r.nist)})</small></span>
          <span class="badge ${r.priority.startsWith("P1") ? "badge-danger" : r.priority.startsWith("P2") ? "badge-warn" : "badge-info"}">${escapeHtml(r.priority)}</span>
        </h4>
        <p>${escapeHtml(r.explanation)}</p>
      </div>
    `).join("");
  }

  // Default prover args to most relevant threat if available
  const firstThreat = data.derived_facts.active_threats[0] || data.derived_facts.exposed_techniques[0];
  if (firstThreat) {
    document.getElementById("prove-predicate").value = firstThreat.predicate;
    document.getElementById("prove-predicate").dispatchEvent(new Event("change"));
    document.getElementById("prove-arg1").value = firstThreat.args[0];
    document.getElementById("prove-arg2").value = firstThreat.args[1];
  }

  renderGraph(data.graph);
  renderTrace();
}

async function simulateTopRecommendation() {
  const recs = state.latestAnalysis?.recommendations || [];
  if (!recs.length) return;
  const top = recs[0];
  const res = await fetch("/api/whatif", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      scenario: state.currentScenario,
      add_controls: { [top.asset_id]: [top.control_id] },
    }),
  });
  const sim = await res.json();
  const banner = document.getElementById("whatif-banner");
  banner.classList.remove("hidden");
  banner.innerHTML = `
    <strong>Counterfactual What-If Simulation:</strong> Applying <em>${escapeHtml(top.control_label)}</em> on <em>${escapeHtml(top.asset_label)}</em>:<br/>
    &bull; Verdict changes: <strong>${sim.baseline_verdict.status}</strong> (Risk ${sim.baseline_verdict.risk_score})
    &rarr; <strong>${sim.simulated_verdict.status}</strong> (Risk ${sim.simulated_verdict.risk_score}, &Delta; ${sim.risk_delta})<br/>
    &bull; Active Threats: ${sim.active_threats_before} &rarr; ${sim.active_threats_after}
    &bull; Attack Chains: ${sim.attack_chains_before} &rarr; ${sim.attack_chains_after}
  `;
}

// ---------------- Interactive SVG Knowledge & Inference Graph ----------------
function renderGraph(graph) {
  const svg = document.getElementById("krr-graph");
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  if (!nodes.length) {
    svg.innerHTML = `<text x="490" y="210" text-anchor="middle" fill="#93a4bf" font-size="14">No entities asserted yet. Select a scenario or assert facts on the left.</text>`;
    return;
  }

  const colOrder = ["DefensiveControl", "Asset", "Vulnerability", "AttackTechnique", "Indicator"];
  const colX = {
    DefensiveControl: 105,
    Asset: 300,
    Vulnerability: 500,
    AttackTechnique: 705,
    Indicator: 885,
  };
  const colHeaders = {
    DefensiveControl: "DEFENSIVE CONTROLS",
    Asset: "ASSETS",
    Vulnerability: "VULNERABILITIES",
    AttackTechnique: "ATTACK TECHNIQUES",
    Indicator: "INDICATORS",
  };

  const byCol = {};
  for (const c of colOrder) byCol[c] = [];
  for (const n of nodes) {
    (byCol[n.kind] || byCol.Asset).push(n);
  }

  const pos = {};
  const H = 430;
  for (const c of colOrder) {
    const list = byCol[c];
    const stepY = (H - 70) / Math.max(1, list.length);
    list.forEach((n, idx) => {
      pos[n.id] = {
        x: colX[c],
        y: 55 + stepY * (idx + 0.5),
      };
    });
  }

  const statusColor = {
    ACTIVE: "#ef4444",
    EXPOSED: "#f59e0b",
    SUSPECTED: "#a855f7",
    MITIGATED: "#10b981",
    RECOMMENDED: "#06b6d4",
    NORMAL: "#3b82f6",
  };

  const edgeStyle = {
    "inferred-active": { stroke: "#ef4444", width: 2.8, dash: "" },
    "inferred-exposure": { stroke: "#f59e0b", width: 2.2, dash: "5,3" },
    "inferred-suspected": { stroke: "#a855f7", width: 2.0, dash: "4,3" },
    "chain": { stroke: "#fb7185", width: 2.6, dash: "" },
    "defense": { stroke: "#10b981", width: 2.2, dash: "" },
    "recommended": { stroke: "#06b6d4", width: 2.0, dash: "6,4" },
    "indicator": { stroke: "#94a3b8", width: 1.4, dash: "2,2" },
    "asserted": { stroke: "#64748b", width: 1.6, dash: "" },
    "ontology": { stroke: "#475569", width: 1.3, dash: "" },
    "network": { stroke: "#38bdf8", width: 1.8, dash: "3,3" },
  };

  let out = `
    <defs>
      <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
      </marker>
    </defs>
  `;

  // Column labels
  for (const c of colOrder) {
    out += `<text x="${colX[c]}" y="24" text-anchor="middle" fill="#64748b" font-size="10.5" font-weight="700" letter-spacing="0.8">${colHeaders[c]}</text>`;
  }

  // Edges
  edges.forEach((e, idx) => {
    const p1 = pos[e.source];
    const p2 = pos[e.target];
    if (!p1 || !p2) return;
    const st = edgeStyle[e.kind] || edgeStyle.ontology;
    let d;
    if (Math.abs(p1.x - p2.x) < 10) {
      // Same-column vertical arc (e.g., AttackTechnique precedes AttackTechnique, or Asset connectedTo Asset)
      const curve = p1.x > 600 ? 75 : -65;
      d = `M ${p1.x} ${p1.y} C ${p1.x + curve} ${p1.y}, ${p2.x + curve} ${p2.y}, ${p2.x} ${p2.y}`;
    } else {
      const mx = (p1.x + p2.x) / 2;
      const offset = (idx % 3 - 1) * 14;
      d = `M ${p1.x} ${p1.y} Q ${mx} ${(p1.y + p2.y) / 2 + offset}, ${p2.x} ${p2.y}`;
    }
    out += `<path d="${d}" fill="none" stroke="${st.stroke}" stroke-width="${st.width}" ${st.dash ? `stroke-dasharray="${st.dash}"` : ""} opacity="0.82" marker-end="url(#arrow)"><title>${escapeHtml(e.source)} --[${escapeHtml(e.label)}]--> ${escapeHtml(e.target)}</title></path>`;
  });

  // Nodes
  for (const n of nodes) {
    const p = pos[n.id];
    const fill = statusColor[n.status] || statusColor.NORMAL;
    const short = n.label.length > 23 ? n.label.slice(0, 21) + ".." : n.label;
    out += `
      <g class="graph-node" data-id="${n.id}" style="cursor:pointer;">
        <rect x="${p.x - 76}" y="${p.y - 20}" width="152" height="40" rx="8" fill="#131c2e" stroke="${fill}" stroke-width="2.2" />
        <circle cx="${p.x - 62}" cy="${p.y}" r="5" fill="${fill}" />
        <text x="${p.x - 50}" y="${p.y - 2}" fill="#e2e8f0" font-size="10.5" font-weight="600">${escapeHtml(short)}</text>
        <text x="${p.x - 50}" y="${p.y + 11}" fill="#93a4bf" font-size="9">${escapeHtml(n.class_id)} &bull; ${n.status}</text>
      </g>
    `;
  }

  svg.innerHTML = out;
  svg.querySelectorAll(".graph-node").forEach((g) => {
    g.addEventListener("click", () => {
      const ent = state.entityMap[g.dataset.id];
      if (!ent) return;
      const attrs = Object.entries(ent.attributes || {}).map(([k, val]) => `${k}=${val}`).join(", ");
      document.getElementById("graph-node-detail").innerHTML =
        `<strong>${escapeHtml(ent.label)}</strong> (<code>${escapeHtml(ent.id)}</code> &bull; Class: <code>${escapeHtml(ent.class_id)}</code>)` +
        (attrs ? ` &mdash; ${escapeHtml(attrs)}` : "");
    });
  });
}

// ---------------- Derivation Trace & Backward Prover ----------------
function renderTrace() {
  const filter = document.getElementById("trace-filter").value;
  const steps = state.latestAnalysis?.derivation_trace || [];
  const filtered = filter === "ALL" ? steps : steps.filter((s) => s.status === filter);
  const el = document.getElementById("derivation-trace-list");

  if (!filtered.length) {
    el.innerHTML = `<div class="item-card"><p>No derivation steps match the current filter.</p></div>`;
    return;
  }

  el.innerHTML = filtered.map((s) => `
    <div class="trace-card ${s.status}">
      <h4>
        <span>Step #${s.step}: ${escapeHtml(s.rule_id)} &mdash; ${escapeHtml(s.rule_name)}</span>
        <span class="badge ${s.status === "DEFEATED" ? "badge-ok" : "badge-info"}">${s.status}</span>
      </h4>
      <div class="fol-code">${escapeHtml(s.fol_formula)}</div>
      <p><strong>Premises:</strong> ${escapeHtml(s.matched_premises.join(" ∧ "))}</p>
      <p><strong>Derived:</strong> <code>${escapeHtml(s.conclusion)}</code> (CF=${s.confidence})</p>
      <p>${escapeHtml(s.explanation)}</p>
    </div>
  `).join("");
}

async function runBackwardProver() {
  const predicate = document.getElementById("prove-predicate").value;
  const arg1 = document.getElementById("prove-arg1").value;
  const arg2 = document.getElementById("prove-arg2").value;

  const res = await fetch("/api/prove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      scenario: state.currentScenario,
      predicate,
      args: [arg1, arg2],
    }),
  });
  const data = await res.json();
  document.getElementById("proof-tree-container").innerHTML = renderProofNode(data.proof_tree, true);
}

function renderProofNode(node, isRoot = false) {
  const badgeClass =
    node.status === "PROVED" ? "badge-ok" :
    node.status === "DEFEATED" ? "badge-warn" : "badge-danger";
  const childrenHtml = (node.children || []).map((c) => renderProofNode(c, false)).join("");
  return `
    <div class="proof-node" style="${isRoot ? "border-left:none;padding-left:0;margin-left:0;" : ""}">
      <div class="proof-node-head">
        <span class="badge ${badgeClass}">${escapeHtml(node.status)}</span>
        <strong>${escapeHtml(node.goal)}</strong>
        ${node.rule_id ? `<span class="badge badge-info">${escapeHtml(node.rule_id)}</span>` : ""}
      </div>
      <p class="proof-exp">${escapeHtml(node.explanation)}</p>
      ${childrenHtml}
    </div>
  `;
}

// ---------------- Ontology & Rules Explorer ----------------
function renderOntologyAndRules() {
  const tree = state.ontologyData.class_tree || [];
  document.getElementById("class-tree-container").innerHTML = tree.map((n) => renderClassNode(n, true)).join("");

  document.getElementById("rule-base-list").innerHTML = state.rules.map((r) => `
    <div class="item-card">
      <h4>
        <span>${escapeHtml(r.rule_id)}: ${escapeHtml(r.name)}</span>
        <span class="badge ${r.non_monotonic ? "badge-warn" : "badge-info"}">${r.non_monotonic ? "Non-Monotonic" : "Monotonic"}</span>
      </h4>
      <div class="fol-code">${escapeHtml(r.fol_formula)}</div>
      <p>${escapeHtml(r.description)}</p>
    </div>
  `).join("");

  renderTriplesTable();
}

function renderClassNode(node, isRoot = false) {
  const insts = node.direct_instances?.length
    ? `<span class="tree-inst">[${node.direct_instances.map(escapeHtml).join(", ")}]</span>`
    : "";
  const children = (node.children || []).map((c) => renderClassNode(c, false)).join("");
  return `
    <div class="tree-node ${isRoot ? "tree-root" : ""}">
      <div class="tree-title">${escapeHtml(node.label)} <small class="muted-note">(${escapeHtml(node.id)})</small> ${insts}</div>
      ${children}
    </div>
  `;
}

function renderTriplesTable() {
  const q = (document.getElementById("triple-search").value || "").trim().toLowerCase();
  const triples = (state.ontologyData?.triples || []).filter((t) => {
    if (!q) return true;
    return `${t.subject} ${t.predicate} ${t.object}`.toLowerCase().includes(q);
  });
  document.getElementById("triples-tbody").innerHTML = triples.slice(0, 160).map((t) => `
    <tr>
      <td>${escapeHtml(t.subject)}</td>
      <td>${escapeHtml(t.predicate)}</td>
      <td>${escapeHtml(t.object)}</td>
      <td><span class="badge ${t.inferred ? "badge-info" : "badge-ok"}">${t.inferred ? escapeHtml(t.rule_id || "INFERRED") : "ASSERTED"}</span></td>
    </tr>
  `).join("");
}

function downloadTurtle() {
  window.location.href = "/api/ontology/turtle";
}

// ---------------- Test Suite Tab ----------------
function renderTestCardsSkeleton() {
  const grid = document.getElementById("test-cases-grid");
  grid.innerHTML = state.scenarios.map((s) => `
    <div class="test-card" id="tc-card-${s.id}">
      <div class="test-card-head">
        <div>
          <span class="badge badge-info">${escapeHtml(s.category)}</span>
          <h3>${escapeHtml(s.title)}</h3>
        </div>
        <span class="badge" id="tc-status-${s.id}">PENDING</span>
      </div>
      <p class="muted-note">${escapeHtml(s.description)}</p>
      <p style="font-size:0.8rem; margin:0;"><strong>KRR Highlight:</strong> ${escapeHtml(s.reasoning_highlight)}</p>
      <div id="tc-checks-${s.id}"></div>
      <div>
        <button class="btn btn-secondary btn-sm" onclick="demoScenarioInAnalyzer('${s.id}')">Load &amp; Visualize in Analyzer</button>
      </div>
    </div>
  `).join("");
}

async function runAllTests() {
  const res = await fetch("/api/tests/run");
  const data = await res.json();
  const bar = document.getElementById("test-summary-bar");
  bar.classList.remove("hidden", "pass", "fail");
  bar.classList.add(data.all_passed ? "pass" : "fail");
  bar.textContent = `Automated KRR Test Suite: ${data.passed} / ${data.total} Test Cases Passed`;

  for (const r of data.results) {
    const badge = document.getElementById(`tc-status-${r.id}`);
    badge.className = `badge ${r.passed ? "badge-ok" : "badge-danger"}`;
    badge.textContent = r.passed ? `PASS (${r.actual_verdict})` : `FAIL (${r.actual_verdict})`;

    document.getElementById(`tc-checks-${r.id}`).innerHTML = r.checks.map((c) => `
      <div class="check-row">
        <strong>${c.passed ? "✓" : "✗"}</strong> ${escapeHtml(c.name)}
        <div class="muted-note">${escapeHtml(c.detail)}</div>
      </div>
    `).join("");
  }
}

window.demoScenarioInAnalyzer = async function (scenarioId) {
  loadScenarioById(scenarioId);
  await runAnalysis();
  document.querySelector('.tab-btn[data-tab="analyzer"]').click();
};

// ---------------- Utilities ----------------
function shortLabel(id) {
  return state.entityMap[id]?.label || id;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

init();
