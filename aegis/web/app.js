(() => {
  let conversationId = null;
  let authToken = localStorage.getItem("aegis_access_token") || "";

  const $ = (id) => document.getElementById(id);

  function apiHeaders(extra = {}) {
    const headers = { ...extra };
    if (authToken) {
      headers.Authorization = `Bearer ${authToken}`;
    }
    return headers;
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      ...options,
      headers: apiHeaders(options.headers || {}),
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.detail || `Erro HTTP ${resp.status}`);
    }
    return resp.json();
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function appendMessage(role, content, metaText, citations = []) {
    const feed = $("chat-messages");
    const wrapper = document.createElement("div");
    wrapper.className = `msg msg-${role}`;

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.textContent = metaText;
    wrapper.appendChild(meta);

    const body = document.createElement("div");
    body.textContent = content;
    wrapper.appendChild(body);

    if (citations.length > 0) {
      const citBox = document.createElement("div");
      citBox.className = "citations-box";
      citBox.textContent =
        "Fontes offline citadas: " +
        citations.map((c) => `${c.title} #${c.chunk_index} (${c.match_mode})`).join(" · ");
      wrapper.appendChild(citBox);
    }

    feed.appendChild(wrapper);
    feed.scrollTop = feed.scrollHeight;
  }

  async function refreshStatus() {
    try {
      const data = await apiFetch("/api/health");
      const pill = $("ollama-pill");
      if (data.ollama && data.ollama.available) {
        pill.textContent = `Online (${data.ollama.models.length} modelos)`;
        pill.className = "pill pill-ok";
      } else {
        pill.textContent = "Offline (modo RAG/AppSec)";
        pill.className = "pill pill-warn";
      }

      $("stat-docs").textContent = String(data.vault.documents);
      $("stat-chunks").textContent = String(data.vault.chunks);
      $("stat-audits").textContent = String(data.vault.audit_runs);
      $("allowed-roots-display").textContent = (data.allowed_audit_roots || []).join(" | ");

      if (data.auth_required) {
        $("auth-card").hidden = false;
      }

      const modelsList = $("models-list");
      clearEl(modelsList);
      Object.entries(data.models || {}).forEach(([role, modelName]) => {
        const li = document.createElement("li");
        li.textContent = `${role.toUpperCase()}: ${modelName}`;
        modelsList.appendChild(li);
      });

      const scannersList = $("scanners-list");
      clearEl(scannersList);
      const builtinLi = document.createElement("li");
      builtinLi.textContent = "aegis-builtin-owasp (15 regras P0/P1/P2): Ativo";
      scannersList.appendChild(builtinLi);
      Object.entries(data.external_scanners || {}).forEach(([name, installed]) => {
        const li = document.createElement("li");
        li.textContent = `${name}: ${installed ? "Instalado no PATH" : "Opcional (não instalado)"}`;
        scannersList.appendChild(li);
      });
    } catch (err) {
      $("ollama-pill").textContent = "Erro de conexão";
    }
  }

  async function refreshDocuments() {
    try {
      const data = await apiFetch("/api/rag/documents");
      const container = $("rag-doc-list");
      clearEl(container);
      if (!data.documents.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "Nenhum documento indexado ainda.";
        container.appendChild(empty);
        return;
      }
      data.documents.forEach((doc) => {
        const item = document.createElement("div");
        item.className = "doc-item";

        const info = document.createElement("div");
        const title = document.createElement("strong");
        title.textContent = `${doc.title} (${doc.doc_type})`;
        const meta = document.createElement("div");
        meta.className = "muted small";
        meta.textContent = `${doc.chunk_count} chunks · ${doc.size_bytes} bytes · sha256:${doc.sha256}`;
        info.appendChild(title);
        info.appendChild(meta);

        const delBtn = document.createElement("button");
        delBtn.className = "btn-secondary";
        delBtn.textContent = "Remover";
        delBtn.addEventListener("click", async () => {
          await apiFetch(`/api/rag/documents/${doc.id}`, { method: "DELETE" });
          refreshDocuments();
          refreshStatus();
        });

        item.appendChild(info);
        item.appendChild(delBtn);
        container.appendChild(item);
      });
    } catch (err) {
      // Silencioso se aguardando token remoto
    }
  }

  async function refreshAuditHistory() {
    try {
      const data = await apiFetch("/api/appsec/runs");
      const list = $("audit-history-list");
      clearEl(list);
      if (!data.runs.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "Nenhuma auditoria executada ainda.";
        list.appendChild(empty);
        return;
      }
      data.runs.forEach((run) => {
        const item = document.createElement("div");
        item.className = "doc-item";

        const info = document.createElement("div");
        const title = document.createElement("strong");
        title.textContent = `[${run.security_score}/100] ${run.target_path}`;
        const meta = document.createElement("div");
        meta.className = "muted small";
        meta.textContent = `ID ${run.id} · P0:${run.p0_count} P1:${run.p1_count} P2:${run.p2_count} · ${run.files_scanned} arquivos`;
        info.appendChild(title);
        info.appendChild(meta);

        const btn = document.createElement("button");
        btn.className = "btn-secondary";
        btn.textContent = "Abrir";
        btn.addEventListener("click", async () => {
          const full = await apiFetch(`/api/appsec/runs/${run.id}`);
          renderAuditResult(full);
        });

        item.appendChild(info);
        item.appendChild(btn);
        list.appendChild(item);
      });
    } catch (err) {
      // Aguardando token
    }
  }

  function renderAuditResult(run) {
    $("audit-result-panel").hidden = false;
    $("audit-verdict").textContent = run.verdict;
    $("audit-meta").textContent = `Alvo: ${run.target_path} · ${run.files_scanned} arquivos · Motores: ${(run.scanners_used || []).join(", ")}`;
    $("audit-score-badge").textContent = `${run.security_score}/100`;
    $("count-p0").textContent = String(run.p0_count);
    $("count-p1").textContent = String(run.p1_count);
    $("count-p2").textContent = String(run.p2_count);

    const tokenParam = authToken ? `?token=${encodeURIComponent(authToken)}` : "";
    $("audit-pdf-link").href = `/api/appsec/runs/${run.id}/pdf${tokenParam}`;

    const container = $("audit-findings-list");
    clearEl(container);
    if (!run.findings || !run.findings.length) {
      const ok = document.createElement("p");
      ok.className = "muted";
      ok.textContent = "Nenhum achado estático P0/P1/P2 encontrado neste alvo.";
      container.appendChild(ok);
      return;
    }

    run.findings.forEach((f) => {
      const card = document.createElement("div");
      card.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";
      const tag = document.createElement("span");
      tag.className = `sev-tag sev-${f.severity}`;
      tag.textContent = f.severity;
      const title = document.createElement("strong");
      title.textContent = `${f.rule_id} — ${f.title}`;
      const loc = document.createElement("code");
      loc.textContent = `${f.file_path}:${f.line}`;
      head.appendChild(tag);
      head.appendChild(title);
      head.appendChild(loc);

      const owasp = document.createElement("div");
      owasp.className = "muted small";
      owasp.textContent = `${f.owasp} · ${f.cwe}`;

      const rem = document.createElement("div");
      rem.className = "small";
      rem.textContent = `Correção: ${f.remediation}`;

      card.appendChild(head);
      card.appendChild(owasp);
      card.appendChild(rem);
      container.appendChild(card);
    });
  }

  // Navegação por abas
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      $(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  $("save-token-btn").addEventListener("click", () => {
    authToken = $("token-input").value.trim();
    localStorage.setItem("aegis_access_token", authToken);
    refreshStatus();
    refreshDocuments();
    refreshAuditHistory();
  });

  $("new-chat-btn").addEventListener("click", () => {
    conversationId = null;
    clearEl($("chat-messages"));
    appendMessage(
      "assistant",
      "Nova sessão iniciada. Escolha o agente (Conhecimento RAG, Engenheiro ou AppSec Defensivo) e envie sua tarefa.",
      "Aegis Local AI"
    );
  });

  $("chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("chat-input");
    const text = input.value.trim();
    if (!text) return;

    const agentId = $("agent-select").value;
    const useRag = $("use-rag-toggle").checked;
    appendMessage("user", text, `Você → ${agentId.toUpperCase()}`);
    input.value = "";
    $("send-btn").disabled = true;

    try {
      const resp = await apiFetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_id: agentId,
          message: text,
          conversation_id: conversationId,
          use_rag: useRag,
        }),
      });
      conversationId = resp.conversation_id;
      appendMessage(
        "assistant",
        resp.reply,
        `${agentId.toUpperCase()} · ${resp.provider} (${resp.model})`,
        resp.citations || []
      );
      refreshStatus();
    } catch (err) {
      appendMessage("assistant", `Erro: ${err.message}`, "Sistema");
    } finally {
      $("send-btn").disabled = false;
    }
  });

  $("upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fileInput = $("file-input");
    if (!fileInput.files.length) return;
    const fd = new FormData();
    fd.append("file", fileInput.files[0]);
    fd.append("tags", $("tags-input").value);
    $("upload-feedback").textContent = "Indexando arquivo no cofre SQLite...";
    try {
      const res = await apiFetch("/api/rag/upload", { method: "POST", body: fd });
      $("upload-feedback").textContent = `Concluído (${res.status}): ${res.chunks} chunks indexados.`;
      fileInput.value = "";
      refreshDocuments();
      refreshStatus();
    } catch (err) {
      $("upload-feedback").textContent = `Erro: ${err.message}`;
    }
  });

  $("dir-ingest-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("dir-feedback").textContent = "Indexando pasta em lote...";
    try {
      const tags = $("dir-tags-input").value.split(",").map((t) => t.trim()).filter(Boolean);
      const res = await apiFetch("/api/rag/ingest-dir", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ directory: $("dir-input").value.trim(), tags }),
      });
      $("dir-feedback").textContent =
        `Indexados: ${res.indexed_files} · Inalterados/ignorados: ${res.skipped_files} · Novos chunks: ${res.total_new_chunks}`;
      refreshDocuments();
      refreshStatus();
    } catch (err) {
      $("dir-feedback").textContent = `Erro: ${err.message}`;
    }
  });

  $("rag-search-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = $("rag-search-input").value.trim();
    const container = $("rag-search-results");
    clearEl(container);
    try {
      const res = await apiFetch(`/api/rag/search?q=${encodeURIComponent(q)}&top_k=6`);
      if (!res.results.length) {
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = "Nenhum chunk correspondente encontrado.";
        container.appendChild(p);
        return;
      }
      res.results.forEach((hit) => {
        const card = document.createElement("div");
        card.className = "finding-item";
        const head = document.createElement("strong");
        head.textContent = `${hit.title} #${hit.chunk_index} (score ${hit.score} · ${hit.match_mode})`;
        const body = document.createElement("div");
        body.className = "small";
        body.textContent = hit.content.slice(0, 360);
        card.appendChild(head);
        card.appendChild(body);
        container.appendChild(card);
      });
    } catch (err) {
      const p = document.createElement("p");
      p.textContent = `Erro: ${err.message}`;
      container.appendChild(p);
    }
  });

  $("audit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("audit-feedback").textContent = "Executando auditoria AppSec P0/P1/P2...";
    $("audit-btn").disabled = true;
    try {
      const run = await apiFetch("/api/appsec/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_path: $("audit-target-input").value.trim() }),
      });
      $("audit-feedback").textContent = `Auditoria ${run.id} concluída (${run.security_score}/100).`;
      renderAuditResult(run);
      refreshAuditHistory();
      refreshStatus();
    } catch (err) {
      $("audit-feedback").textContent = `Bloqueado / Erro: ${err.message}`;
    } finally {
      $("audit-btn").disabled = false;
    }
  });

  // Mensagem inicial
  appendMessage(
    "assistant",
    "Bem-vindo ao Aegis Local AI. Seus dados, conversas, base RAG e laudos AppSec ficam 100% locais em SQLite no seu PC. Selecione um agente acima ou comece na aba Auditor AppSec.",
    "Aegis Local AI · Offline First"
  );
  refreshStatus();
  refreshDocuments();
  refreshAuditHistory();
})();
