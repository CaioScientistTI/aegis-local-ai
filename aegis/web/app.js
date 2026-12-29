(() => {
  let conversationId = null;
  let authToken = localStorage.getItem("aegis_access_token") || "";
  let activeRecognition = null;

  const $ = (id) => document.getElementById(id);

  const TAB_ADINKRA = {
    chat: {
      href: "#adinkra-matemasie",
      name: "Mate Masie",
      twi: "“O que ouço, eu guardo” · Akan",
      desc: "Sabedoria, memória e escuta ativa. Clique para ver o Léxico Adinkra completo.",
    },
    pc: {
      href: "#adinkra-matemasie",
      name: "Mate Masie",
      twi: "“O que ouço, eu guardo” · Akan",
      desc: "Fale ou digite comandos no PC sob allowlist segura e guarde notas na memória local.",
    },
    rag: {
      href: "#adinkra-sankofa",
      name: "Sankofa",
      twi: "“Volte e busque” · Akan",
      desc: "Aprender com o acervo local (SQLite FTS5 + vetores) para construir o futuro.",
    },
    appsec: {
      href: "#adinkra-eban",
      name: "Eban",
      twi: "“Cerca Protetora” · Akan",
      desc: "Segurança, perímetro protegido e auditoria defensiva sob allowlist obrigatória.",
    },
    remote: {
      href: "#adinkra-nkonsonkonson",
      name: "Nkonsonkonson",
      twi: "“Elos de Corrente” · Akan",
      desc: "Conexão forte e criptografada entre seu PC Windows e seu celular via Tailscale.",
    },
  };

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
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function speakPortuguese(text) {
    const toggle = $("voice-reply-toggle");
    if (!toggle || !toggle.checked) return;
    if (!("speechSynthesis" in window)) return;
    try {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(String(text || "").slice(0, 500));
      utter.lang = "pt-BR";
      utter.rate = 1.05;
      window.speechSynthesis.speak(utter);
    } catch {
      // Síntese de voz opcional indisponível
    }
  }

  function appendMessage(role, content, metaText, citations = [], extraClass = "") {
    const feed = $("chat-messages");
    const wrapper = document.createElement("div");
    wrapper.className = `msg msg-${role}${extraClass ? " " + extraClass : ""}`;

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
        "Fontes offline citadas (Mate Masie): " +
        citations.map((c) => `${c.title} #${c.chunk_index} (${c.match_mode})`).join(" · ");
      wrapper.appendChild(citBox);
    }

    feed.appendChild(wrapper);
    feed.scrollTop = feed.scrollHeight;
  }

  function updateSidebarAdinkra(tabKey) {
    const info = TAB_ADINKRA[tabKey] || TAB_ADINKRA.chat;
    const useEl = $("sidebar-adinkra-use");
    if (useEl) useEl.setAttribute("href", info.href);
    const nameEl = $("sidebar-adinkra-name");
    if (nameEl) nameEl.textContent = info.name;
    const twiEl = $("sidebar-adinkra-twi");
    if (twiEl) twiEl.textContent = info.twi;
    const descEl = $("sidebar-adinkra-desc");
    if (descEl) descEl.textContent = info.desc;
  }

  function syncAgentTiles(agentId) {
    const sel = $("agent-select");
    if (sel && sel.value !== agentId) sel.value = agentId;
    document.querySelectorAll(".agent-tile").forEach((tile) => {
      const active = tile.dataset.agent === agentId;
      tile.classList.toggle("active", active);
      tile.setAttribute("aria-checked", String(active));
    });
  }

  async function refreshStatus() {
    try {
      const data = await apiFetch("/api/health");
      const pill = $("ollama-pill");
      if (data.ollama && data.ollama.available) {
        pill.textContent = `Online · ${data.ollama.models.length}`;
        pill.className = "pill pill-ok";
      } else {
        pill.textContent = "Offline (RAG/PC)";
        pill.className = "pill pill-warn";
      }

      const pcPill = $("pc-status-pill");
      if (pcPill) {
        if (data.pc_actions_enabled) {
          pcPill.textContent = "Ativo Local";
          pcPill.className = "pill pill-ok";
        } else {
          pcPill.textContent = "Bloq. Remoto";
          pcPill.className = "pill pill-warn";
        }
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
    } catch {
      $("ollama-pill").textContent = "Erro de conexão";
      $("ollama-pill").className = "pill pill-err";
    }
  }

  async function refreshPCHistory() {
    try {
      const data = await apiFetch("/api/pc/history?limit=15");
      const list = $("pc-history-list");
      if (!list) return;
      clearEl(list);
      if (!data.actions || !data.actions.length) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "Nenhum comando executado no PC ainda. Teste um atalho acima ou clique em Falar.";
        list.appendChild(empty);
        return;
      }
      data.actions.forEach((act) => {
        const item = document.createElement("div");
        item.className = "doc-item";

        const info = document.createElement("div");
        const title = document.createElement("strong");
        const actionName = (act.details && act.details.action) ? act.details.action : act.event_type;
        title.textContent = `[${actionName}] ${act.target}`;
        const meta = document.createElement("div");
        meta.className = "muted small";
        meta.textContent = `${act.created_at}`;
        info.appendChild(title);
        info.appendChild(meta);

        const badge = document.createElement("span");
        badge.className = act.status === "ok" ? "pill pill-ok" : "pill pill-err";
        badge.textContent = act.status === "ok" ? "Executado" : "Bloqueado";

        item.appendChild(info);
        item.appendChild(badge);
        list.appendChild(item);
      });
    } catch {
      // Aguardando token remoto
    }
  }

  async function executePCCommand(commandText, feedbackElId = "pc-feedback") {
    const feedback = $(feedbackElId);
    if (feedback) feedback.textContent = `Executando com guardrails Eban: "${commandText}"...`;
    try {
      const res = await apiFetch("/api/pc/execute", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ command: commandText, dry_run: false }),
      });
      if (feedback) feedback.textContent = res.message;
      speakPortuguese(res.message);
      refreshPCHistory();
      refreshStatus();
      if (res.action === "create_note") {
        refreshDocuments();
      }
      return res;
    } catch (err) {
      if (feedback) feedback.textContent = `Bloqueado / Erro: ${err.message}`;
      refreshPCHistory();
      return null;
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
        delBtn.type = "button";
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
    } catch {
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
        btn.type = "button";
        btn.textContent = "Abrir";
        btn.addEventListener("click", async () => {
          const full = await apiFetch(`/api/appsec/runs/${run.id}`);
          renderAuditResult(full);
        });

        item.appendChild(info);
        item.appendChild(btn);
        list.appendChild(item);
      });
    } catch {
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

  // Reconhecimento de Voz PT-BR (Web Speech API nativa do Chrome/Edge)
  function startVoiceCapture({ buttonEl, labelEl, statusEl, inputEl, onFinal }) {
    const SpeechAPI = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechAPI) {
      if (statusEl) {
        statusEl.textContent =
          "Reconhecimento de voz não disponível neste navegador. Use Chrome ou Edge no Windows, ou digite o comando normalmente.";
      }
      return;
    }

    if (activeRecognition) {
      activeRecognition.stop();
      activeRecognition = null;
      return;
    }

    const recognition = new SpeechAPI();
    recognition.lang = "pt-BR";
    recognition.interimResults = true;
    recognition.maxAlternatives = 1;
    activeRecognition = recognition;

    const resetBtn = () => {
      buttonEl.classList.remove("listening");
      if (labelEl) labelEl.textContent = "Falar";
      activeRecognition = null;
    };

    buttonEl.classList.add("listening");
    if (labelEl) labelEl.textContent = "Ouvindo...";
    if (statusEl) statusEl.textContent = "Mate Masie ouvindo (PT-BR)... fale seu comando ou pergunta.";

    let finalTranscript = "";
    recognition.onresult = (event) => {
      let interim = "";
      for (let i = event.resultIndex; i < event.results.length; i += 1) {
        const chunk = event.results[i][0].transcript;
        if (event.results[i].isFinal) {
          finalTranscript += chunk;
        } else {
          interim += chunk;
        }
      }
      inputEl.value = (finalTranscript || interim).trim();
    };

    recognition.onerror = (event) => {
      if (statusEl) statusEl.textContent = `Microfone: ${event.error}. Verifique a permissão de áudio no navegador.`;
      resetBtn();
    };

    recognition.onend = () => {
      const captured = (finalTranscript || inputEl.value || "").trim();
      resetBtn();
      if (captured) {
        if (statusEl) statusEl.textContent = `Captado por voz: "${captured}"`;
        onFinal(captured);
      } else if (statusEl) {
        statusEl.textContent = "Nenhuma fala detectada. Tente novamente ou digite.";
      }
    };

    recognition.start();
  }

  // Navegação por abas
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tabKey = btn.dataset.tab;
      document.querySelectorAll(".nav-btn").forEach((b) => {
        b.classList.remove("active");
        b.removeAttribute("aria-current");
      });
      document.querySelectorAll(".tab-view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-current", "page");
      $(`tab-${tabKey}`).classList.add("active");
      updateSidebarAdinkra(tabKey);
      if (tabKey === "pc") refreshPCHistory();
    });
  });

  // Seletor visual de agentes sincronizado com #agent-select
  document.querySelectorAll(".agent-tile").forEach((tile) => {
    tile.addEventListener("click", () => syncAgentTiles(tile.dataset.agent));
  });
  $("agent-select").addEventListener("change", (e) => syncAgentTiles(e.target.value));

  // Modal Léxico Adinkra
  const lexModal = $("lexicon-modal");
  const openLex = () => { lexModal.hidden = false; };
  const closeLex = () => { lexModal.hidden = true; };
  $("open-lexicon-btn").addEventListener("click", openLex);
  $("close-lexicon-btn").addEventListener("click", closeLex);
  lexModal.addEventListener("click", (e) => { if (e.target === lexModal) closeLex(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !lexModal.hidden) closeLex(); });

  // Acessibilidade (Alto Contraste e Reduzir Animação)
  function applyA11yPrefs() {
    const highContrast = localStorage.getItem("aegis_contrast") === "high";
    const reducedMotion = localStorage.getItem("aegis_motion") === "reduced";
    document.documentElement.setAttribute("data-contrast", highContrast ? "high" : "normal");
    document.documentElement.setAttribute("data-motion", reducedMotion ? "reduced" : "normal");
    $("toggle-contrast-btn").setAttribute("aria-pressed", String(highContrast));
    $("toggle-motion-btn").setAttribute("aria-pressed", String(reducedMotion));
  }
  $("toggle-contrast-btn").addEventListener("click", () => {
    const next = localStorage.getItem("aegis_contrast") === "high" ? "normal" : "high";
    localStorage.setItem("aegis_contrast", next);
    applyA11yPrefs();
  });
  $("toggle-motion-btn").addEventListener("click", () => {
    const next = localStorage.getItem("aegis_motion") === "reduced" ? "normal" : "reduced";
    localStorage.setItem("aegis_motion", next);
    applyA11yPrefs();
  });
  applyA11yPrefs();

  // Token Remoto
  $("save-token-btn").addEventListener("click", () => {
    authToken = $("token-input").value.trim();
    localStorage.setItem("aegis_access_token", authToken);
    refreshStatus();
    refreshDocuments();
    refreshAuditHistory();
    refreshPCHistory();
  });

  // Nova Sessão
  $("new-chat-btn").addEventListener("click", () => {
    conversationId = null;
    clearEl($("chat-messages"));
    appendMessage(
      "assistant",
      "Nova sessão iniciada. Fale ou digite um comando no PC (ex.: 'abrir google', 'abrir pasta downloads', 'abrir você', 'anotar: ...') ou envie uma pergunta ao seu agente local.",
      "Aegis Local AI · Mate Masie"
    );
  });

  // Envio no Chat (com dispatch opcional para Operador PC)
  async function submitChatText(rawText) {
    const text = (rawText || "").trim();
    if (!text) return;

    const agentId = $("agent-select").value;
    const useRag = $("use-rag-toggle").checked;
    const allowPc = $("use-pc-toggle") ? $("use-pc-toggle").checked : true;
    appendMessage("user", text, `Você → ${agentId.toUpperCase()}`);
    $("chat-input").value = "";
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
          allow_pc_dispatch: allowPc,
        }),
      });
      if (resp.conversation_id && resp.conversation_id !== "pc-operator") {
        conversationId = resp.conversation_id;
      }
      const isPc = resp.provider === "operador-pc-eban";
      const meta = isPc
        ? `OPERADOR PC · GUARDRAILS EBAN (${resp.model})`
        : `${agentId.toUpperCase()} · ${resp.provider} (${resp.model})`;
      appendMessage("assistant", resp.reply, meta, resp.citations || [], isPc ? "msg-pc" : "");
      speakPortuguese(resp.reply);
      refreshStatus();
      if (isPc) {
        refreshPCHistory();
        if (resp.pc_action && resp.pc_action.action === "create_note") {
          refreshDocuments();
        }
      }
    } catch (err) {
      appendMessage("assistant", `Erro: ${err.message}`, "Sistema");
    } finally {
      $("send-btn").disabled = false;
    }
  }

  $("chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await submitChatText($("chat-input").value);
  });

  // Enter envia no chat (Shift+Enter quebra linha)
  $("chat-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      $("chat-form").requestSubmit();
    }
  });

  // Microfone no Chat
  $("chat-mic-btn").addEventListener("click", () => {
    startVoiceCapture({
      buttonEl: $("chat-mic-btn"),
      labelEl: $("chat-mic-label"),
      statusEl: $("voice-status"),
      inputEl: $("chat-input"),
      onFinal: (spoken) => submitChatText(spoken),
    });
  });

  // Aba Operador PC: formulário, microfone, atalhos e nota rápida Mate Masie
  $("pc-command-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const cmd = $("pc-command-input").value.trim();
    if (!cmd) return;
    await executePCCommand(cmd, "pc-feedback");
  });

  $("pc-mic-btn").addEventListener("click", () => {
    startVoiceCapture({
      buttonEl: $("pc-mic-btn"),
      labelEl: $("pc-mic-label"),
      statusEl: $("pc-feedback"),
      inputEl: $("pc-command-input"),
      onFinal: (spoken) => executePCCommand(spoken, "pc-feedback"),
    });
  });

  document.querySelectorAll(".shortcut-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cmd = btn.dataset.pcCmd;
      $("pc-command-input").value = cmd;
      executePCCommand(cmd, "pc-feedback");
    });
  });

  $("quick-note-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const noteText = $("quick-note-input").value.trim();
    if (!noteText) return;
    const res = await executePCCommand(`anotar: ${noteText}`, "quick-note-feedback");
    if (res) $("quick-note-input").value = "";
  });

  // Aba RAG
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

  // Aba AppSec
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

  // Inicialização
  appendMessage(
    "assistant",
    "Mate Masie — “O que ouço, eu guardo”. Bem-vindo ao Aegis Local AI (Soberania Obscura).\n\nVocê pode falar no microfone ou digitar comandos para o PC ('abrir google', 'abrir pasta downloads', 'abrir você', 'pesquisar no google ...', 'anotar: ...') ou conversar com seus 3 agentes offline.",
    "Aegis Local AI · Adinkrahene · Offline First"
  );
  syncAgentTiles($("agent-select").value);
  refreshStatus();
  refreshDocuments();
  refreshAuditHistory();
  refreshPCHistory();
})();
