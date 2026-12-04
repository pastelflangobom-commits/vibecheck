/* ============================================================
   VibeCheck — Frontend (rodada 2)
   Autenticação real por sessão (cookie HttpOnly), histórico e
   membros persistidos no backend (banco persistente). Nada de mock: toda
   tela sem suporte real no backend foi implementada de ponta a
   ponta, nunca simulada.
   ============================================================ */

const API_BASE = window.VIBECHECK_API_BASE || '';

const $authRoot = document.getElementById('authRoot');
const $appShell = document.getElementById('appShell');
const $content = document.getElementById('content');
const $toast = document.getElementById('toast');
const $topbarTitle = document.getElementById('topbarTitle');
const $sidebar = document.getElementById('sidebar');
const $sidebarBackdrop = document.getElementById('sidebarBackdrop');
const $userCard = document.getElementById('userCard');
const $topbarAvatar = document.getElementById('topbarAvatar');
const $notifBadge = document.getElementById('notifBadge');
const $cmdk = document.getElementById('commandPalette');
const $modalRoot = document.getElementById('modalRoot');

let currentUser = null;

/* ---------------- Utilidades ---------------- */

function escapeHtml(str) {
  if (str === undefined || str === null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg, isError = false) {
  $toast.textContent = msg;
  $toast.classList.toggle('danger', isError);
  $toast.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => $toast.classList.add('hidden'), 3800);
}

function formatDateTime(iso) {
  const d = new Date(iso);
  return d.toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function initials(name) {
  if (!name) return '?';
  const parts = name.trim().split(/\s+/);
  return ((parts[0]?.[0] || '') + (parts[1]?.[0] || '')).toUpperCase();
}

/** O backend devolve só um score numérico — a classificação (baixo/médio/alto)
 * é derivada aqui no front a partir desse número real. */
function classifyScore(score) {
  if (score >= 80) return { label: 'Risco baixo', badge: 'badge-success' };
  if (score >= 50) return { label: 'Risco médio', badge: 'badge-warning' };
  return { label: 'Risco alto', badge: 'badge-danger' };
}

function severityBadgeClass(gravidade) {
  const g = (gravidade || '').toUpperCase();
  if (g === 'CRITICA') return 'badge-danger';
  if (g === 'ALTA') return 'badge-warning';
  return 'badge-neutral';
}

function pkgBadgeClass(p) {
  // true = existe; false = inexistente (alucinado); null/undefined = não verificado ou fonte privada (neutro, nunca vermelho)
  const ex = p.existe_no_registro !== undefined ? p.existe_no_registro : p.existe_no_pypi;
  if (ex === true) return 'badge-success';
  if (ex === false) return 'badge-danger';
  return 'badge-neutral';
}

function roleBadgeClass(role) {
  if (role === 'Admin') return 'badge-danger';
  if (role === 'Gestor') return 'badge-warning';
  return 'badge-neutral';
}

/* ---------------- API ---------------- */

async function apiFetch(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  let body = null;
  try { body = await res.json(); } catch { /* corpo vazio ou HTML (relatório) */ }
  if (!res.ok) {
    const detail = (body && body.detail) || res.statusText || 'Erro na requisição.';
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return body;
}

const api = {
  me: () => apiFetch('/api/v1/auth/me'),
  solicitarAcesso: (dados) => apiFetch('/api/v1/auth/solicitar-acesso', { method: 'POST', body: JSON.stringify(dados) }),
  login: (dados) => apiFetch('/api/v1/auth/login', { method: 'POST', body: JSON.stringify(dados) }),
  logout: () => apiFetch('/api/v1/auth/logout', { method: 'POST' }),
  esqueciSenha: (dados) => apiFetch('/api/v1/auth/esqueci-senha', { method: 'POST', body: JSON.stringify(dados) }),
  redefinirSenha: (dados) => apiFetch('/api/v1/auth/redefinir-senha', { method: 'POST', body: JSON.stringify(dados) }),

  scan: (repoUrl) => apiFetch('/api/v1/scan', { method: 'POST', body: JSON.stringify({ repo_url: repoUrl }) }),
  explain: (item) => apiFetch('/api/v1/explain', { method: 'POST', body: JSON.stringify(item) }),
  reportHtml: async (scanResult) => {
    const res = await fetch(`${API_BASE}/api/v1/report`, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(scanResult),
    });
    if (!res.ok) throw new Error('Não foi possível gerar o relatório.');
    return res.text();
  },

  history: () => apiFetch('/api/v1/history'),
  historyItem: (id) => apiFetch(`/api/v1/history/${id}`),
  deleteHistoryItem: (id) => apiFetch(`/api/v1/history/${id}`, { method: 'DELETE' }),

  members: () => apiFetch('/api/v1/members'),
  inviteMember: (dados) => apiFetch('/api/v1/members', { method: 'POST', body: JSON.stringify(dados) }),
  updateMember: (id, dados) => apiFetch(`/api/v1/members/${id}`, { method: 'PATCH', body: JSON.stringify(dados) }),
  removeMember: (id) => apiFetch(`/api/v1/members/${id}`, { method: 'DELETE' }),
};

/* ================================================================
   AUTENTICAÇÃO — telas e fluxo
   ================================================================ */

function authShellHtml({ eyebrow, title, copy, body }) {
  return `
    <div class="auth-card">
      <div class="auth-visual">
        <div class="auth-visual-brand"><span class="brand-mark"><span class="logo-dark" aria-hidden="true"></span><span class="logo-light" aria-hidden="true"></span></span> VibeCheck</div>
        <div>
          <p class="auth-visual-eyebrow">${escapeHtml(eyebrow)}</p>
          <h2 class="auth-visual-title">${title}</h2>
          <p class="auth-visual-copy">${copy}</p>
        </div>
        <div style="font-size:12px;opacity:.75">Auditoria de segurança para código gerado por IA</div>
      </div>
      <div class="auth-form-col">${body}</div>
    </div>
  `;
}

function passwordFieldHtml(id, label) {
  return `
    <div class="auth-field">
      <label class="input-label" for="${id}">${label}</label>
      <div class="password-field">
        <input id="${id}" class="input" type="password" placeholder="Digite sua senha" autocomplete="current-password">
        <button type="button" class="password-toggle" data-toggle-for="${id}" aria-label="Mostrar senha">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
        </button>
      </div>
    </div>
  `;
}

function wirePasswordToggles(root) {
  root.querySelectorAll('[data-toggle-for]').forEach(btn => {
    btn.addEventListener('click', () => {
      const input = document.getElementById(btn.dataset.toggleFor);
      input.type = input.type === 'password' ? 'text' : 'password';
    });
  });
}

function renderLogin() {
  $authRoot.innerHTML = authShellHtml({
    eyebrow: 'Segurança para avançar',
    title: 'Mais confiança para cada linha de código.',
    copy: 'Encontre vulnerabilidades, acompanhe riscos e fortaleça seus projetos em um só lugar.',
    body: `
      <p class="auth-eyebrow">Bem-vindo de volta</p>
      <h1 class="auth-title">Acesse sua conta</h1>
      <p class="auth-subtitle">Entre para continuar analisando seus repositórios.</p>
      <div id="authMsg"></div>
      <form id="loginForm" novalidate>
        <div class="auth-field">
          <label class="input-label" for="loginEmail">E-mail</label>
          <input id="loginEmail" class="input" type="email" placeholder="nome@empresa.com" autocomplete="email" required>
        </div>
        ${passwordFieldHtml('loginSenha', 'Senha')}
        <div class="auth-row">
          <label class="auth-check"><input type="checkbox" id="loginLembrar" checked> Lembrar de mim</label>
          <a href="#/esqueci-senha" class="auth-link">Esqueci minha senha</a>
        </div>
        <button type="submit" class="btn btn-primary" style="width:100%" id="btnLoginSubmit">Entrar no VibeCheck</button>
      </form>
      <p class="auth-footer">Ainda não tem uma conta? <a href="#/solicitar-acesso" class="auth-link">Solicite acesso</a></p>
    `,
  });
  wirePasswordToggles($authRoot);

  document.getElementById('loginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = document.getElementById('btnLoginSubmit');
    const email = document.getElementById('loginEmail').value.trim();
    const senha = document.getElementById('loginSenha').value;
    const lembrar = document.getElementById('loginLembrar').checked;
    setAuthMsg(null);
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Entrando…`;
    try {
      const { usuario } = await api.login({ email, senha, lembrar_de_mim: lembrar });
      currentUser = usuario;
      showToast(`Bem-vindo(a), ${usuario.nome.split(' ')[0]}.`);
      enterApp();
    } catch (err) {
      setAuthMsg(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Entrar no VibeCheck';
    }
  });
}

function setAuthMsg(msg, isError = false, isSuccess = false) {
  const $msg = document.getElementById('authMsg');
  if (!$msg) return;
  if (!msg) { $msg.innerHTML = ''; return; }
  $msg.innerHTML = `<div class="${isError ? 'auth-error' : 'auth-success'}">${escapeHtml(msg)}</div>`;
}

function renderSolicitarAcesso() {
  $authRoot.innerHTML = authShellHtml({
    eyebrow: 'Comece agora',
    title: 'Peça acesso ao workspace da sua equipe.',
    copy: 'Um administrador precisa aprovar sua entrada antes que você possa analisar repositórios.',
    body: `
      <p class="auth-eyebrow">Novo por aqui</p>
      <h1 class="auth-title">Solicitar acesso</h1>
      <p class="auth-subtitle">Se você for a primeira pessoa a se cadastrar, sua conta vira administradora automaticamente.</p>
      <div id="authMsg"></div>
      <form id="requestForm" novalidate>
        <div class="auth-field">
          <label class="input-label" for="reqNome">Nome</label>
          <input id="reqNome" class="input" type="text" placeholder="Seu nome completo" required>
        </div>
        <div class="auth-field">
          <label class="input-label" for="reqEmail">E-mail</label>
          <input id="reqEmail" class="input" type="email" placeholder="nome@empresa.com" required>
        </div>
        ${passwordFieldHtml('reqSenha', 'Senha (mínimo 8 caracteres)')}
        <button type="submit" class="btn btn-primary" style="width:100%" id="btnReqSubmit">Solicitar acesso</button>
      </form>
      <p class="auth-footer">Já tem conta? <a href="#/login" class="auth-link">Entrar</a></p>
    `,
  });
  wirePasswordToggles($authRoot);

  document.getElementById('requestForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = document.getElementById('btnReqSubmit');
    const nome = document.getElementById('reqNome').value.trim();
    const email = document.getElementById('reqEmail').value.trim();
    const senha = document.getElementById('reqSenha').value;
    setAuthMsg(null);
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Enviando…`;
    try {
      const { mensagem, status } = await api.solicitarAcesso({ nome, email, senha });
      if (status === 'Ativo') {
        setAuthMsg(`${mensagem} Você já pode entrar.`, false, true);
      } else {
        setAuthMsg(mensagem, false, true);
      }
      document.getElementById('requestForm').reset();
    } catch (err) {
      setAuthMsg(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Solicitar acesso';
    }
  });
}

function renderEsqueciSenha() {
  $authRoot.innerHTML = authShellHtml({
    eyebrow: 'Recuperação de senha',
    title: 'Vamos te ajudar a voltar.',
    copy: 'Gere um link de redefinição de senha para a sua conta.',
    body: `
      <p class="auth-eyebrow">Redefinir acesso</p>
      <h1 class="auth-title">Esqueci minha senha</h1>
      <p class="auth-subtitle">Este projeto ainda não tem envio de e-mail configurado — o link de redefinição aparece aqui mesmo, para uso local/dev.</p>
      <div id="authMsg"></div>
      <form id="forgotForm" novalidate>
        <div class="auth-field">
          <label class="input-label" for="forgotEmail">E-mail</label>
          <input id="forgotEmail" class="input" type="email" placeholder="nome@empresa.com" required>
        </div>
        <button type="submit" class="btn btn-primary" style="width:100%" id="btnForgotSubmit">Gerar link de redefinição</button>
      </form>
      <p class="auth-footer"><a href="#/login" class="auth-link">Voltar para o login</a></p>
    `,
  });

  document.getElementById('forgotForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = document.getElementById('btnForgotSubmit');
    const email = document.getElementById('forgotEmail').value.trim();
    setAuthMsg(null);
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Gerando…`;
    try {
      const data = await api.esqueciSenha({ email });
      if (data.reset_token) {
        const link = `${location.origin}${location.pathname}#/definir-senha?token=${data.reset_token}`;
        document.getElementById('authMsg').innerHTML = `
          <div class="auth-success">
            ${escapeHtml(data.mensagem)}<br>
            <a class="auth-link" href="${link}" style="word-break:break-all">${link}</a>
          </div>`;
      } else {
        setAuthMsg(data.mensagem, false, true);
      }
    } catch (err) {
      setAuthMsg(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Gerar link de redefinição';
    }
  });
}

function renderDefinirSenha(token) {
  $authRoot.innerHTML = authShellHtml({
    eyebrow: 'Quase lá',
    title: 'Defina uma nova senha.',
    copy: 'Escolha uma senha forte para proteger o acesso ao workspace.',
    body: `
      <p class="auth-eyebrow">Nova senha</p>
      <h1 class="auth-title">Definir senha</h1>
      <p class="auth-subtitle">Use este formulário para ativar um convite ou concluir a redefinição de senha.</p>
      <div id="authMsg"></div>
      ${token ? '' : '<div class="auth-error">Token não encontrado no link. Solicite um novo convite ou link de redefinição.</div>'}
      <form id="setPassForm" novalidate>
        ${passwordFieldHtml('newSenha', 'Nova senha (mínimo 8 caracteres)')}
        <button type="submit" class="btn btn-primary" style="width:100%" id="btnSetPassSubmit" ${token ? '' : 'disabled'}>Salvar senha</button>
      </form>
      <p class="auth-footer"><a href="#/login" class="auth-link">Voltar para o login</a></p>
    `,
  });
  wirePasswordToggles($authRoot);

  const form = document.getElementById('setPassForm');
  if (!token) return;

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = document.getElementById('btnSetPassSubmit');
    const nova_senha = document.getElementById('newSenha').value;
    setAuthMsg(null);
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Salvando…`;
    try {
      await api.redefinirSenha({ token, nova_senha });
      setAuthMsg('Senha definida com sucesso. Você já pode entrar.', false, true);
      setTimeout(() => { location.hash = '#/login'; }, 1200);
    } catch (err) {
      setAuthMsg(err.message, true);
      btn.disabled = false;
      btn.textContent = 'Salvar senha';
    }
  });
}

/* ---------------- Boot / troca entre auth e app ---------------- */

function showAuth() {
  $appShell.classList.add('hidden');
  $authRoot.classList.remove('hidden');
}

function enterApp() {
  $authRoot.classList.add('hidden');
  $appShell.classList.remove('hidden');
  populateUserChrome();
  refreshNotifications();
  const target = sessionStorage.getItem('vibecheck_redirect') || '#/dashboard';
  sessionStorage.removeItem('vibecheck_redirect');
  if (location.hash.startsWith('#/login') || location.hash.startsWith('#/solicitar-acesso') || !location.hash) {
    location.hash = target;
  }
  router();
}

function populateUserChrome() {
  if (!currentUser) return;
  const avatarHtml = `<span>${initials(currentUser.nome)}</span>`;
  $topbarAvatar.innerHTML = avatarHtml;
  $topbarAvatar.title = `${currentUser.nome} · ${currentUser.role}`;
  $userCard.innerHTML = `
    <div class="avatar avatar-md">${initials(currentUser.nome)}</div>
    <div style="min-width:0">
      <p class="user-card-name"><span>${escapeHtml(currentUser.nome)}</span></p>
      <p class="user-card-role"><span>${escapeHtml(currentUser.role)}</span></p>
    </div>
  `;
}

async function refreshNotifications() {
  if (!currentUser || !['Admin', 'Gestor'].includes(currentUser.role)) {
    $notifBadge.classList.add('hidden');
    return;
  }
  try {
    const { membros } = await api.members();
    const pendentes = membros.filter(m => m.status === 'Pendente').length;
    if (pendentes > 0) {
      $notifBadge.textContent = pendentes;
      $notifBadge.classList.remove('hidden');
    } else {
      $notifBadge.classList.add('hidden');
    }
  } catch { /* silencioso — não é crítico */ }
}

async function bootstrap() {
  try {
    const { usuario } = await api.me();
    currentUser = usuario;
    enterApp();
  } catch {
    currentUser = null;
    if (!location.hash || !['#/solicitar-acesso', '#/esqueci-senha'].includes(location.hash.split('?')[0]) && !location.hash.startsWith('#/definir-senha')) {
      location.hash = '#/login';
    }
    showAuth();
    routerAuthOnly();
  }
}

/* ================================================================
   ROUTER
   ================================================================ */

const appRoutes = {
  dashboard: { title: 'Dashboard', render: renderDashboard },
  analisar: { title: 'Analisar código', render: renderAnalisar },
  historico: { title: 'Histórico', render: renderHistorico },
  membros: { title: 'Membros', render: renderMembros },
};

const authRoutes = {
  login: renderLogin,
  'solicitar-acesso': renderSolicitarAcesso,
  'esqueci-senha': renderEsqueciSenha,
};

function parseHash() {
  const raw = (location.hash || '').replace('#/', '');
  const [path, query] = raw.split('?');
  const params = new URLSearchParams(query || '');
  return { path: path || 'login', params };
}

function routerAuthOnly() {
  const { path, params } = parseHash();
  if (path === 'definir-senha') {
    renderDefinirSenha(params.get('token'));
    return;
  }
  (authRoutes[path] || renderLogin)();
}

function router() {
  if (!currentUser) { routerAuthOnly(); return; }

  const { path } = parseHash();
  if (path === 'login' || authRoutes[path] || path === 'definir-senha') {
    location.hash = '#/dashboard';
    return;
  }
  const route = appRoutes[path] || appRoutes.dashboard;
  $topbarTitle.textContent = route.title;
  document.querySelectorAll('.nav-item[data-route]').forEach(el => {
    el.classList.toggle('active', el.dataset.route === (appRoutes[path] ? path : 'dashboard'));
  });
  route.render();
  closeMobileSidebar();
}

window.addEventListener('hashchange', () => {
  if (!currentUser) { routerAuthOnly(); return; }
  router();
});

/* ================================================================
   VIEW: Dashboard
   ================================================================ */

async function renderDashboard() {
  $content.innerHTML = `<div class="empty-state"><h3>Carregando…</h3></div>`;
  let analises = [];
  try {
    ({ analises } = await api.history());
  } catch (err) {
    $content.innerHTML = `<div class="card"><div class="empty-state"><h3>Não foi possível carregar o dashboard</h3><p>${escapeHtml(err.message)}</p></div></div>`;
    return;
  }

  const total = analises.length;
  const avgScore = total ? Math.round(analises.reduce((s, e) => s + e.metricas.pontuacao_seguranca, 0) / total) : null;
  const criticos = analises.filter(e => e.metricas.pontuacao_seguranca < 50).length;

  const counts = { baixo: 0, medio: 0, alto: 0 };
  analises.forEach(e => {
    const c = classifyScore(e.metricas.pontuacao_seguranca).label;
    if (c === 'Risco baixo') counts.baixo++; else if (c === 'Risco médio') counts.medio++; else counts.alto++;
  });
  const recent = analises.slice(0, 5);

  $content.innerHTML = `
    <div class="hero">
      <h2>Auditoria de segurança para código gerado com IA</h2>
      <p>Cole a URL de um repositório Git para verificar dependências alucinadas, segredos expostos e padrões de código inseguro.</p>
      <div style="margin-top:16px">
        <a href="#/analisar" class="btn btn-secondary btn-hero">Analisar um repositório →</a>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:20px">
      <div class="card card-hover stagger-item" style="animation-delay:0ms">
        <p class="eyebrow">Total de análises</p>
        <p class="stat-value">${total}</p>
        <p class="stat-caption">Em todo o workspace</p>
      </div>
      <div class="card card-hover stagger-item" style="animation-delay:60ms">
        <p class="eyebrow">Pontuação média</p>
        <p class="stat-value">${avgScore === null ? '—' : `${avgScore}/100`}</p>
        <p class="stat-caption">${total ? 'Entre os repositórios analisados' : 'Analise um repositório para começar'}</p>
      </div>
      <div class="card card-hover stagger-item" style="animation-delay:120ms">
        <p class="eyebrow">Repositórios críticos</p>
        <p class="stat-value" style="color:${criticos ? 'var(--color-danger)' : 'inherit'}">${criticos}</p>
        <p class="stat-caption">Score abaixo de 50/100</p>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:1.3fr 1fr;gap:16px" class="dash-grid">
      <div class="card">
        <p class="eyebrow">Análises recentes</p>
        ${recent.length ? `
          <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px">
            ${recent.map((e, i) => `
              <div class="stagger-item" style="animation-delay:${i * 40}ms;display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px;border:1px solid var(--color-border);border-radius:10px">
                <div style="min-width:0">
                  <p style="font-size:13.5px;font-weight:600;margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:260px">${escapeHtml(e.repositorio)}</p>
                  <p style="font-size:12px;color:var(--color-text-muted);margin:2px 0 0">${formatDateTime(e.criado_em)} · ${escapeHtml(e.analisado_por || '')}</p>
                </div>
                <span class="badge ${classifyScore(e.metricas.pontuacao_seguranca).badge}">${e.metricas.pontuacao_seguranca}/100</span>
              </div>
            `).join('')}
          </div>
        ` : `<div class="empty-state"><h3>Nenhuma análise ainda</h3><p>Quando alguém do workspace analisar um repositório, ele aparece aqui.</p></div>`}
      </div>

      <div class="card">
        <p class="eyebrow">Distribuição de risco</p>
        ${total ? renderRiskDonut(counts) : `<div class="empty-state" style="padding:24px 12px"><p>Sem dados suficientes ainda.</p></div>`}
      </div>
    </div>
  `;
}

function renderRiskDonut(counts) {
  const total = counts.baixo + counts.medio + counts.alto || 1;
  const segs = [
    { n: counts.baixo, color: 'var(--color-success)' },
    { n: counts.medio, color: 'var(--color-warning)' },
    { n: counts.alto, color: 'var(--color-danger)' },
  ];
  const circumference = 2 * Math.PI * 52;
  let offset = 0;
  const circles = segs.map(s => {
    const frac = s.n / total;
    const len = frac * circumference;
    const circle = `<circle cx="70" cy="70" r="52" fill="none" stroke="${s.color}" stroke-width="14" stroke-dasharray="${len} ${circumference - len}" stroke-dashoffset="${-offset}" stroke-linecap="butt" />`;
    offset += len;
    return circle;
  }).join('');

  return `
    <div style="display:flex;align-items:center;gap:20px;margin-top:8px">
      <svg width="140" height="140" viewBox="0 0 140 140" style="transform:rotate(-90deg);flex-shrink:0">
        <circle cx="70" cy="70" r="52" fill="none" stroke="var(--color-border)" stroke-width="14"/>
        ${circles}
      </svg>
      <div style="font-size:13px;display:flex;flex-direction:column;gap:8px">
        <div>● Baixo — ${counts.baixo}</div>
        <div>● Médio — ${counts.medio}</div>
        <div>● Alto — ${counts.alto}</div>
      </div>
    </div>
  `;
}

/* ================================================================
   VIEW: Analisar código
   ================================================================ */

let lastScanResult = null;

function renderAnalisar(preloadedResult) {
  $content.innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px" class="analisar-grid">
      <div class="card">
        <p class="eyebrow">Repositório</p>
        <label class="input-label" for="repoUrl">URL do repositório Git</label>
        <input id="repoUrl" class="input" type="text" placeholder="https://github.com/usuario/projeto.git" value="${preloadedResult ? escapeHtml(preloadedResult.repositorio) : ''}">
        <p class="stat-caption" style="margin-top:6px">A análise clona o repositório publicamente (somente leitura, profundidade 1) e verifica arquivos <code>.py</code> e <code>requirements.txt</code>.</p>
        <div style="display:flex;gap:10px;margin-top:16px">
          <button id="btnScan" class="btn btn-primary" type="button" style="margin-left:auto">Analisar repositório</button>
        </div>
      </div>
      <div class="card" id="resultCard">
        ${preloadedResult ? '' : `<div class="empty-state"><h3>Nenhum resultado ainda</h3><p>Informe a URL de um repositório e clique em "Analisar repositório".</p></div>`}
      </div>
    </div>
    <div class="card" id="findingsCard" style="margin-top:16px"></div>
  `;

  document.getElementById('btnScan').addEventListener('click', runScan);

  if (preloadedResult) {
    lastScanResult = preloadedResult;
    renderScanResult(preloadedResult);
  } else {
    document.getElementById('findingsCard').innerHTML = '';
  }
}

async function runScan() {
  const input = document.getElementById('repoUrl');
  const btn = document.getElementById('btnScan');
  const repoUrl = input.value.trim();
  if (!repoUrl) { showToast('Informe a URL de um repositório Git.', true); return; }

  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Analisando…`;
  document.getElementById('resultCard').innerHTML = `<div class="empty-state"><h3>Clonando e analisando…</h3><p>Isso pode levar alguns segundos dependendo do tamanho do repositório.</p></div>`;
  document.getElementById('findingsCard').innerHTML = '';

  try {
    const result = await api.scan(repoUrl);
    lastScanResult = result;
    renderScanResult(result);
    showToast('Análise concluída e salva no histórico do workspace.');
  } catch (err) {
    document.getElementById('resultCard').innerHTML = `
      <div class="empty-state">
        <h3>Não foi possível concluir a análise</h3>
        <p>${escapeHtml(err.message || 'Verifique se o backend está rodando em ' + API_BASE + ' e se a URL do repositório é válida e pública.')}</p>
      </div>`;
    showToast('Falha na análise. Veja os detalhes na tela.', true);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Analisar repositório';
  }
}

function renderScanResult(result) {
  const { metricas, achados_seguranca, pacotes_testados } = result;
  const score = metricas.pontuacao_seguranca;
  const cls = classifyScore(score);
  const circumference = 2 * Math.PI * 62;
  const scoreColor = score >= 80 ? 'var(--color-success)' : score >= 50 ? 'var(--color-warning)' : 'var(--color-danger)';

  document.getElementById('resultCard').innerHTML = `
    <p class="eyebrow">Resultado</p>
    <div class="score-ring">
      <svg width="150" height="150" viewBox="0 0 150 150">
        <circle cx="75" cy="75" r="62" fill="none" stroke="var(--color-border)" stroke-width="12"/>
        <circle cx="75" cy="75" r="62" fill="none" stroke="${scoreColor}" stroke-width="12" stroke-dasharray="0 ${circumference}" stroke-linecap="round"/>
      </svg>
      <div class="score-ring-value"><span class="score-ring-number">${score}</span><span class="score-ring-max">/ 100</span></div>
    </div>
    <div style="text-align:center;margin-top:10px"><span class="badge ${cls.badge}">${cls.label}</span></div>
    <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-top:16px;text-align:center">
      <div><p class="stat-value" style="font-size:18px">${metricas.vulnerabilidades}</p><p class="stat-caption">Vulnerabilidades</p></div>
      <div><p class="stat-value" style="font-size:18px">${metricas.segredos_expostos}</p><p class="stat-caption">Segredos</p></div>
      <div><p class="stat-value" style="font-size:18px">${metricas.pacotes_alucinados}</p><p class="stat-caption">Pacotes alucinados</p></div>
    </div>
    <button id="btnReport" class="btn btn-secondary" style="width:100%;margin-top:16px">Baixar relatório</button>
  `;
  document.getElementById('btnReport').addEventListener('click', downloadReport);

  // Anima o preenchimento do anel de score depois de montar no DOM.
  requestAnimationFrame(() => {
    const dash = (score / 100) * circumference;
    const ringFg = document.querySelector('#resultCard .score-ring circle:nth-child(2)');
    if (ringFg) ringFg.setAttribute('stroke-dasharray', `${dash} ${circumference - dash}`);
  });

  const $findingsCard = document.getElementById('findingsCard');
  $findingsCard.innerHTML = `
    <p class="eyebrow">Achados (${achados_seguranca.length})</p>
    ${achados_seguranca.length ? `
      <div style="margin-top:10px">
        ${achados_seguranca.map((item, i) => `
          <div class="finding stagger-item" style="animation-delay:${i * 30}ms">
            <div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start">
              <div style="min-width:0">
                <span class="badge ${severityBadgeClass(item.gravidade)}">${escapeHtml(item.gravidade)}</span>
                <strong style="margin-left:6px">${escapeHtml(item.tipo)}</strong>
                <p style="font-size:13px;color:var(--color-text-muted);margin:6px 0 4px">${escapeHtml(item.mensagem)}</p>
                <code style="font-size:12px;color:var(--color-primary)">${escapeHtml(item.arquivo)}:${item.linha}</code>
                ${item.confianca === 'media' ? '<span class="badge badge-neutral" style="margin-left:6px" title="Heurística de confiança média: revise manualmente">revisar</span>' : ''}
                ${item.evidencia ? `<pre style="font-size:12px;margin:6px 0 0;white-space:pre-wrap;color:var(--color-text-muted)">${escapeHtml(item.evidencia)}</pre>` : ''}
                ${item.correcao ? `<p style="font-size:12.5px;margin:6px 0 0;color:var(--color-success)">Como corrigir: ${escapeHtml(item.correcao)}</p>` : ''}
              </div>
              <button class="btn btn-secondary btn-sm" data-explain="${i}" style="flex-shrink:0">Corrigir com IA</button>
            </div>
            <div class="finding-explain hidden" id="explain-${i}"></div>
          </div>
        `).join('')}
      </div>
    ` : `<div class="empty-state" style="padding:24px 12px"><h3>Nenhum achado</h3><p>Nenhuma vulnerabilidade, segredo ou pacote alucinado foi encontrado.</p></div>`}
    ${pacotes_testados && pacotes_testados.length ? `
      <p class="eyebrow" style="margin-top:20px">Pacotes verificados no PyPI/npm (${pacotes_testados.length})</p>
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px">
        ${pacotes_testados.map(p => `<span class="badge ${pkgBadgeClass(p)}" title="${escapeHtml(p.status || '')}">${escapeHtml(p.nome)}</span>`).join('')}
      </div>` : ''}
  `;

  $findingsCard.querySelectorAll('[data-explain]').forEach(btn => {
    btn.addEventListener('click', () => explainFinding(Number(btn.dataset.explain), achados_seguranca[Number(btn.dataset.explain)]));
  });
}

async function explainFinding(index, item) {
  const $panel = document.getElementById(`explain-${index}`);
  $panel.classList.remove('hidden');
  $panel.textContent = 'Consultando IA…';
  try {
    const data = await api.explain({ tipo: item.tipo, mensagem: item.mensagem, arquivo: item.arquivo, linha: item.linha });
    $panel.textContent = data.resposta;
  } catch {
    $panel.textContent = 'Não foi possível obter uma explicação da IA agora. Verifique se o backend está no ar.';
  }
}

async function downloadReport() {
  if (!lastScanResult) return;
  try {
    const html = await api.reportHtml(lastScanResult);
    const win = window.open('', '_blank');
    if (!win) { showToast('Permita pop-ups para abrir o relatório.', true); return; }
    win.document.write(html);
    win.document.close();
  } catch {
    showToast('Não foi possível gerar o relatório.', true);
  }
}

/* ================================================================
   VIEW: Histórico
   ================================================================ */

async function renderHistorico() {
  $content.innerHTML = `<div class="card"><div class="empty-state"><h3>Carregando…</h3></div></div>`;
  let analises = [];
  try {
    ({ analises } = await api.history());
  } catch (err) {
    $content.innerHTML = `<div class="card"><div class="empty-state"><h3>Não foi possível carregar o histórico</h3><p>${escapeHtml(err.message)}</p></div></div>`;
    return;
  }

  const podeRemover = currentUser && ['Admin', 'Gestor'].includes(currentUser.role);

  $content.innerHTML = `
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:6px">
        <div>
          <p class="eyebrow" style="margin-bottom:2px">Histórico de análises</p>
          <p class="stat-caption">Compartilhado com todo o workspace VibeCheck.</p>
        </div>
        <input id="historySearch" class="input" style="max-width:220px" placeholder="Buscar por repositório…">
      </div>

      ${analises.length ? `
        <div style="overflow-x:auto">
        <table class="table" style="margin-top:10px;min-width:560px">
          <thead><tr><th>Repositório</th><th>Analisado por</th><th>Data</th><th>Resultado</th><th>Ações</th></tr></thead>
          <tbody id="historyBody">
            ${analises.map(e => historyRowHtml(e, podeRemover)).join('')}
          </tbody>
        </table>
        </div>
      ` : `<div class="empty-state"><h3>Nenhuma análise registrada</h3><p>Analise um repositório para ver o histórico aqui.</p></div>`}
    </div>
  `;

  if (!analises.length) return;

  document.getElementById('historySearch').addEventListener('input', (ev) => {
    const q = ev.target.value.trim().toLowerCase();
    const filtered = analises.filter(e => e.repositorio.toLowerCase().includes(q));
    document.getElementById('historyBody').innerHTML = filtered.map(e => historyRowHtml(e, podeRemover)).join('');
    wireHistoryRowActions(analises);
  });

  wireHistoryRowActions(analises);
}

function historyRowHtml(e, podeRemover) {
  const cls = classifyScore(e.metricas.pontuacao_seguranca);
  return `
    <tr>
      <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(e.repositorio)}</td>
      <td>${escapeHtml(e.analisado_por || '—')}</td>
      <td>${formatDateTime(e.criado_em)}</td>
      <td><span class="badge ${cls.badge}">${e.metricas.pontuacao_seguranca}/100 · ${cls.label}</span></td>
      <td>
        <button class="btn btn-secondary btn-sm" data-view="${e.id}">Ver</button>
        ${podeRemover ? `<button class="btn btn-ghost btn-sm" data-remove="${e.id}">Remover</button>` : ''}
      </td>
    </tr>
  `;
}

function wireHistoryRowActions(analises) {
  document.querySelectorAll('[data-view]').forEach(btn => {
    btn.addEventListener('click', () => {
      const entry = analises.find(e => String(e.id) === btn.dataset.view);
      if (!entry) return;
      location.hash = '#/analisar';
      setTimeout(() => renderAnalisar(entry), 0);
    });
  });
  document.querySelectorAll('[data-remove]').forEach(btn => {
    btn.addEventListener('click', async () => {
      try {
        await api.deleteHistoryItem(btn.dataset.remove);
        showToast('Análise removida.');
        renderHistorico();
      } catch (err) {
        showToast(err.message, true);
      }
    });
  });
}

/* ================================================================
   VIEW: Membros
   ================================================================ */

async function renderMembros() {
  $content.innerHTML = `<div class="card"><div class="empty-state"><h3>Carregando…</h3></div></div>`;
  let data;
  try {
    data = await api.members();
  } catch (err) {
    $content.innerHTML = `<div class="card"><div class="empty-state"><h3>Não foi possível carregar os membros</h3><p>${escapeHtml(err.message)}</p></div></div>`;
    return;
  }

  const podeGerenciar = currentUser && ['Admin', 'Gestor'].includes(currentUser.role);

  $content.innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:20px">
      <div class="card stagger-item"><p class="eyebrow">Membros no workspace</p><p class="stat-value">${data.total}</p></div>
      <div class="card stagger-item" style="animation-delay:60ms"><p class="eyebrow">Membros ativos</p><p class="stat-value">${data.ativos}</p></div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <p class="eyebrow" style="margin:0">Membros</p>
        ${podeGerenciar ? `<button id="btnInvite" class="btn btn-primary btn-sm">+ Convidar membro</button>` : ''}
      </div>
      <div style="overflow-x:auto">
      <table class="table" style="margin-top:10px;min-width:480px">
        <thead><tr><th>Membro</th><th>Cargo</th><th>Status</th>${podeGerenciar ? '<th>Ações</th>' : ''}</tr></thead>
        <tbody>
          ${data.membros.map(m => membroRowHtml(m, podeGerenciar)).join('')}
        </tbody>
      </table>
      </div>
    </div>
  `;

  if (podeGerenciar) {
    document.getElementById('btnInvite').addEventListener('click', openInviteModal);
    wireMemberRowActions();
  }
}

function membroRowHtml(m, podeGerenciar) {
  const isMe = currentUser && m.id === currentUser.id;
  return `
    <tr>
      <td>
        <div style="display:flex;align-items:center;gap:10px">
          <div class="avatar avatar-sm">${initials(m.nome)}</div>
          <div>
            <p style="margin:0;font-weight:600;font-size:13.5px">${escapeHtml(m.nome)}${isMe ? ' <span style="color:var(--color-text-faint);font-weight:400">(você)</span>' : ''}</p>
            <p style="margin:0;font-size:12px;color:var(--color-text-muted)">${escapeHtml(m.email)}</p>
          </div>
        </div>
      </td>
      <td>
        ${podeGerenciar && !isMe
          ? `<select class="input" style="width:auto;padding:5px 26px 5px 8px;font-size:12.5px" data-role-select="${m.id}">
              ${['Admin', 'Gestor', 'Membro'].map(r => `<option value="${r}" ${r === m.role ? 'selected' : ''}>${r}</option>`).join('')}
            </select>`
          : `<span class="badge ${roleBadgeClass(m.role)}">${m.role}</span>`}
      </td>
      <td>
        <span class="badge ${m.status === 'Ativo' ? 'badge-success' : 'badge-warning'}">${m.status === 'Ativo' ? '● Ativo' : '● Pendente'}</span>
      </td>
      ${podeGerenciar ? `
        <td>
          ${m.status === 'Pendente' ? `<button class="btn btn-secondary btn-sm" data-approve="${m.id}">Aprovar</button>` : ''}
          ${!isMe ? `<button class="btn btn-ghost btn-sm" data-remove-member="${m.id}">Remover</button>` : ''}
        </td>` : ''}
    </tr>
  `;
}

function wireMemberRowActions() {
  document.querySelectorAll('[data-role-select]').forEach(sel => {
    sel.addEventListener('change', async () => {
      try {
        await api.updateMember(sel.dataset.roleSelect, { role: sel.value });
        showToast('Papel atualizado.');
        renderMembros();
      } catch (err) { showToast(err.message, true); renderMembros(); }
    });
  });
  document.querySelectorAll('[data-approve]').forEach(btn => {
    btn.addEventListener('click', async () => {
      try {
        await api.updateMember(btn.dataset.approve, { status: 'Ativo' });
        showToast('Membro aprovado.');
        renderMembros();
        refreshNotifications();
      } catch (err) { showToast(err.message, true); }
    });
  });
  document.querySelectorAll('[data-remove-member]').forEach(btn => {
    btn.addEventListener('click', async () => {
      openConfirmModal('Remover membro?', 'Essa ação não pode ser desfeita.', async () => {
        try {
          await api.removeMember(btn.dataset.removeMember);
          showToast('Membro removido.');
          renderMembros();
        } catch (err) { showToast(err.message, true); }
      });
    });
  });
}

function openInviteModal() {
  $modalRoot.innerHTML = `
    <div class="modal-box">
      <p class="eyebrow" style="margin-bottom:4px">Convidar membro</p>
      <h2 style="margin:0 0 16px;font-size:18px;font-weight:700">Novo convite</h2>
      <div id="inviteMsg"></div>
      <form id="inviteForm">
        <div class="auth-field"><label class="input-label" for="inviteNome">Nome</label><input id="inviteNome" class="input" required></div>
        <div class="auth-field"><label class="input-label" for="inviteEmail">E-mail</label><input id="inviteEmail" class="input" type="email" required></div>
        <div class="auth-field">
          <label class="input-label" for="inviteRole">Papel</label>
          <select id="inviteRole" class="input">
            <option value="Membro" selected>Membro</option>
            <option value="Gestor">Gestor</option>
            <option value="Admin">Admin</option>
          </select>
        </div>
        <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:8px">
          <button type="button" class="btn btn-ghost" id="btnCancelInvite">Cancelar</button>
          <button type="submit" class="btn btn-primary" id="btnSubmitInvite">Enviar convite</button>
        </div>
      </form>
    </div>
  `;
  $modalRoot.classList.remove('hidden');
  document.getElementById('btnCancelInvite').addEventListener('click', closeModal);

  document.getElementById('inviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = document.getElementById('btnSubmitInvite');
    const nome = document.getElementById('inviteNome').value.trim();
    const email = document.getElementById('inviteEmail').value.trim();
    const role = document.getElementById('inviteRole').value;
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Enviando…`;
    try {
      const data = await api.inviteMember({ nome, email, role });
      const link = `${location.origin}${location.pathname}#/definir-senha?token=${data.invite_token}`;
      document.getElementById('inviteMsg').innerHTML = `
        <div class="auth-success">
          Convite criado. Não há e-mail configurado — envie este link manualmente para ${escapeHtml(nome)}:<br>
          <a href="${link}" class="auth-link" style="word-break:break-all">${link}</a>
        </div>`;
      document.getElementById('inviteForm').querySelector('button[type=submit]').textContent = 'Enviar convite';
      showToast('Convite criado.');
      renderMembros();
    } catch (err) {
      document.getElementById('inviteMsg').innerHTML = `<div class="auth-error">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = 'Enviar convite';
    }
  });
}

function openConfirmModal(title, msg, onConfirm) {
  $modalRoot.innerHTML = `
    <div class="modal-box">
      <h2 style="margin:0 0 8px;font-size:17px;font-weight:700">${escapeHtml(title)}</h2>
      <p style="font-size:13.5px;color:var(--color-text-muted);margin:0 0 18px">${escapeHtml(msg)}</p>
      <div style="display:flex;gap:10px;justify-content:flex-end">
        <button class="btn btn-ghost" id="btnCancelConfirm">Cancelar</button>
        <button class="btn btn-primary" id="btnDoConfirm" style="background:var(--color-danger)">Confirmar</button>
      </div>
    </div>
  `;
  $modalRoot.classList.remove('hidden');
  document.getElementById('btnCancelConfirm').addEventListener('click', closeModal);
  document.getElementById('btnDoConfirm').addEventListener('click', () => { closeModal(); onConfirm(); });
}

function closeModal() {
  $modalRoot.classList.add('hidden');
  $modalRoot.innerHTML = '';
}

/* ================================================================
   Command palette (⌘K)
   ================================================================ */

const paletteActions = [
  { label: 'Ir para Dashboard', hash: '#/dashboard' },
  { label: 'Analisar código', hash: '#/analisar' },
  { label: 'Ver histórico', hash: '#/historico' },
  { label: 'Ver membros', hash: '#/membros' },
];

function openPalette() {
  if (!currentUser) return;
  $cmdk.innerHTML = `
    <div class="cmdk-box">
      <input class="cmdk-input" id="cmdkInput" placeholder="Buscar páginas ou repositórios analisados…" autofocus>
      <div class="cmdk-results" id="cmdkResults"></div>
    </div>
  `;
  $cmdk.classList.remove('hidden');
  const $input = document.getElementById('cmdkInput');
  $input.focus();
  renderPaletteResults('');
  $input.addEventListener('input', () => renderPaletteResults($input.value));
}

async function renderPaletteResults(query) {
  const q = query.trim().toLowerCase();
  const $results = document.getElementById('cmdkResults');
  const navMatches = paletteActions.filter(a => a.label.toLowerCase().includes(q));

  let historyMatches = [];
  if (q.length >= 2) {
    try {
      const { analises } = await api.history();
      historyMatches = analises.filter(e => e.repositorio.toLowerCase().includes(q)).slice(0, 6);
    } catch { /* ignore */ }
  }

  if (!navMatches.length && !historyMatches.length) {
    $results.innerHTML = `<div class="cmdk-empty">Nada encontrado.</div>`;
    return;
  }

  $results.innerHTML = `
    ${navMatches.map(a => `<div class="cmdk-item" data-hash="${a.hash}">📄 ${escapeHtml(a.label)}</div>`).join('')}
    ${historyMatches.map(e => `<div class="cmdk-item" data-view-id="${e.id}">🔎 ${escapeHtml(e.repositorio)} <span style="margin-left:auto;color:var(--color-text-faint);font-size:11px">${e.metricas.pontuacao_seguranca}/100</span></div>`).join('')}
  `;

  $results.querySelectorAll('[data-hash]').forEach(el => el.addEventListener('click', () => { location.hash = el.dataset.hash; closePalette(); }));
  $results.querySelectorAll('[data-view-id]').forEach(el => el.addEventListener('click', async () => {
    closePalette();
    try {
      const entry = await api.historyItem(el.dataset.viewId);
      location.hash = '#/analisar';
      setTimeout(() => renderAnalisar(entry), 0);
    } catch (err) { showToast(err.message, true); }
  }));
}

function closePalette() {
  $cmdk.classList.add('hidden');
  $cmdk.innerHTML = '';
}

document.addEventListener('keydown', (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
    ev.preventDefault();
    $cmdk.classList.contains('hidden') ? openPalette() : closePalette();
  }
  if (ev.key === 'Escape') {
    if (!$cmdk.classList.contains('hidden')) closePalette();
    if (!$modalRoot.classList.contains('hidden')) closeModal();
  }
});

/* ================================================================
   Sidebar / topbar interactions
   ================================================================ */

function closeMobileSidebar() {
  $sidebar.classList.remove('mobile-open');
  $sidebarBackdrop.classList.remove('visible');
}

document.getElementById('btnCollapse').addEventListener('click', () => {
  $sidebar.classList.toggle('collapsed');
});
document.getElementById('btnMenuMobile').addEventListener('click', () => {
  $sidebar.classList.add('mobile-open');
  $sidebarBackdrop.classList.add('visible');
});
$sidebarBackdrop.addEventListener('click', closeMobileSidebar);

document.getElementById('btnSearch').addEventListener('click', openPalette);
document.getElementById('btnNotifications').addEventListener('click', () => { location.hash = '#/membros'; });

document.getElementById('linkHelp').addEventListener('click', (ev) => {
  ev.preventDefault();
  showToast('Documentação do projeto: veja o README do repositório.');
});

document.getElementById('btnLogout').addEventListener('click', async () => {
  try { await api.logout(); } catch { /* mesmo se falhar, encerra localmente */ }
  currentUser = null;
  showToast('Sessão encerrada.');
  location.hash = '#/login';
  showAuth();
  routerAuthOnly();
});

/* ---------------- Tema claro / escuro ---------------- */

const THEME_KEY = 'vibecheck_theme';

function currentTheme() {
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}

function applyTheme(theme, { persist = true, animate = false } = {}) {
  const root = document.documentElement;
  if (animate) {
    root.classList.add('theme-anim');
    clearTimeout(applyTheme._t);
    applyTheme._t = setTimeout(() => root.classList.remove('theme-anim'), 350);
  }
  root.setAttribute('data-theme', theme);
  root.classList.toggle('dark', theme === 'dark');
  root.style.colorScheme = theme;
  if (persist) {
    try { localStorage.setItem(THEME_KEY, theme); } catch { /* armazenamento indisponível: segue sem persistir */ }
  }
  const label = theme === 'dark' ? 'Mudar para o modo claro' : 'Mudar para o modo escuro';
  document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
    btn.title = label;
    btn.setAttribute('aria-label', label);
  });
}

document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
  btn.addEventListener('click', () => applyTheme(currentTheme() === 'dark' ? 'light' : 'dark', { animate: true }));
});
applyTheme(currentTheme(), { persist: false });

/* ---------------- Init ---------------- */

$cmdk.addEventListener('click', (ev) => { if (ev.target === $cmdk) closePalette(); });
$modalRoot.addEventListener('click', (ev) => { if (ev.target === $modalRoot) closeModal(); });

bootstrap();
