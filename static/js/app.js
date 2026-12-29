(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => {
    const d = document.createElement('div');
    d.textContent = String(s ?? '');
    return d.innerHTML;
  };

  let token = localStorage.getItem('cipherlab_token') || '';
  let authMode = 'login';
  let currentUser = null;
  let selectedAlgo = 'AES-GCM';
  let lastCryptoPayload = null;
  let lastPlaintext = '';

  const toastEl = $('toast');
  let toastTimer = null;
  function showToast(msg, type = 'ok') {
    toastEl.textContent = msg;
    toastEl.className = `toast show ${type}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toastEl.className = 'toast'; }, 2800);
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (!(options.body instanceof FormData) && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(path, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Error HTTP ${res.status}`);
    return data;
  }

  // Tema
  const savedTheme = localStorage.getItem('cipherlab_theme') || 'dark';
  document.documentElement.setAttribute('data-theme', savedTheme);
  $('themeBtn').textContent = savedTheme === 'dark' ? 'Modo claro' : 'Modo oscuro';
  $('themeBtn').addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('cipherlab_theme', next);
    $('themeBtn').textContent = next === 'dark' ? 'Modo claro' : 'Modo oscuro';
  });

  // Ver/ocultar contraseña
  $('togglePwBtn').addEventListener('click', () => {
    const inp = $('authPassword');
    const showing = inp.type === 'text';
    inp.type = showing ? 'password' : 'text';
    $('togglePwBtn').textContent = showing ? 'Ver' : 'Ocultar';
  });

  // Auth mode tabs
  document.querySelectorAll('[data-auth-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      authMode = btn.dataset.authMode;
      document.querySelectorAll('[data-auth-mode]').forEach((b) => b.classList.toggle('active', b === btn));
      $('nameField').hidden = authMode !== 'register';
      $('totpLoginField').hidden = true;
      $('authSubmitBtn').textContent = authMode === 'login' ? 'Entrar' : 'Registrarme';
      $('authAlert').hidden = true;
    });
  });

  function updateMfaUi(enabled) {
    $('mfaPill').textContent = enabled ? 'MFA activo ✓' : 'MFA inactivo';
    $('mfaPill').className = `status-pill ${enabled ? 'ok' : ''}`;
    $('mfaStatusBadge').textContent = enabled ? 'Activo' : 'Inactivo';
    $('mfaStatusBadge').className = `badge ${enabled ? 'ok' : 'warn'}`;
    $('mfaSetupArea').hidden = enabled;
    $('mfaDisableArea').hidden = !enabled;
  }

  function enterApp(user) {
    currentUser = user;
    $('authScreen').hidden = true;
    $('appScreen').hidden = false;
    $('userSubtitle').textContent = `${user.name} · ${user.email}`;
    updateMfaUi(Boolean(user.totp_enabled));
    loadHistory();
  }

  function exitApp() {
    token = '';
    currentUser = null;
    localStorage.removeItem('cipherlab_token');
    $('appScreen').hidden = true;
    $('authScreen').hidden = false;
    $('totpLoginField').hidden = true;
    $('authTotp').value = '';
  }

  $('authForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('authAlert').hidden = true;
    const email = $('authEmail').value.trim();
    const password = $('authPassword').value;
    try {
      if (authMode === 'register') {
        const res = await api('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ name: $('authName').value.trim(), email, password }),
        });
        token = res.token;
        localStorage.setItem('cipherlab_token', token);
        enterApp(res.user);
      } else {
        const res = await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password, totp_code: $('authTotp').value.trim() }),
        });
        if (res.mfa_required) {
          $('totpLoginField').hidden = false;
          $('authTotp').focus();
          showToast('Ingresa tu código TOTP de 6 dígitos', 'ok');
          return;
        }
        token = res.token;
        localStorage.setItem('cipherlab_token', token);
        enterApp(res.user);
      }
    } catch (err) {
      $('authAlert').textContent = err.message;
      $('authAlert').hidden = false;
    }
  });

  $('fillDemoBtn').addEventListener('click', () => {
    authMode = 'login';
    document.querySelectorAll('[data-auth-mode]').forEach((b) => b.classList.toggle('active', b.dataset.authMode === 'login'));
    $('nameField').hidden = true;
    $('authEmail').value = 'andersson@cipherlab.demo';
    $('authPassword').value = 'Cipher123!';
    $('authAlert').hidden = true;
  });

  $('logoutBtn').addEventListener('click', exitApp);

  // Navegación
  document.querySelectorAll('[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-view]').forEach((b) => b.classList.toggle('active', b === btn));
      const view = btn.dataset.view;
      ['lab', 'benchmark', 'mfa', 'history'].forEach((v) => {
        $(`view-${v}`).hidden = v !== view;
      });
      if (view === 'history') loadHistory();
    });
  });

  // 1. Laboratorio Cripto
  document.querySelectorAll('.algo-card').forEach((card) => {
    card.addEventListener('click', () => {
      selectedAlgo = card.dataset.algo;
      document.querySelectorAll('.algo-card').forEach((c) => c.classList.toggle('active', c === card));
      $('runEncryptBtn').textContent = selectedAlgo === 'ECC' ? 'Firmar con ECC P-256' : `Cifrar con ${selectedAlgo}`;
      $('encryptOutput').hidden = true;
      lastCryptoPayload = null;
    });
  });

  $('runEncryptBtn').addEventListener('click', async () => {
    const text = $('plainInput').value;
    if (!text.trim()) {
      showToast('Escribe un texto primero', 'err');
      return;
    }
    try {
      const res = await api('/api/crypto/encrypt', {
        method: 'POST',
        body: JSON.stringify({ algorithm: selectedAlgo, text }),
      });
      lastCryptoPayload = res.result;
      lastPlaintext = text;
      $('encMeta').textContent = `${res.algorithm} (${res.mode}) · ${res.duration_ms} ms`;
      $('encJson').textContent = JSON.stringify(res.result, null, 2);
      $('encryptOutput').hidden = false;
      $('verifyBox').className = 'verify-empty';
      $('verifyBox').innerHTML = 'Resultado listo. Pulsa <strong>"Probar descifrado / verificación"</strong> o <strong>"Simular alteración"</strong>.';
      showToast('Operación ejecutada', 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  async function runVerification(tamper) {
    if (!lastCryptoPayload) return;
    const box = $('verifyBox');
    try {
      if (lastCryptoPayload.algorithm === 'ECC') {
        const res = await api('/api/crypto/verify', {
          method: 'POST',
          body: JSON.stringify({
            message: tamper ? `${lastPlaintext} [ALTERADO]` : lastPlaintext,
            signature: lastCryptoPayload.signature,
            public_key: lastCryptoPayload.public_key,
          }),
        });
        box.className = res.valid ? 'verify-ok' : 'verify-fail';
        box.innerHTML = `<strong>${res.valid ? '✓ Firma auténtica' : '✗ Firma inválida (manipulación detectada)'}</strong><span class="tiny">${esc(res.message)}</span>`;
      } else {
        const body = { ...lastCryptoPayload };
        if (tamper) {
          if (body.tag) {
            body.tag = body.tag.slice(0, -2) + (body.tag.endsWith('AA') ? 'BB' : 'AA');
          } else if (body.ciphertext) {
            body.ciphertext = body.ciphertext.slice(0, -4) + 'XXXX';
          }
        }
        const res = await api('/api/crypto/decrypt', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        box.className = 'verify-ok';
        box.innerHTML = `<strong>✓ Descifrado exitoso (${esc(res.duration_ms)} ms)</strong><span class="tiny">Texto recuperado:</span><code>${esc(res.plaintext)}</code>`;
      }
    } catch (err) {
      box.className = 'verify-fail';
      box.innerHTML = `<strong>✗ Rechazado por verificación criptográfica</strong><span class="tiny">${esc(err.message)}</span>`;
    }
  }

  $('testValidBtn').addEventListener('click', () => runVerification(false));
  $('testTamperBtn').addEventListener('click', () => runVerification(true));

  // 2. Benchmark CSV
  function renderBenchmark(data) {
    $('benchResult').hidden = false;
    $('benchWinner').textContent = data.winner;
    $('benchFile').textContent = data.filename;
    $('benchRows').textContent = data.rows;
    $('benchSize').textContent = `${data.data_size_kb} KB`;

    const entries = Object.entries(data.timings_ms);
    const maxT = Math.max(...entries.map(([, v]) => v), 0.001);
    $('benchBars').innerHTML = entries
      .map(([algo, ms]) => {
        const pct = Math.max(4, (ms / maxT) * 100);
        const kb = data.throughput_kbps?.[algo] ?? 0;
        return `
          <div class="bench-row">
            <strong>${esc(algo)}</strong>
            <div class="bench-track"><div class="bench-fill" style="width:${pct}%"></div></div>
            <span class="tiny right">${ms.toFixed(4)} ms · ${kb} KB/s</span>
          </div>`;
      })
      .join('');

    if (data.chart) {
      $('benchChartImg').src = `${data.chart}?t=${Date.now()}`;
      $('benchChartCard').hidden = false;
    } else {
      $('benchChartCard').hidden = true;
    }
  }

  document.querySelectorAll('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        showToast('Ejecutando benchmark...', 'ok');
        const res = await api('/api/crypto/benchmark', {
          method: 'POST',
          body: JSON.stringify({ preset: btn.dataset.preset }),
        });
        renderBenchmark(res);
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
  });

  $('csvFileInput').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    try {
      showToast('Procesando CSV...', 'ok');
      const res = await api('/api/crypto/benchmark', { method: 'POST', body: fd });
      renderBenchmark(res);
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      e.target.value = '';
    }
  });

  // 3. MFA / TOTP
  $('setupMfaBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/auth/totp/setup', { method: 'POST' });
      $('mfaQrImg').src = res.qr;
      $('mfaSecretText').textContent = res.secret;
      $('mfaQrBox').hidden = false;
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  $('verifyMfaForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/totp/verify', {
        method: 'POST',
        body: JSON.stringify({ code: $('mfaVerifyCode').value.trim() }),
      });
      $('mfaQrBox').hidden = true;
      $('mfaVerifyCode').value = '';
      updateMfaUi(true);
      showToast('MFA/TOTP activado correctamente', 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  $('disableMfaForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify({ password: $('mfaDisablePass').value }),
      });
      $('mfaDisablePass').value = '';
      updateMfaUi(false);
      showToast('MFA desactivado', 'ok');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  // 4. Historial y Auditoría
  async function loadHistory() {
    if (!token) return;
    try {
      const res = await api('/api/user/history');
      $('kpiOps').textContent = res.kpis.total_ops;
      $('kpiBench').textContent = res.kpis.benchmarks;
      $('kpiTopAlgo').textContent = res.kpis.top_algorithm;
      $('kpiLastLogin').textContent = res.kpis.last_login
        ? new Date(res.kpis.last_login).toLocaleString('es-PE')
        : '—';

      $('histBody').innerHTML = res.history.length
        ? res.history.map((h) => `
            <tr>
              <td><strong>${esc(h.algorithm)}</strong></td>
              <td>${esc(h.mode)}</td>
              <td>${esc(h.filename || 'Texto')}</td>
              <td class="right">${Number(h.duration_ms || 0).toFixed(3)}</td>
              <td class="tiny muted">${esc(h.created_at ? new Date(h.created_at).toLocaleString('es-PE') : '')}</td>
            </tr>`).join('')
        : '<tr><td colspan="5" class="muted center">Aún no hay operaciones registradas.</td></tr>';

      $('loginBody').innerHTML = res.logins.length
        ? res.logins.map((l) => `
            <tr>
              <td>${esc(l.provider)}</td>
              <td>${esc(l.ip || 'local')}</td>
              <td class="tiny muted">${esc(l.logged_at ? new Date(l.logged_at).toLocaleString('es-PE') : '')}</td>
            </tr>`).join('')
        : '<tr><td colspan="3" class="muted center">Sin registros.</td></tr>';
    } catch {
      // ignore
    }
  }
  $('refreshHistBtn').addEventListener('click', loadHistory);

  // Arranque
  (async () => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('token')) {
      token = params.get('token');
      localStorage.setItem('cipherlab_token', token);
      window.history.replaceState({}, '', '/');
    }

    try {
      const h = await api('/api/health');
      if (h.demo_accounts) {
        $('demoBox').hidden = false;
        $('storageBadge').textContent = h.storage === 'mongo' ? 'MongoDB Docker' : 'Memoria local';
      }
      if (h.oauth) {
        if (!h.oauth.google) $('googleBtn').classList.add('disabled');
        if (!h.oauth.facebook) $('fbBtn').classList.add('disabled');
        if (!h.oauth.google && !h.oauth.facebook) {
          $('oauthHint').textContent = 'OAuth2 (Google / Facebook) opcional: configura tus claves en .env.';
        }
      }
    } catch {
      // ignore
    }

    if (token) {
      try {
        const me = await api('/api/auth/me');
        enterApp(me.user);
      } catch {
        exitApp();
      }
    }
  })();
})();
