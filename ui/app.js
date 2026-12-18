{
  const T = window.__TAURI__;
  const invoke = T.core.invoke;
  const listen = T.event.listen;
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  let state = null;
  let report = null;

  const STATUS = {
    found: ['ok', 'Работает'],
    partial: ['part', 'Частично'],
    not_needed: ['ok', 'Не заблокирован'],
    failed: ['bad', 'Не нашлось'],
    unreachable: ['bad', 'Блокировка по IP'],
    searching: ['part', 'Подбирается'],
  };

  // ---------- вкладки ----------
  document.querySelectorAll('.tabs button').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelectorAll('.tabs button').forEach((x) => x.setAttribute('aria-selected', String(x === b)));
      document.querySelectorAll('.tab').forEach((t) => { t.hidden = t.id !== 'tab-' + b.dataset.tab; });
      if (b.dataset.tab === 'log') refreshLog();
      if (b.dataset.tab === 'strategies') loadReport();
    });
  });

  // ---------- сообщения ----------
  function showError(msg) {
    $('alert-text').textContent = String(msg);
    $('alert-foreign').hidden = !/другая программа обхода/.test(String(msg));
    $('alert').hidden = false;
  }
  function showInfo(msg) {
    $('info-text').textContent = String(msg);
    $('info').hidden = false;
  }
  $('alert-close').addEventListener('click', () => { $('alert').hidden = true; });
  $('info-close').addEventListener('click', () => { $('info').hidden = true; });
  $('alert-foreign').addEventListener('click', async () => {
    try {
      const n = await invoke('stop_foreign');
      $('alert-text').textContent = n ? `Остановлено процессов: ${n}. Попробуйте ещё раз.` : 'Чужих процессов не найдено.';
      $('alert-foreign').hidden = true;
    } catch (e) { showError(e); }
  });
  const call = async (cmd, args) => {
    try { return await invoke(cmd, args); } catch (e) { showError(e); throw e; }
  };

  // ---------- состояние ----------
  function render(s) {
    state = s;
    const on = s.running;
    $('power').setAttribute('aria-pressed', String(on));
    $('power-label').textContent = on ? 'Выключить' : 'Включить';
    $('status').textContent = s.detecting ? 'Идёт подбор…' : on ? 'Обход включён' : 'Обход выключен';
    $('status').classList.toggle('on', on);
    const active = s.groups.filter((g) => g.strategy).map((g) => g.title);
    $('status-line').textContent = active.length
      ? 'Обход для: ' + active.join(', ')
      : s.has_report ? 'Обход сейчас не нужен ни одному сервису или не нашёлся' : 'Стратегии ещё не подобраны — нажмите «Подобрать автоматически»';
    $('detect').disabled = s.detecting;
    $('power').disabled = s.detecting;
    $('cancel').hidden = !s.detecting;
    $('version').textContent = s.version;
    if (s.setup_error) showError(s.setup_error);
    renderGroups(s);
    renderTg(s.tg);
    renderDns(s);
    if (!settingsDirty) fillSettings(s.settings);
  }

  function badge(status, score, max) {
    const [cls, text] = STATUS[status] || ['', 'Не проверялось'];
    const b = el('span', 'dot ' + cls, status === 'partial' && max ? `${text} ${score}/${max}` : text);
    return b;
  }

  function renderGroups(s) {
    $('groups').replaceChildren(...s.groups.map((g) => {
      const c = el('div', 'gcard');
      const head = el('div', 'ghead');
      head.append(el('b', '', g.title), badge(g.status, g.score, g.max_score));
      const line = el('p', 'muted small', g.strategy ? g.strategy : g.status === 'unreachable' ? 'Нужен VPN ShmelPK' : g.status === 'not_needed' ? 'Обход не требуется' : '—');
      c.append(head, line);
      return c;
    }));
  }

  function renderTg(tg) {
    $('tg-switch').checked = tg.running;
    $('tg-state').textContent = tg.running ? `Прокси работает (127.0.0.1:${tg.port})` : 'Прокси выключен';
  }

  function renderDns(s) {
    const spoofed = report && report.dns ? report.dns.find((d) => d.suspicious) : null;
    $('dns-card').hidden = !(s.dns_spoofed && !s.dns_secure);
    if (spoofed) $('dns-host').textContent = spoofed.host;
    $('dns-state').textContent = s.dns_secure
      ? 'Сейчас включён DNS Cloudflare 1.1.1.1 (включила программа).'
      : 'DNS не менялся программой. Включайте, если провайдер подменяет адреса сайтов.';
    $('dns-toggle').textContent = s.dns_secure ? 'Вернуть DNS как было' : 'Включить защищённый DNS';
  }

  // ---------- подбор ----------
  let liveDone = true;
  function liveRow(g) {
    const tr = el('tr');
    tr.append(el('td', '', titleOf(g.group)));
    const st = el('td');
    if (g.status === 'searching') st.textContent = g.stage + ` (${g.tried})`;
    else st.append(badge(g.status, g.best_score, g.max_score));
    const cur = el('td');
    if (g.current) {
      const o = g.current;
      const d = el('span', 'dot ' + (o.error ? 'bad' : o.score === o.max_score ? 'ok' : o.score ? 'part' : 'bad'), o.error ? 'ошибка' : `${o.score}/${o.max_score}`);
      d.title = (o.results || []).map((r) => `${r.target}: ${r.ok ? 'ок, ' + r.ms + ' мс' : r.error}`).join('\n') || o.error || '';
      cur.append(d, el('span', 'muted small', ' ' + o.strategy.name));
    }
    const best = el('td', 'small', g.best_name ? `${g.best_name} — ${g.best_score}/${g.max_score}` : '');
    tr.append(st, cur, best);
    return tr;
  }
  const titleOf = (id) => ({ youtube: 'YouTube', discord: 'Discord', telegram: 'Telegram', other: 'Сайты' })[id] || id;

  listen('autodetect', ({ payload: p }) => {
    $('progress-card').hidden = false;
    liveDone = false;
    switch (p.phase) {
      case 'dns':
        $('live').replaceChildren();
        $('bar-fill').style.width = '2%';
        $('progress-title').textContent = 'Проверка DNS…';
        $('progress-count').textContent = '';
        break;
      case 'baseline':
        $('progress-title').textContent = 'Диагностика без обхода готова, ищу стратегии…';
        $('live').replaceChildren(...p.groups.map((g) => liveRow({
          group: g.group, status: g.status, stage: 'ожидание', tried: 0, best_score: g.best_score, max_score: g.max_score,
        })));
        renderDiag({ groups: p.groups, dns: [] });
        break;
      case 'step': {
        const pct = Math.min(99, Math.round((p.elapsed / p.budget) * 100));
        $('bar-fill').style.width = Math.max(3, pct) + '%';
        const searching = p.groups.filter((g) => g.status === 'searching').length;
        $('progress-title').textContent = searching ? `Подбор стратегий: ищу для ${searching} из ${p.groups.length}` : 'Завершаю…';
        $('progress-count').textContent = `${fmtTime(p.elapsed)} · запуск ${p.run}`;
        $('live').replaceChildren(...p.groups.map(liveRow));
        break;
      }
      case 'done':
        liveDone = true;
        $('bar-fill').style.width = '100%';
        $('progress-title').textContent = summary(p.report);
        $('progress-count').textContent = fmtTime(p.report.seconds);
        report = p.report;
        renderDiag(p.report);
        break;
    }
  });
  const fmtTime = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

  function summary(rep) {
    if (rep.no_network) return 'Нет интернета: ни один адрес не нашёлся';
    if (rep.cancelled) return 'Подбор отменён — оставлены прежние настройки';
    const gs = rep.groups || [];
    const bad = gs.filter((g) => ['partial', 'failed', 'unreachable'].includes(g.status)).map((g) => titleOf(g.group));
    if (!bad.length) return 'Готово: всё открывается' + (rep.timed_out ? ' (лимит времени)' : '');
    return 'Готово. Не полностью: ' + bad.join(', ') + (rep.timed_out ? ' (кончилось время подбора)' : '');
  }

  function renderDiag(rep) {
    const gs = (rep.groups || []).filter((g) => g.diagnosis && g.diagnosis.length);
    $('diag').hidden = !gs.length;
    $('diag-body').replaceChildren(...gs.map((g) => {
      const box = el('div', 'diag-group');
      box.append(el('b', '', titleOf(g.group)));
      const ul = el('ul');
      g.diagnosis.forEach((d) => ul.append(el('li', '', d)));
      box.append(ul);
      return box;
    }));
  }

  // ---------- стратегии ----------
  async function loadReport() {
    report = await invoke('get_report');
    const box = $('strategy-groups');
    if (!report) {
      box.replaceChildren(el('p', 'card muted', 'Подбор ещё не запускался.'));
      return;
    }
    renderDiag(report);
    box.replaceChildren(...report.groups.map((g) => {
      const card = el('div', 'card');
      const head = el('div', 'progress-head');
      head.append(el('h3', '', titleOf(g.group)), badge(g.status, g.best_score, g.max_score));
      card.append(head);
      const cur = state && state.groups.find((x) => x.id === g.group);
      const tried = (g.tried || []).filter((o) => !o.error).sort((a, b) =>
        (b.min_score / (b.max_score || 1)) - (a.min_score / (a.max_score || 1)) || (b.runs - a.runs) || (a.avg_ms - b.avg_ms)).slice(0, 15);
      if (!tried.length) {
        card.append(el('p', 'muted', g.status === 'not_needed' ? 'Без обхода всё открывается.' : g.status === 'unreachable' ? 'Сервера недоступны по IP — нужен VPN.' : 'Нет проверенных стратегий.'));
        return card;
      }
      const ul = el('ul', 'slist');
      tried.forEach((o) => {
        const li = el('li');
        const isCur = cur && cur.strategy_id === o.strategy.id;
        if (isCur) li.classList.add('current');
        const name = el('div', '', o.strategy.name);
        name.append(el('div', 'score', `${o.min_score}/${o.max_score}` + (o.runs > 1 ? ` · проверок: ${o.runs}` : '') + (o.avg_ms ? ` · ${o.avg_ms} мс` : '')));
        name.title = o.strategy.desync.join(' ');
        const b = el('button', 'btn small ghost', isCur ? 'Выбрана' : 'Выбрать');
        b.disabled = isCur || (state && state.detecting);
        b.addEventListener('click', () => call('select_strategy', { group: g.group, id: o.strategy.id }).then(load).then(loadReport).catch(() => {}));
        li.append(name, b);
        ul.append(li);
      });
      card.append(ul);
      return card;
    }));
  }

  listen('state', ({ payload }) => render(payload));
  listen('error', ({ payload }) => showError(payload));
  listen('heal', ({ payload }) => showInfo(payload));

  // ---------- кнопки ----------
  $('power').addEventListener('click', () => call(state && state.running ? 'disable' : 'enable').catch(() => {}));
  $('detect').addEventListener('click', () => {
    $('alert').hidden = true;
    $('live').replaceChildren();
    $('bar-fill').style.width = '0';
    call('autodetect').then(load).catch(() => {});
  });
  $('cancel').addEventListener('click', () => invoke('cancel_autodetect'));

  $('tg-switch').addEventListener('change', (e) => call('tg_set', { enabled: e.target.checked }).catch(() => load()));
  $('tg-connect').addEventListener('click', () => call('tg_connect').then(() => showInfo('Telegram Desktop должен предложить подключить прокси — нажмите «Подключить». Если окно не появилось, скопируйте ссылку и отправьте её себе в «Избранное», затем нажмите на неё.')).catch(() => {}));
  $('tg-copy').addEventListener('click', () => {
    if (!state) return;
    navigator.clipboard.writeText(state.tg.link).then(() => showInfo('Ссылка скопирована.')).catch(() => showError(state.tg.link));
  });

  async function dns(enable) {
    $('dns-on').disabled = true;
    $('dns-toggle').disabled = true;
    try { showInfo(await invoke('dns_secure', { enable })); } catch (e) { showError(e); }
    $('dns-on').disabled = false;
    $('dns-toggle').disabled = false;
  }
  $('dns-on').addEventListener('click', () => dns(true));
  $('dns-toggle').addEventListener('click', () => dns(!(state && state.dns_secure)));

  // ---------- настройки ----------
  let settingsDirty = false;
  ['s-autostart', 's-heal', 's-quic', 's-voice', 's-domains'].forEach((id) => $(id).addEventListener('input', () => { settingsDirty = true; }));
  function fillSettings(s) {
    $('s-autostart').checked = s.autostart;
    $('s-heal').checked = s.self_heal;
    $('s-quic').checked = s.quic;
    $('s-voice').checked = s.discord_voice;
    $('s-domains').value = (s.custom_domains || []).join('\n');
  }
  $('settings').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('saved').textContent = 'Сохраняю…';
    try {
      const rejected = await invoke('save_settings', {
        autostart: $('s-autostart').checked,
        quic: $('s-quic').checked,
        discordVoice: $('s-voice').checked,
        selfHeal: $('s-heal').checked,
        customDomains: $('s-domains').value,
      });
      settingsDirty = false;
      $('saved').textContent = rejected.length ? 'Сохранено. Пропущены строки: ' + rejected.join(', ') : 'Сохранено';
      load();
    } catch (err) { $('saved').textContent = ''; showError(err); }
  });

  // ---------- журнал ----------
  async function refreshLog() {
    const lines = await invoke('get_log');
    $('log').textContent = lines.length ? lines.join('\n') : 'Пока пусто.';
    $('log').scrollTop = $('log').scrollHeight;
  }
  $('log-copy').addEventListener('click', () => navigator.clipboard.writeText($('log').textContent).catch(() => {}));
  setInterval(() => { if (!$('tab-log').hidden) refreshLog(); }, 2000);

  async function load() { render(await invoke('get_state')); }
  (async () => {
    try { report = await invoke('get_report'); } catch (_) { report = null; }
    if (report) renderDiag(report);
    await load();
  })();
}
