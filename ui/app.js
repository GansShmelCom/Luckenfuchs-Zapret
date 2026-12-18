{
  const T = window.__TAURI__;
  const invoke = T.core.invoke;
  const listen = T.event.listen;
  const $ = (id) => document.getElementById(id);
  let state = null;
  let foreignHint = false;

  // ---------- вкладки ----------
  document.querySelectorAll('.tabs button').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelectorAll('.tabs button').forEach((x) => x.setAttribute('aria-selected', String(x === b)));
      document.querySelectorAll('.tab').forEach((t) => { t.hidden = t.id !== 'tab-' + b.dataset.tab; });
      if (b.dataset.tab === 'log') refreshLog();
    });
  });

  // ---------- ошибки ----------
  function showError(msg) {
    $('alert-text').textContent = String(msg);
    foreignHint = /другая программа обхода/.test(String(msg));
    $('alert-foreign').hidden = !foreignHint;
    $('alert').hidden = false;
  }
  $('alert-close').addEventListener('click', () => { $('alert').hidden = true; });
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
    $('strategy-line').textContent = s.strategy ? 'Стратегия: ' + s.strategy.name : 'Стратегия ещё не выбрана — нажмите «Подобрать автоматически»';
    $('detect').disabled = s.detecting;
    $('power').disabled = s.detecting;
    $('cancel').hidden = !s.detecting;
    $('version').textContent = s.version;
    $('catalog-date').textContent = s.catalog_updated || '—';
    if (s.setup_error) showError(s.setup_error);
    renderStrategies(s);
    if (!settingsDirty) fillSettings(s.settings);
    const rep = s.settings.last_report;
    if (rep && !s.detecting && $('results').children.length === 0) renderReport(rep);
  }

  function renderStrategies(s) {
    const tried = new Map(((s.settings.last_report || {}).tried || []).map((o) => [o.id, o]));
    const ul = $('strategy-list');
    ul.replaceChildren(...s.strategies.map((st) => {
      const li = document.createElement('li');
      if (s.strategy && s.strategy.id === st.id) li.classList.add('current');
      const name = document.createElement('div');
      name.textContent = st.name;
      const sc = document.createElement('div');
      sc.className = 'score';
      const o = tried.get(st.id);
      sc.textContent = o ? (o.error ? 'ошибка запуска' : `проверено: ${o.score} из ${o.max_score}`) : '';
      name.appendChild(sc);
      const b = document.createElement('button');
      b.className = 'btn small ghost';
      b.textContent = s.strategy && s.strategy.id === st.id ? 'Выбрана' : 'Выбрать';
      b.disabled = s.detecting || (s.strategy && s.strategy.id === st.id);
      b.addEventListener('click', () => call('select_strategy', { id: st.id }).then(load).catch(() => {}));
      li.append(name, b);
      return li;
    }));
  }

  // ---------- результаты ----------
  const GROUPS = ['youtube', 'discord', 'other'];
  function cell(outcome, group) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    const rs = (outcome.results || []).filter((r) => r.group === group);
    if (outcome.error) { span.className = 'dot bad'; span.textContent = '—'; }
    else if (!rs.length) { span.textContent = ''; }
    else {
      const ok = rs.filter((r) => r.ok).length;
      span.className = 'dot ' + (ok === rs.length ? 'ok' : ok ? 'part' : 'bad');
      span.textContent = ok === rs.length ? 'да' : ok ? `${ok}/${rs.length}` : 'нет';
      span.title = rs.map((r) => `${r.target}: ${r.ok ? 'ок, ' + r.ms + ' мс' : r.error}`).join('\n');
    }
    td.appendChild(span);
    return td;
  }
  function addRow(outcome, best) {
    const tr = document.createElement('tr');
    tr.dataset.id = outcome.id;
    if (best) tr.className = 'best';
    const n = document.createElement('td');
    n.textContent = outcome.name;
    if (outcome.error) n.title = outcome.error;
    const t = document.createElement('td');
    t.textContent = outcome.error ? 'не запустилась' : outcome.avg_ms ? outcome.avg_ms + ' мс' : '';
    tr.append(n, ...GROUPS.map((g) => cell(outcome, g)), t);
    $('results').appendChild(tr);
  }
  function markBest(id) {
    $('results').querySelectorAll('tr').forEach((tr) => tr.classList.toggle('best', tr.dataset.id === id));
  }
  function renderDns(checks) {
    const bad = (checks || []).find((c) => c.suspicious);
    $('dns-warning').hidden = !bad;
    if (bad) $('dns-host').textContent = bad.host;
  }
  function renderReport(rep) {
    $('progress-card').hidden = false;
    $('results').replaceChildren();
    renderDns(rep.dns);
    if (rep.baseline) addRow(rep.baseline);
    (rep.tried || []).forEach((o) => addRow(o));
    markBest(rep.best);
    $('bar-fill').style.width = '100%';
    $('progress-title').textContent = summary(rep);
    $('progress-count').textContent = '';
  }
  function summary(rep) {
    if (rep.no_network) return 'Нет интернета: ни один адрес не нашёлся';
    if (rep.not_needed) return 'Обход не нужен: всё открывается напрямую';
    if (rep.cancelled) return 'Подбор отменён';
    if (!rep.best) return 'Ни одна стратегия не помогла — нужен VPN';
    const o = (rep.tried || []).find((x) => x.id === rep.best);
    return o && o.score === o.max_score ? 'Найдена рабочая стратегия: ' + o.name : 'Лучший вариант (частично): ' + (o ? o.name : rep.best);
  }

  listen('autodetect', ({ payload: p }) => {
    $('progress-card').hidden = false;
    switch (p.phase) {
      case 'dns':
        $('results').replaceChildren();
        $('progress-title').textContent = 'Проверка DNS…';
        renderDns(p.checks);
        break;
      case 'baseline':
        $('progress-title').textContent = 'Проверка без обхода…';
        addRow(p.outcome);
        break;
      case 'strategy':
        $('progress-title').textContent = 'Перебор стратегий';
        $('progress-count').textContent = `${p.index + 1} из ${p.total}`;
        $('bar-fill').style.width = Math.round(((p.index + 1) / p.total) * 100) + '%';
        addRow(p.outcome);
        break;
      case 'verifying':
        $('progress-title').textContent = 'Повторная проверка лучшей стратегии…';
        break;
      case 'done':
        $('bar-fill').style.width = '100%';
        $('progress-title').textContent = summary(p.report);
        $('progress-count').textContent = '';
        markBest(p.report.best);
        break;
    }
  });
  listen('state', ({ payload }) => render(payload));
  listen('error', ({ payload }) => showError(payload));

  // ---------- кнопки ----------
  $('power').addEventListener('click', () => call(state && state.running ? 'disable' : 'enable').catch(() => {}));
  $('detect').addEventListener('click', () => {
    $('alert').hidden = true;
    $('results').replaceChildren();
    $('bar-fill').style.width = '0';
    call('autodetect').then(load).catch(() => {});
  });
  $('cancel').addEventListener('click', () => invoke('cancel_autodetect'));

  // ---------- настройки ----------
  let settingsDirty = false;
  ['s-autostart', 's-quic', 's-voice', 's-domains'].forEach((id) => $(id).addEventListener('input', () => { settingsDirty = true; }));
  function fillSettings(s) {
    $('s-autostart').checked = s.autostart;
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
  load();
}
