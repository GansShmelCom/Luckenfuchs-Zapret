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
  const HEALTH = {
    found: ['ok', 'Открывается'],
    partial: ['part', 'Открывается частично'],
    not_needed: ['ok', 'Не заблокирован'],
    failed: ['bad', 'Пока не открывается'],
    unreachable: ['bad', 'Закрыт по IP'],
  };
  const ADVICE = {
    partial: 'Если мешает, подберите стратегию заново.',
    not_needed: 'Обход не нужен.',
    failed: 'Подходящей стратегии не нашлось. Поможет VPN ShmelPK.',
    unreachable: 'Обход здесь бессилен. Поможет VPN ShmelPK.',
  };

  function render(s) {
    state = s;
    const on = s.running;
    const ready = s.groups.some((g) => g.strategy);
    const power = $('power');
    power.setAttribute('aria-pressed', String(on));
    power.classList.toggle('busy', s.detecting);
    power.classList.toggle('go', !on && !s.detecting);
    power.disabled = s.detecting;
    $('power-label').textContent = s.detecting ? 'Подбираю' : on ? 'Выключить' : ready ? 'Включить' : 'Начать';
    $('status').textContent = s.detecting ? 'Ищу, что откроет сайты' : on ? 'Обход включён' : 'Обход выключен';
    $('status').classList.toggle('on', on);
    $('status-line').textContent = s.detecting
      ? 'Сайты могут открываться с перебоями. Окно можно закрыть, подбор продолжится.'
      : on ? 'Если какой-то сайт перестал открываться, подберите стратегию заново.'
        : ready ? 'Нажмите «Включить», всё уже подобрано.'
          : s.has_report ? 'В прошлый раз включать было нечего. Если сайты не открываются, попробуйте ещё раз.'
            : 'Нажмите «Начать». Программа сама выяснит, как блокирует провайдер, и подберёт обход. Это займёт до 10 минут.';
    $('detect').hidden = s.detecting || !ready;
    $('cancel').hidden = !s.detecting;
    $('progress').hidden = !s.detecting;
    $('version').textContent = s.version;
    $('catalog').textContent = s.catalog_updated.split('-').reverse().join('.');
    if (s.setup_error) showError(s.setup_error);
    renderGroups(s);
    renderTg(s.tg);
    renderDns(s);
    $('video-state').textContent = !s.groups.some((g) => g.id === 'youtube' && g.strategy) ? ''
      : s.video_mode_on ? 'Сейчас помощь видео включена.' : 'Сейчас помощь видео выключена.';
    if (!settingsDirty) fillSettings(s.settings);
  }

  function badge(status, score, max) {
    const [cls, text] = STATUS[status] || ['', 'Не проверялось'];
    return el('span', 'dot ' + cls, status === 'partial' && max ? `${text} ${score}/${max}` : text);
  }

  function renderGroups(s) {
    $('groups').hidden = !s.has_report;
    $('groups').replaceChildren(...s.groups.map((g) => {
      const c = el('div', 'gcard');
      let [cls, text] = HEALTH[g.status] || ['', 'Не проверялся'];
      let hint = ADVICE[g.status] || '';
      if (g.strategy && !s.running && !s.detecting) { cls = ''; text = 'Обход выключен'; hint = ''; }
      if (g.id === 'telegram' && ['failed', 'unreachable'].includes(g.status)) hint = 'Для программы на компьютере есть прокси ниже.';
      c.append(el('b', '', g.id === 'telegram' ? 'Telegram Web' : g.title), el('p', 'health ' + cls, text));
      if (hint) c.append(el('p', 'muted small', hint));
      return c;
    }));
  }

  const size = (n) => n < 1048576 ? `${Math.round(n / 1024)} КБ` : `${(n / 1048576).toFixed(1)} МБ`;
  let tgTesting = false;
  function renderTg(tg) {
    $('tg-switch').setAttribute('aria-checked', String(tg.running));
    $('tg-on').hidden = !tg.running;
    $('tg-state').textContent = !tg.running ? 'Прокси выключен'
      : tg.active ? `Telegram подключён ${tg.via_cf ? 'через Cloudflare' : 'напрямую'}, получено ${size(tg.down)}`
        : tg.total ? 'Прокси работает, сейчас соединений нет'
          : 'Прокси работает. Осталось нажать «Подключить Telegram».';
    const chip = (name, ok) => el('span', 'chip ' + (ok ? 'ok' : 'bad'), `${name}: ${ok ? 'открыто' : 'закрыто'}`);
    const known = tg.direct_ok !== null;
    $('tg-chips').replaceChildren(...(tgTesting ? [el('span', 'chip', 'Проверяю маршруты…')] : known ? [chip('Напрямую', tg.direct_ok), chip('Cloudflare', tg.cf_ok)] : []));
    $('tg-test').disabled = tgTesting;
    const route = state.settings.tg_route;
    let advice = '';
    if (known && !tgTesting) {
      if (!tg.direct_ok && !tg.cf_ok) advice = state.running ? 'Оба пути закрыты. Поможет VPN ShmelPK.' : 'Оба пути закрыты. Включите обход выше и проверьте ещё раз.';
      else if (route === 'direct' && !tg.direct_ok) advice = 'Прямой путь закрыт. Разрешите Cloudflare в настройках Telegram.';
      else if (route === 'cloudflare' && !tg.cf_ok) advice = 'Путь через Cloudflare закрыт. Выберите в настройках Telegram прямой.';
    }
    $('tg-advice').textContent = advice;
    $('tg-advice').hidden = !advice;
  }

  async function testRoutes() {
    tgTesting = true;
    renderTg(state.tg);
    try { await invoke('tg_test'); } catch (e) { showError(e); }
    tgTesting = false;
    await load();
  }

  function renderDns(s) {
    const spoofed = report && report.dns ? report.dns.find((d) => d.suspicious) : null;
    $('dns-card').hidden = !(s.dns_spoofed && !s.dns_secure);
    $('dns-host').textContent = spoofed ? spoofed.host : 'части сайтов';
    $('dns-state').textContent = s.dns_secure
      ? `Включён DNS ${s.dns_title}. Прежние настройки сохранены.`
      : 'Выключен. Нужен, если провайдер подменяет адреса сайтов. Перед включением программа проверит, что он работает.';
    $('dns-toggle').textContent = s.dns_secure ? 'Вернуть прежний DNS' : 'Включить';
  }

  // ---------- подбор ----------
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
    switch (p.phase) {
      case 'dns':
        $('live').replaceChildren();
        $('bar-fill').style.width = '2%';
        $('progress-count').textContent = 'Проверяю DNS';
        break;
      case 'baseline':
        $('progress-count').textContent = 'Выясняю, как блокирует провайдер';
        $('live').replaceChildren(...p.groups.map((g) => liveRow({
          group: g.group, status: g.status, stage: 'ожидание', tried: 0, best_score: g.best_score, max_score: g.max_score,
        })));
        break;
      case 'step': {
        const pct = Math.min(99, Math.round((p.elapsed / p.budget) * 100));
        $('bar-fill').style.width = Math.max(3, pct) + '%';
        const left = p.groups.filter((g) => g.status === 'searching').map((g) => titleOf(g.group));
        $('progress-count').textContent = `${fmtTime(p.elapsed)}. ` + (left.length ? `Осталось: ${left.join(', ')}` : 'Завершаю');
        $('live').replaceChildren(...p.groups.map(liveRow));
        break;
      }
      case 'done':
        $('bar-fill').style.width = '100%';
        $('progress-card').hidden = true;
        if (!p.report.cancelled) report = p.report;
        showInfo(summary(p.report));
        break;
    }
  });
  const fmtTime = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

  function summary(rep) {
    if (rep.no_network) return 'Нет интернета: не нашёлся ни один адрес. Проверьте подключение и попробуйте снова.';
    if (rep.cancelled) return 'Подбор отменён, прежние настройки остались.';
    const gs = rep.groups || [];
    const names = (list) => gs.filter((g) => list.includes(g.status)).map((g) => titleOf(g.group)).join(', ');
    const good = names(['found', 'not_needed']);
    const part = names(['partial']);
    const bad = names(['failed', 'unreachable']);
    return 'Подбор закончен.' + (good ? ` Открывается: ${good}.` : '') + (part ? ` Частично: ${part}.` : '') + (bad ? ` Не открылось: ${bad}.` : '');
  }

  // ---------- стратегии ----------
  async function loadReport() {
    report = (await invoke('get_report')) || report;
    const box = $('strategy-groups');
    if (!report) {
      box.replaceChildren(el('p', 'card muted', 'Подбор ещё не запускался.'));
      return;
    }
    box.replaceChildren(...report.groups.map((g) => {
      const card = el('div', 'card');
      const head = el('div', 'progress-head');
      head.append(el('h3', '', titleOf(g.group)), badge(g.status, g.best_score, g.max_score));
      card.append(head);
      if (g.diagnosis && g.diagnosis.length) {
        const d = el('ul', 'diag');
        g.diagnosis.forEach((x) => d.append(el('li', '', x)));
        card.append(el('p', 'muted small', 'Без обхода:'), d);
      }
      const cur = state && state.groups.find((x) => x.id === g.group);
      const tried = (g.tried || []).filter((o) => !o.error).sort((a, b) =>
        (b.min_score / (b.max_score || 1)) - (a.min_score / (a.max_score || 1)) || (b.runs - a.runs) || (a.avg_ms - b.avg_ms)).slice(0, 15);
      if (!tried.length) {
        card.append(el('p', 'muted', g.status === 'not_needed' ? 'Без обхода всё открывается.' : g.status === 'unreachable' ? 'Сервера недоступны по IP — нужен VPN.' : 'Нет проверенных стратегий.'));
        return card;
      }
      card.append(el('p', 'muted small', 'Проверенные стратегии, лучшие сверху:'));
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
  const detect = () => {
    $('alert').hidden = true;
    $('live').replaceChildren();
    $('bar-fill').style.width = '0';
    $('info').hidden = true;
    call('autodetect').then(load).catch(() => {});
  };
  $('power').addEventListener('click', () => {
    if (!state) return;
    $('alert').hidden = true;
    if (!state.running && !state.groups.some((g) => g.strategy)) detect();
    else call(state.running ? 'disable' : 'enable').catch(() => {});
  });
  $('detect').addEventListener('click', detect);
  $('cancel').addEventListener('click', () => invoke('cancel_autodetect'));

  $('tg-switch').addEventListener('click', () => {
    const on = !(state && state.tg.running);
    $('alert').hidden = true;
    call('tg_set', { enabled: on }).then(() => { if (on) testRoutes(); }).catch(() => load());
  });
  $('tg-test').addEventListener('click', testRoutes);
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
  // Ошибка отката приходит текстом, состояние — событием state.
  $('dns-on').addEventListener('click', () => dns(true));
  $('dns-toggle').addEventListener('click', () => dns(!(state && state.dns_secure)));

  // ---------- настройки ----------
  let settingsDirty = false;
  $('settings').addEventListener('input', () => { settingsDirty = true; $('saved').textContent = 'Есть несохранённые изменения'; });
  function fillSettings(s) {
    $('s-autostart').checked = s.autostart;
    $('s-heal').checked = s.self_heal;
    $('s-quic').checked = s.quic;
    $('s-voice').checked = s.discord_voice;
    $('s-domains').value = (s.custom_domains || []).join('\n');
    $('s-video').value = s.video_mode;
    $('s-route').value = s.tg_route;
    $('s-cf').value = s.tg_cf_domain;
    $('s-port').value = s.tg_port;
  }
  $('settings').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('saved').textContent = 'Сохраняю…';
    try {
      const rejected = await invoke('save_settings', { form: {
        autostart: $('s-autostart').checked,
        quic: $('s-quic').checked,
        discordVoice: $('s-voice').checked,
        selfHeal: $('s-heal').checked,
        customDomains: $('s-domains').value,
        videoMode: $('s-video').value,
        tgRoute: $('s-route').value,
        tgCfDomain: $('s-cf').value,
        tgPort: Number($('s-port').value),
      } });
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
    await load();
    // Счётчики Telegram меняются без событий: обновляем, пока окно на виду.
    setInterval(() => { if (!document.hidden && state && state.tg.running && !$('tab-home').hidden) load().catch(() => {}); }, 3000);
  })();
}
