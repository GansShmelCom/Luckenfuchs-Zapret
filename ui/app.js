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
  function go(tab) {
    const nav = ['strategies', 'log'].includes(tab) ? 'settings' : tab;
    document.querySelectorAll('.tabs button').forEach((x) => x.setAttribute('aria-selected', String(x.dataset.tab === nav)));
    document.querySelectorAll('.tab').forEach((t) => { t.hidden = t.id !== 'tab-' + tab; });
    window.scrollTo(0, 0);
    if (tab === 'log') refreshLog();
    if (tab === 'strategies') loadReport();
  }
  document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => go(b.dataset.tab)));
  document.querySelectorAll('[data-go]').forEach((b) => b.addEventListener('click', () => go(b.dataset.go)));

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
    failed: 'Подходящей стратегии не нашлось. Поможет VPN.',
    unreachable: 'Обход здесь бессилен. Поможет VPN.',
  };

  function render(s) {
    state = s;
    const on = s.running;
    const ready = s.groups.some((g) => g.strategy);
    const power = $('power');
    power.setAttribute('aria-pressed', String(on));
    power.classList.toggle('busy', s.detecting);
    power.disabled = s.detecting;
    $('power-label').textContent = s.detecting ? 'Подбираю' : on ? 'Выключить' : ready ? 'Включить' : 'Начать';
    $('status').textContent = s.detecting ? 'Ищу лазейку' : s.game && s.game.mode === 'off' && s.settings.enabled ? 'Обход на паузе' : on ? 'Обход включён' : 'Обход выключен';
    $('hero').classList.toggle('on', on);
    $('hero').classList.toggle('busy', s.detecting);
    $('status-line').textContent = s.detecting
      ? 'Сайты могут открываться с перебоями. Окно можно закрыть, подбор продолжится.'
      : on ? 'Сервисы из списка открываются как обычно.'
        : ready ? 'Всё уже подобрано, осталось включить.'
          : s.has_report ? 'В прошлый раз включать было нечего. Если сайты не открываются, попробуйте ещё раз.'
            : 'Программа сама выяснит, как блокирует провайдер, и подберёт обход. Это займёт до 10 минут. VPN на это время выключите.';
    $('detect').hidden = s.detecting || !ready;
    $('cancel').hidden = !s.detecting;
    $('progress').hidden = !s.detecting;
    $('version').textContent = s.version;
    $('catalog').textContent = s.catalog_updated.split('-').reverse().join('.');
    if (s.setup_error) showError(s.setup_error);
    renderGroups(s);
    renderTg(s.tg);
    renderLists(s);
    renderGames(s);
    $('update-card').hidden = !s.update;
    $('update-version').textContent = s.update || '';
    $('update-install').disabled = s.updating;
    $('update-install').textContent = s.updating ? 'Скачиваю…' : 'Обновить';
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
    const shown = s.groups.filter((g) => g.on);
    $('groups').hidden = !s.has_report || !shown.length;
    $('groups').replaceChildren(...shown.map((g) => {
      const c = el('li', 'gcard');
      let [cls, text] = HEALTH[g.status] || ['', 'Ещё не проверялся'];
      let hint = ADVICE[g.status] || '';
      if (!s.running && !s.detecting) { cls = ''; text = g.strategy ? 'Готов к включению' : text; if (g.strategy) hint = ''; }
      if (g.id === 'telegram' && ['failed', 'unreachable'].includes(g.status)) hint = 'Для программы на компьютере есть прокси ниже.';
      const name = el('div', 'name', g.id === 'telegram' ? 'Telegram Web' : g.id === 'other' ? 'Остальные сайты' : g.title);
      const st = el('div', 'state');
      st.append(el('span', 'health ' + cls, text));
      if (hint) st.append(el('small', '', hint));
      c.append(name, st);
      if (g.strategy && s.running && !s.detecting) {
        const b = el('button', 'btn small quiet', 'Другой способ');
        b.title = 'Если сервис на самом деле не открывается';
        b.addEventListener('click', () => nextWay(g));
        c.append(b);
      }
      return c;
    }));
  }

  // ---------- сайты ----------
  const act = (cmd, args) => call(cmd, args).catch(() => null).finally(load);
  function toggle(on, label, click) {
    const b = el('button', 'sw');
    b.type = 'button';
    b.setAttribute('role', 'switch');
    b.setAttribute('aria-checked', String(on));
    b.setAttribute('aria-label', label);
    b.addEventListener('click', click);
    return b;
  }
  // Перерисовываем только при изменениях: иначе фокус клавиатуры терялся бы каждые три секунды.
  const drawn = {};
  const changed = (key, v) => { const j = JSON.stringify(v); if (drawn[key] === j) return false; drawn[key] = j; return true; };

  function renderLists(s) {
    if (changed('services', [s.services, s.detecting])) {
      $('services').replaceChildren(...s.services.map((v) => {
        const li = el('li');
        const t = el('div', '', v.title);
        if (v.note) t.append(el('small', '', v.note));
        const b = toggle(v.on, v.title, () => { b.disabled = true; act('set_service', { id: v.id, on: !v.on }); });
        b.disabled = s.detecting;
        li.append(t, b);
        return li;
      }));
    }
    for (const [list, items] of [['bypass', s.settings.custom_domains], ['exclude', s.settings.exclude]]) {
      if (!changed(list, items)) continue;
      $('list-' + list).replaceChildren(...(items.length ? items.map((d) => {
        const li = el('li', '', d);
        const b = el('button', 'x', '×');
        b.setAttribute('aria-label', 'Убрать ' + d);
        b.addEventListener('click', () => act('remove_site', { list, domain: d }));
        li.append(b);
        return li;
      }) : [el('li', 'empty', 'Пока пусто')]));
    }
  }

  async function addSites(list, text) {
    const bad = await call('add_sites', { list, text });
    if (bad && bad.length) showError('Это не похоже на адрес сайта: ' + bad.join(', '));
    await load();
  }
  document.querySelectorAll('form[data-list]').forEach((f) => f.addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = f.querySelector('input');
    if (!input.value.trim()) return input.focus();
    try { await addSites(f.dataset.list, input.value); input.value = ''; } catch (_) { /* уже показано */ }
  }));

  function verdict(r) {
    if (r.verdict === 'not_found') return ['bad', 'Такого сайта нет', 'Проверьте, нет ли в адресе опечатки.'];
    if (r.verdict === 'by_ip') return ['bad', 'Закрыт по IP или не работает', 'Обход здесь не поможет, нужен VPN.'];
    if (r.verdict === 'refuses') return ['part', 'Сайт сам отказывает в доступе', 'Скорее всего, он не пускает посетителей из вашей страны. Поможет только VPN.'];
    if (r.verdict === 'opens') {
      if (r.via_bypass) return ['ok', 'Открывается через обход', 'Всё настроено, ничего делать не нужно.'];
      return ['ok', 'Открывается и без обхода', r.listed || r.excluded ? '' : 'Добавлять его никуда не нужно.'];
    }
    if (r.excluded) return ['bad', 'Заблокирован, но стоит в исключениях', 'Уберите его из списка «Никогда не трогать».', 'bypass'];
    if (r.via_bypass) return ['part', 'Обход включён, но сайт не открылся', 'На главной нажмите «Другой способ» у остальных сайтов.'];
    if (r.listed) return ['part', 'Заблокирован, обход сейчас выключен', 'Включите обход на главной и проверьте ещё раз.'];
    return ['part', 'Заблокирован, обход может помочь', 'Добавьте сайт, и программа откроет его через обход.', 'bypass'];
  }
  async function testSite(url) {
    const box = $('test-result');
    $('test-btn').disabled = true;
    box.hidden = false;
    box.replaceChildren(el('p', 'muted', 'Проверяю, это до 20 секунд…'));
    try {
      const r = await invoke('test_site', { url });
      const [cls, head, text, add] = verdict(r);
      box.replaceChildren(el('b', 'health ' + cls, `${r.host}: ${head.charAt(0).toLowerCase() + head.slice(1)}`));
      if (text) box.append(el('p', '', text));
      if (r.dns_spoofed) box.append(el('p', '', 'Ещё провайдер подменяет адрес этого сайта. Включите шифрованный DNS в настройках.'));
      if (add) {
        const b = el('button', 'btn small', 'Добавить и проверить');
        b.addEventListener('click', async () => {
          b.disabled = true;
          try { await addSites('bypass', r.host); await testSite(r.host); } catch (_) { b.disabled = false; }
        });
        box.append(b);
      }
    } catch (e) { box.hidden = true; showError(e); }
    $('test-btn').disabled = false;
  }
  $('test-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const v = $('test-url').value.trim();
    if (v) testSite(v); else $('test-url').focus();
  });

  // ---------- игры ----------
  function renderGames(s) {
    const g = s.game;
    $('game-card').hidden = !g || !s.settings.enabled;
    if (g) $('game-text').textContent = g.mode === 'off' ? `Запущена ${g.exe}, обход на паузе. Он включится, когда вы закроете игру.` : `Запущена ${g.exe}. Голос Discord сейчас идёт без обхода, остальное работает.`;
    $('games-card').hidden = !s.settings.games.length;
    if (!changed('games', s.settings.games)) return;
    $('games').replaceChildren(...s.settings.games.map((x) => {
      const li = el('li');
      const sel = el('select');
      sel.setAttribute('aria-label', 'Что делать, пока запущена ' + x.exe);
      for (const [v, t] of [['gentle', 'Не трогать голос и пинг'], ['off', 'Выключать обход']]) {
        const o = el('option', '', t);
        o.value = v;
        sel.append(o);
      }
      sel.value = x.mode;
      sel.addEventListener('change', () => act('set_game', { exe: x.exe, mode: sel.value }));
      const b = el('button', 'btn small quiet', 'Убрать');
      b.addEventListener('click', () => act('set_game', { exe: x.exe, mode: null }));
      li.append(el('div', 'name', x.exe), sel, b);
      return li;
    }));
  }
  const addGame = (exe) => call('set_game', { exe, mode: 'gentle' }).then(load);
  $('apps-load').addEventListener('click', async () => {
    const list = await call('list_apps').catch(() => null);
    if (!list) return;
    $('apps').hidden = false;
    $('apps').replaceChildren(...(list.length ? list.map((w) => {
      const li = el('li');
      const b = el('button', '', w.title);
      b.append(el('small', '', w.exe));
      b.addEventListener('click', () => addGame(w.exe).then(() => { $('apps').hidden = true; }).catch(() => {}));
      li.append(b);
      return li;
    }) : [el('li', 'empty', 'Открытых программ не нашлось. Запустите игру и нажмите ещё раз.')]));
  });
  $('game-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const i = $('game-exe');
    if (!i.value.trim()) return i.focus();
    addGame(i.value).then(() => { i.value = ''; }).catch(() => {});
  });

  // ---------- обновления и поддержка ----------
  $('update-install').addEventListener('click', () => act('install_update'));
  $('update-check').addEventListener('click', async () => {
    $('update-check').disabled = true;
    try {
      const v = await invoke('check_update');
      if (v) go('home'); else showInfo('У вас последняя версия.');
    } catch (e) { showError(e); }
    $('update-check').disabled = false;
  });
  const copy = (text, done) => navigator.clipboard.writeText(text).then(() => showInfo(done)).catch(() => showError('Не удалось скопировать.'));
  $('support-open').addEventListener('click', () => call('open_support').catch(() => {}));
  $('support-copy').addEventListener('click', () => copy('@panopticon88', 'Имя скопировано. Вставьте его в поиск Telegram.'));
  $('support-log').addEventListener('click', async () => copy((await invoke('get_log')).join('\n'), 'Журнал скопирован. Вставьте его в сообщение.'));
  try { $('s-theme').value = localStorage.getItem('theme') || ''; } catch (_) { /* хранилище недоступно */ }
  $('s-theme').addEventListener('input', (e) => {
    e.stopPropagation(); // применяется сразу, сохранять форму не нужно
    const t = e.target.value;
    if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
    try { localStorage.setItem('theme', t); } catch (_) { /* хранилище недоступно */ }
  });

  // Проверка пройдена, а программа или браузер всё равно не открывают: меняем стратегию.
  async function nextWay(g) {
    $('alert').hidden = true;
    showInfo(`${g.title}: проверяю другие способы. Обычно до двух минут.`);
    $('progress-count').textContent = `Ищу другой способ для ${g.title}`;
    try {
      const name = await invoke('next_strategy', { group: g.id });
      showInfo(`${g.title}: включён другой способ (${name}). ` + (g.id === 'discord'
        ? 'Теперь полностью закройте Discord (значок у часов → «Выйти») и откройте снова.'
        : 'Обновите страницу, лучше в новом окне браузера.') + ' Если не помогло, нажмите ещё раз.');
    } catch (e) { $('info').hidden = true; showError(e); }
    load();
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
      if (!tg.direct_ok && !tg.cf_ok) advice = state.running ? 'Оба пути закрыты. Поможет VPN.' : 'Оба пути закрыты. Включите обход выше и проверьте ещё раз.';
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
    $('s-update').checked = s.auto_update;
    $('s-video').value = s.video_mode;
    $('s-route').value = s.tg_route;
    $('s-cf').value = s.tg_cf_domain;
    $('s-port').value = s.tg_port;
  }
  $('settings').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('saved').textContent = 'Сохраняю…';
    try {
      await invoke('save_settings', { form: {
        autostart: $('s-autostart').checked,
        quic: $('s-quic').checked,
        discordVoice: $('s-voice').checked,
        selfHeal: $('s-heal').checked,
        autoUpdate: $('s-update').checked,
        videoMode: $('s-video').value,
        tgRoute: $('s-route').value,
        tgCfDomain: $('s-cf').value,
        tgPort: Number($('s-port').value),
      } });
      settingsDirty = false;
      $('saved').textContent = 'Сохранено';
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
