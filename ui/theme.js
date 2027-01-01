// Выбор оформления применяется до отрисовки, чтобы окно не мигало.
try { const t = localStorage.getItem('theme'); if (t) document.documentElement.dataset.theme = t; } catch (_) { /* хранилище недоступно */ }
