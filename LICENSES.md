# Сторонние компоненты

ShmelPK Zapret — оболочка. Обход выполняют сторонние программы с открытым кодом, которые поставляются без изменений.

| Компонент | Автор | Лицензия | Источник |
| --- | --- | --- | --- |
| winws2.exe, Lua-скрипты (zapret2) | bol-van | MIT | https://github.com/bol-van/zapret2 |
| WinDivert.dll, WinDivert64.sys | basil00 | LGPL v3 / GPL v2 | https://github.com/basil00/WinDivert |
| cygwin1.dll | Cygwin authors | LGPL v3 | https://cygwin.com |
| Схема Telegram-прокси (obfuscated2 → WebSocket), портирована на Rust | Flowseal (tg-ws-proxy) | MIT | https://github.com/Flowseal/tg-ws-proxy |

Сборка для Windows взята из https://github.com/bol-van/zapret-win-bundle (версия зафиксирована в `.github/workflows/build.yml`).
