# Drema server list

[Русский](#русский) · [English](#english)

## Русский

`servers.json` — список серверов Drema: адреса API, где ещё опубликован список, ретрансляторы,
узлы сообщества. Это тот же файл, что лежит на https://drema.chat/servers.json, без изменений.

**Он подписан.** Внутри — `{"list": …, "signature": …}`: содержимое подписано ключом Ed25519
владельца, публичная половина которого встроена в приложения. Поэтому неважно, откуда файл пришёл —
с наших доменов, отсюда или из кэша CDN: подделать или изменить его нельзя, можно только не отдать.
У списка есть номер (`serial`), и приложения никогда не берут список с номером меньше уже
принятого, так что старая копия ничего не откатит.

**Как его используют приложения.** Приложения Drema (macOS, iPhone, Android, Windows) сначала
спрашивают список на своих адресах. Если ни один не ответил, они берут его отсюда — по очереди:

1. `https://raw.githubusercontent.com/faradei-fitch/Drema-chat/main/list/servers.json`
2. `https://cdn.jsdelivr.net/gh/faradei-fitch/Drema-chat@main/list/servers.json`
3. `https://github.com/faradei-fitch/Drema-chat/raw/main/list/servers.json`

Отсюда приходит только список; сами сообщения идут только на серверы из него. В режиме «Всегда
через прокси» список тоже запрашивается через прокси.

Проверить файл вручную (из репозитория Drema): `node tools/servers/servers.mjs verify
iuq1j1ZRSKmDkGVdrY3ITlc8OUoT6uikprgn38td7Kw list/servers.json`.

## English

`servers.json` is Drema's server list: API addresses, where else the list is published, relays,
community nodes. It is the same file as https://drema.chat/servers.json, byte for byte.

**It is signed.** It holds `{"list": …, "signature": …}`: the content is signed with the owner's
Ed25519 key, whose public half is built into the apps. So it does not matter where the file comes
from — our domains, this repository or a CDN cache: nobody can forge or change it, only withhold
it. The list has a number (`serial`), and the apps never take a list with a smaller number than
one they already accepted, so a stale copy rolls nothing back.

**How the apps use it.** Drema's apps (macOS, iPhone, Android, Windows) first ask for the list at
their own addresses. When none of them answers, they fetch it from here, in this order:

1. `https://raw.githubusercontent.com/faradei-fitch/Drema-chat/main/list/servers.json`
2. `https://cdn.jsdelivr.net/gh/faradei-fitch/Drema-chat@main/list/servers.json`
3. `https://github.com/faradei-fitch/Drema-chat/raw/main/list/servers.json`

Only the list comes from here; messages go only to the servers it names. In «Always through the
proxy» mode the list is fetched through the proxy too.

To check the file by hand (from the Drema repository): `node tools/servers/servers.mjs verify
iuq1j1ZRSKmDkGVdrY3ITlc8OUoT6uikprgn38td7Kw list/servers.json`.
