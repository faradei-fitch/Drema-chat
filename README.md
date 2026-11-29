# Drema

[Русский](#русский) · [English](#english)

Drema is a messenger: personal chats, groups and channels, calls, end-to-end encrypted messages,
with native apps for macOS, iPhone, Android and Windows and a web version. This repository holds
the parts of Drema that are open source. For now that is the **community relay node** in
[`node/`](node/); more will follow.

---

## Русский

### Что такое Drema

Drema — мессенджер: личные чаты, группы и каналы, звонки, сквозное шифрование сообщений, родные
приложения для macOS, iPhone, Android и Windows и веб-версия. Здесь лежат открытые части Drema.
Пока это **узел сообщества** (`node/`); остальное будет позже.

### Что такое узел

Узел — маленькая программа (статический бинарник в образе Docker около 5 МБ), которую любой
человек может запустить на своём сервере. Приложения Drema подключаются к узлу на порту 443, а узел
передаёт соединение на серверы Drema **не расшифровывая его**. Чем больше узлов в разных странах и
сетях, тем больше у приложений путей и тем труднее отрезать Drema целиком.

Список работающих узлов и как получить ключ: **https://drema.chat/nodes**

### Что узел видит и чего не видит никогда

| Видит | Не видит никогда |
|---|---|
| IP-адрес и порт устройства | логин, пароль, токены сессий |
| время и объём соединения | содержимое запросов и ответов (TLS идёт до сервера Drema) |
| имя из TLS ClientHello (SNI), например `drema.chat` | сообщения (они ещё и зашифрованы между устройствами) |
| | контакты, с кем человек говорит |

Узел не пишет адреса устройств в журнал ни в каком режиме и ничего не хранит на диске.

### Быстрый старт (Docker)

Нужны VPS с публичным IPv4, свободный порт 443/tcp и ключ узла (`dn1_…`) — его выдаёт бот
`@nodebot` в Drema.

```sh
git clone https://github.com/faradei-fitch/Drema-chat.git
cd Drema-chat/node
docker build -t drema-node .

docker run -d --name drema-node --restart always \
  --network host --read-only \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --memory 512m --pids-limit 256 --ulimit nofile=1048576:1048576 \
  --stop-timeout 30 \
  -e DREMA_NODE_KEY='dn1_ВАШ_КЛЮЧ' \
  drema-node

docker exec drema-node /drema-node status
```

Запуск через docker compose с автообновлением, проверка и решение проблем — в
[node/docs/community-nodes-guide.md](node/docs/community-nodes-guide.md).

### Сборка из исходников

Нужен Rust (stable).

```sh
cd node
cargo build --release          # target/release/drema-node
cargo test --release           # модульные и сквозные проверки
```

Все настройки — переменные окружения, таблица в [node/docs/community-nodes.md](node/docs/community-nodes.md#настройка-переменные-окружения).

### Модель безопасности

- **TLS проходит насквозь.** Узел читает только ClientHello, чтобы проверить имя (SNI), и дальше
  передаёт байты как есть. Шифрование идёт от приложения до сервера Drema; приложения закрепляют
  корневые сертификаты, поэтому узел не может подставить свой сертификат.
- **На узле нет ключей Drema.** Ни ключей TLS, ни ключей шифрования. У узла есть только свой ключ
  `dn1_…`: им он подписывает заголовок PROXY v2 с адресом устройства и пульс к API. Ключ привязан к
  аккаунту владельца и отзывается в `@nodebot`.
- **Не открытый прокси.** Узел пропускает только имена Drema: встроенные и из подписанного списка
  серверов. Чужое имя, нет SNI, не TLS — соединение закрывается.
- **Подписанный список серверов.** Список имён и адресов узел берёт из `servers.json`, подписанного
  Ed25519; неподписанный, битый или более старый (`serial`) список отбрасывается.
- **Защита от наплыва.** Лимиты по адресу и сети, предел соединений и памяти, сроки на каждом шаге;
  узел не падает от одного плохого соединения. Подробно — в [node/docs/community-nodes.md](node/docs/community-nodes.md).

Как сообщить об уязвимости — [SECURITY.md](SECURITY.md).

---

## English

### What Drema is

Drema is a messenger: personal chats, groups and channels, calls, end-to-end encrypted messages,
native apps for macOS, iPhone, Android and Windows, and a web version. This repository holds the
open-source parts of Drema. For now that is the **community relay node** (`node/`); more will
follow.

### What a node is

A node is a small program (a static binary in a ~5 MB Docker image) that anyone can run on their
own server. Drema apps connect to the node on port 443, and the node passes the connection on to
Drema's servers **without decrypting it**. The more nodes there are in different countries and
networks, the more ways the apps have to reach Drema and the harder it is to cut it off.

Live nodes and how to get a key: **https://drema.chat/nodes**

### What a node sees, and what it never sees

| Sees | Never sees |
|---|---|
| the device's IP address and port | login, password, session tokens |
| the time and size of a connection | the content of requests and responses (TLS runs to Drema's server) |
| the name in the TLS ClientHello (SNI), e.g. `drema.chat` | messages (they are also end-to-end encrypted) |
| | contacts, who talks to whom |

The node never logs device addresses, in any mode, and stores nothing on disk.

### Quick start (Docker)

You need a VPS with a public IPv4, port 443/tcp free, and a node key (`dn1_…`) from the
`@nodebot` bot in Drema.

```sh
git clone https://github.com/faradei-fitch/Drema-chat.git
cd Drema-chat/node
docker build -t drema-node .

docker run -d --name drema-node --restart always \
  --network host --read-only \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --memory 512m --pids-limit 256 --ulimit nofile=1048576:1048576 \
  --stop-timeout 30 \
  -e DREMA_NODE_KEY='dn1_YOUR_KEY' \
  drema-node

docker exec drema-node /drema-node status
```

Running with docker compose and daily auto-updates, checks and troubleshooting:
[node/docs/community-nodes-guide.md](node/docs/community-nodes-guide.md#english).

### Build from source

You need stable Rust.

```sh
cd node
cargo build --release          # target/release/drema-node
cargo test --release           # unit and end-to-end tests
```

All settings are environment variables; the table is in
[node/docs/community-nodes.md](node/docs/community-nodes.md#настройка-переменные-окружения) (in Russian).

### Security model

- **TLS is passed through.** The node reads only the ClientHello to check the name (SNI), then
  forwards bytes as they are. Encryption runs from the app to Drema's server; the apps pin the
  root certificates, so a node cannot put its own certificate in the way.
- **No Drema keys on nodes.** No TLS keys, no encryption keys. A node holds only its own `dn1_…`
  key, used to sign the PROXY v2 header carrying the device address and its heartbeat to the API.
  The key is tied to the owner's account and can be revoked in `@nodebot`.
- **Not an open proxy.** The node lets through Drema's names only: built-in ones and those from the
  signed server list. Any other name, no SNI, not TLS — the connection is closed.
- **Signed server list.** The node takes names and addresses from `servers.json`, signed with
  Ed25519; an unsigned, broken or older (`serial`) list is ignored.
- **Flood protection.** Limits per address and network, caps on connections and memory, timeouts
  at every step; one bad connection never takes the node down. Details in
  [node/docs/community-nodes.md](node/docs/community-nodes.md).

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).
