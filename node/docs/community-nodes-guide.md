# Узел Drema — как поднять / Running a Drema node

[Русский](#русский) · [English](#english)

Устройство узла и договор с сервером — [community-nodes.md](community-nodes.md).

---

## Русский

### Что делает узел

Узел помогает людям доходить до Drema там, где прямые адреса закрыты или плохо работают.
Приложение подключается к вашему серверу, а узел передаёт соединение дальше, на серверы Drema,
**не расшифровывая его**.

**Что узел видит:** IP-адрес устройства, время и объём соединения, имя `drema.chat` из начала
соединения.
**Чего узел не видит никогда:** логин, пароль, сообщения, контакты, с кем человек говорит. Всё это
зашифровано до серверов Drema (а сообщения — ещё и между устройствами). Ключей шифрования Drema на
узле нет. Узел не пишет адреса устройств в журнал и ничего не хранит на диске.

Ваш узел будет виден людям только в «Настройки → Подключение» как «Через узел: <имя> · <страна>»
(имя и ссылку на сайт вы задаёте в `@nodebot`, они проходят модерацию). В открытый каталог узлов
он попадает после 7 суток в сети.

### Что нужно

- VPS с публичным IPv4 (и, если есть, IPv6): 1 ядро, 512 МБ–1 ГБ памяти, любой диск. Подойдёт самый
  дешёвый тариф, обычно **3–5 € в месяц** (Hetzner, Contabo, OVH, Netcup, Aeza и т. п.).
- Свободный порт **443/tcp** — лучше всего. Если 443 занят своим веб-сервером, узел сам займёт
  8443, 2053, 2083, 2087 или 2096 (первый свободный) и запомнит его; тогда откройте этот порт.
- Ubuntu 22.04/24.04 или Debian 12.
- Ключ узла: напишите `@nodebot` в Drema — он выдаст строку вида `dn1_…`. Ключ привязан к вашему
  аккаунту; никому его не показывайте.

### 1. Установить Docker

```sh
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"     # затем выйти и зайти снова
docker run --rm hello-world         # проверка
```

### 2. Открыть порт

```sh
sudo ufw allow 22/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

Если у хостинга есть свой файрвол в панели — откройте там 443/tcp (TCP, входящие). Порт 80 не
обязателен.

### 3. Запустить

Одной командой (вставьте свой ключ):

```sh
docker run -d --name drema-node --restart always \
  --network host --read-only \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --memory 512m --pids-limit 256 --ulimit nofile=1048576:1048576 \
  --stop-timeout 30 \
  --log-opt max-size=10m --log-opt max-file=3 \
  -v drema-node-state:/var/lib/drema-node \
  -e DREMA_NODE_KEY='dn1_ВАШ_КЛЮЧ' \
  ghcr.io/drema-chat/drema-node:stable
```

Или через docker compose — с автообновлением раз в сутки:

```sh
mkdir -p ~/drema-node && cd ~/drema-node
# положить сюда compose.yaml, updater.sh и cosign.pub (из node/deploy/ этого репозитория и со страницы релиза)
printf 'DREMA_NODE_KEY=%s\n' 'dn1_ВАШ_КЛЮЧ' > .env && chmod 600 .env
docker compose up -d
```

Обновитель (`updater`) раз в сутки скачивает новую стабильную версию, проверяет её подпись,
перезапускает узел и, если новая версия не стала здоровой за 2 минуты, сам возвращает прежнюю. Ему
нужен доступ к Docker (это права root на машине). Не хотите — запускайте только узел:
`docker compose up -d node` и обновляйте руками (ниже).

### 4. Проверить

```sh
docker ps --filter name=drema-node        # STATUS: Up … (healthy)
docker exec drema-node /drema-node status # сводка: соединения, байты, статус от сервера
docker logs --tail 50 drema-node          # журнал
```

В сводке: `"status": "ok"` — узел работает; `"server_status"` — что о нём думает сервер
(`probation` первые дни, потом `active`); `"upstream": {"ok": true}` — путь до Drema есть.

### Обновить руками

```sh
docker pull ghcr.io/drema-chat/drema-node:stable
docker rm -f drema-node
# и снова команда из шага 3
```

С compose: `docker compose pull node && docker compose up -d node`.

### Остановить и удалить

```sh
docker stop drema-node      # остановка: открытые соединения дорабатывают до 20 с
docker rm drema-node        # удалить
```

С compose: `docker compose down`. Ключ можно отозвать в `@nodebot`.

### Если что-то не так

| Что видно | Что сделать |
|---|---|
| `config` … `DREMA_NODE_KEY` в журнале, контейнер перезапускается | ключ не задан или скопирован не целиком — возьмите его в `@nodebot` заново |
| `bind_failed` … `443` | порт задан в `DREMA_LISTEN` и занят: `sudo ss -ltnp 'sport = :443'`, остановите тот веб-сервер или уберите `DREMA_LISTEN` |
| `listening` … не `:443` | 443 был занят, узел выбрал другой порт: откройте его в файрволе; вернуть 443 — освободить его и удалить `state.json` в томе `node-state` |
| `key_refused` | ключ отозван или неверен — получите новый в `@nodebot` |
| `heartbeat_failed` | сервер Drema не отвечает с вашего сервера; узел работает дальше и сам переподключится |
| `"upstream": {"ok": false}` | путь до Drema с вашего сервера закрыт или замерзает; узел сам пробует все адреса, обычно ничего делать не надо |
| `server_status: paused` / `banned` | узел отключён сервером — подробности в `@nodebot` |
| `unhealthy` в `docker ps` | `docker logs drema-node`; узел, который по-настоящему завис, перезапускается сам |
| соединений нет совсем | проверьте файрвол хостинга: порт 443/tcp входящие |

---

## English

### What a node does

A node helps people reach Drema where its own addresses are blocked or slow. The app connects to
your server, and the node passes the connection on to Drema's servers **without decrypting it**.

**What the node sees:** the device's IP address, the time and size of the connection, and the name
`drema.chat` at its start.
**What it never sees:** login, password, messages, contacts, who talks to whom. All of that is
encrypted up to Drema's servers (and messages end-to-end between devices as well). No Drema keys
are on the node. It never logs device addresses and stores nothing on disk.

People see your node only in Settings → Connection as "Via node: <name> · <country>" (you set the
name and an optional website in `@nodebot`; both are moderated). It is listed in the public node
catalog after 7 days online.

### Requirements

- A VPS with a public IPv4 (IPv6 too if available): 1 vCPU, 512 MB–1 GB RAM. The cheapest plan
  will do, typically **€3–5 a month**.
- Port **443/tcp** free, ideally. If a web server of yours holds 443, the node takes the first free
  one of 8443, 2053, 2083, 2087, 2096 and remembers it; open that port instead.
- Ubuntu 22.04/24.04 or Debian 12.
- A node key: message `@nodebot` in Drema to get a `dn1_…` string. It is tied to your account;
  keep it private.

### 1. Install Docker

```sh
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"     # then log out and back in
docker run --rm hello-world
```

### 2. Open the port

```sh
sudo ufw allow 22/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

Also open inbound 443/tcp in your provider's firewall panel, if it has one. Port 80 is optional.

### 3. Run

```sh
docker run -d --name drema-node --restart always \
  --network host --read-only \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --memory 512m --pids-limit 256 --ulimit nofile=1048576:1048576 \
  --stop-timeout 30 \
  --log-opt max-size=10m --log-opt max-file=3 \
  -v drema-node-state:/var/lib/drema-node \
  -e DREMA_NODE_KEY='dn1_YOUR_KEY' \
  ghcr.io/drema-chat/drema-node:stable
```

Or with docker compose, with a daily auto-update:

```sh
mkdir -p ~/drema-node && cd ~/drema-node
# put compose.yaml, updater.sh and cosign.pub here (node/deploy/ in this repository and the release page)
printf 'DREMA_NODE_KEY=%s\n' 'dn1_YOUR_KEY' > .env && chmod 600 .env
docker compose up -d
```

The `updater` pulls the new stable release once a day, checks its signature, restarts the node, and
goes back to the previous release by itself if the new one is not healthy within 2 minutes. It
needs the Docker socket (root on the machine, in effect). If you prefer not to, run only the node
(`docker compose up -d node`) and update by hand.

### 4. Check

```sh
docker ps --filter name=drema-node        # STATUS: Up … (healthy)
docker exec drema-node /drema-node status # connections, bytes, status from the server
docker logs --tail 50 drema-node
```

### Update by hand

```sh
docker pull ghcr.io/drema-chat/drema-node:stable
docker rm -f drema-node
# then the command of step 3 again
```

With compose: `docker compose pull node && docker compose up -d node`.

### Stop and remove

`docker stop drema-node` (open connections get up to 20 s to finish), `docker rm drema-node`;
with compose `docker compose down`. Revoke the key in `@nodebot`.

### Troubleshooting

| You see | Do |
|---|---|
| `config` … `DREMA_NODE_KEY`, the container restarts | the key is missing or cut short — get it again from `@nodebot` |
| `bind_failed` … `443` | the port is set in `DREMA_LISTEN` and taken: `sudo ss -ltnp 'sport = :443'`, stop that server or drop `DREMA_LISTEN` |
| `listening` … not `:443` | 443 was taken and the node chose another port: open it in the firewall; to go back to 443, free it and delete `state.json` in the `node-state` volume |
| `key_refused` | the key was revoked or is wrong — get a new one |
| `heartbeat_failed` | Drema's API is unreachable from your server; the node keeps working and reconnects |
| `"upstream": {"ok": false}` | the way to Drema from your server is blocked or freezes; the node keeps trying every address |
| `server_status: paused` / `banned` | the node was switched off by the server — see `@nodebot` |
| `unhealthy` in `docker ps` | `docker logs drema-node`; a node that is truly stuck restarts itself |
| no connections at all | check the provider's firewall: inbound 443/tcp |
