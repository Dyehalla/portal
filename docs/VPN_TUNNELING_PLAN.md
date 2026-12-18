# План внедрения VPN-туннелирования в Portal

Документ описывает пошаговое внедрение VPN-туннелирования (Exit Node / Full-Tunnel с последующим расширением на Split-Tunnel и IPv6) поверх текущей архитектуры Portal с учётом `PeerPermissions.services`, UDP-реле (`relay-protocol`) и локального `AccessControl`.

---

## 1. Целевая модель и границы

### Роли узлов
- **Выходной узел (Exit Node)**: Linux-устройство с доступом в интернет. Владелец включает на нём роль выходного узла, указывает внешний интерфейс (`uplink`) и выдаёт право `exit` конкретным устройствам. Агент проверяет `ip_forward`, uplink и правила `nftables`, после чего публикует готовность в координатор.
- **VPN-клиент**: выбирает один авторизованный и готовый выходной узел и направляет через него интернет-трафик.
- **Взаимоисключение**: одно устройство не может одновременно работать активным выходным узлом и full-tunnel VPN-клиентом (защита от маршрутных петель).

### Транспорт и версии
- **Версия 1 (Full-Tunnel IPv4)**:
  - Поддержка TCP, UDP и ICMP (включая ICMP-ошибки для PMTU) к внешним IPv4-адресам.
  - Работает по прямому P2P-пути и через встроенный UDP-relay (с учётом `RELAY_TUN_MTU = 1300`).
  - Жёсткий kill-switch на клиенте: прямой выход в интернет по IPv4, IPv6 и утечки DNS блокируются до явного отключения VPN.
  - Mesh-трафик к другим пирам Portal (TCP ACL, SSH-терминал, WebDAV) продолжает идти напрямую по их `/32` и `/128`.
- **Версия 2 (расширение)**:
  - Выход в интернет по IPv6.
  - Split-tunnel / маршрутизация объявленных подсетей (`routes: Vec<AllowedIp>`).

---

## 2. Этап 0: Подготовка транспорта и защита от маршрутных петель

1. **Маркировка служебных сокетов (`SO_MARK`) в `wireguard/`**:
   - Добавить `fwmark: Option<u32>` в `DeviceConfig` (`wireguard/src/device/mod.rs`).
   - В `PacketIo::open` (`wireguard/src/platform/linux/mod.rs`) выставлять `setsockopt(SOL_SOCKET, SO_MARK, ...)` на обоих UDP-сокетах (`udp_v4` и `udp_v6`).
   - Все пакеты WireGuard, STUN и UDP-реле будут помечены и обойдут таблицу маршрутизации VPN-туннеля.
2. **Маркировка управляющего HTTPS-клиента (`net/src/client.rs`)**:
   - Добавить опцию `fwmark: Option<u32>` в `CoordinatorClient` (через кастомный TCP-коннектор с `SO_MARK`).
   - Предусмотреть кэширование/bootstrap-разрешение имени координатора (с сохранением TLS SNI и проверки сертификата), чтобы связь с координатором не зависела от системного DNS, направленного в туннель.
3. **Развязка hot-path в `wireguard/`**:
   - Убрать удержание глобального `Mutex<AccessControl>` поверх BoringTun и системных вызовов TUN/UDP (использовать `RwLock` для правил и узкую блокировку только на проверке внутреннего IP-пакета). Это критично для пропускной способности full-tunnel.

---

## 3. Этап 1: Контрольная плоскость (`net/`, `coordinator/`)

1. **Право на транзит (`exit`)**:
   - Добавить константу `pub const EXIT_SERVICE: &str = "exit";` в `net/src/model.rs`.
   - Использовать существующее множество `PeerPermissions.services` — это автоматически переиспользует:
     - публикацию и подтверждение политик;
     - заявки на доступ (`access_requests`);
     - авторизацию P2P-сигнализации (`coordinator/src/store/connections.rs`);
     - авторизацию UDP-реле (`coordinator/src/relay.rs`).
2. **Объявление готовности выходного узла**:
   - Добавить в `net/src/model.rs` структуру:
     ```rust
     #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
     pub struct ExitAdvertisement {
         pub ipv4: bool,
         pub ipv6: bool,
         #[serde(default)]
         pub dns: Vec<IpAddr>,
         pub expires_at: u64,
     }
     ```
   - Добавить опциональное поле `pub exit: Option<ExitAdvertisement>` в `Peer` (`net/src/model.rs`).
   - Объявление живёт по тому же TTL (`SERVICE_TTL_SECONDS`) в памяти координатора (`Store`) и сбрасывается при рестарте координатора или просрочке heartbeat.
   - Выходной узел публикует готовность **только** после прохождения локального preflight (`ip_forward`, uplink, `nftables`).

---

## 4. Этап 2: WireGuard `AllowedIPs` и пакетный фильтр (`wireguard/`, `runtime/`)

1. **Внутренние маршруты WireGuard (`runtime/src/runtime.rs`)**:
   - На клиенте для выбранного выходного узла добавлять `0.0.0.0/0` (и `::/0` в v2) в `PeerConfig.allowed_ips`.
   - Все остальные пиры сохраняют свои `/32` и `/128`, поэтому longest-prefix match в `DeviceState::by_route` оставляет внутренний трафик сети прямым.
   - На выходном узле за каждым клиентом закреплены только его виртуальные `/32` и `/128` — WireGuard на входе отбрасывает пакеты с подменённым `src_ip`.
   - Управление системным маршрутом по умолчанию вынести отдельно от `ensure_host_route` (который по-прежнему запрещает случайный `0.0.0.0/0` в обычном режиме).

2. **Транзитная ветка в `AccessControl` (`wireguard/src/access.rs`)**:
   - Добавить в `AccessRules` конфигурацию роли транзита:
     ```rust
     pub enum TransitRole {
         Disabled,
         Client { exit_peer: PeerKey },
         ExitNode { allowed_clients: HashSet<PeerKey> },
     }
     ```
   - При проверке внутреннего пакета:
     - **Если оба адреса (`src` и `dst`) принадлежат виртуальной сети Portal**: выполняется существующий строгий stateful TCP ACL по портам и сервисам.
     - **Если один из адресов внешний (транзитная ветка)**:
       - Поддерживаются IPv4 TCP, UDP и ICMP (включая связанные ICMP-ошибки для PMTU).
       - Блокируются запрещённые назначения: виртуальная подсеть, loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`, включая metadata), multicast (`224.0.0.0/4`), broadcast, RFC1918 / локальные подсети выходного узла.
       - *На выходном узле*: исходящий от клиента пакет допускается, только если `peer ∈ allowed_clients` и `src_ip` принадлежит этому пиру; ответ — только к `dst_ip` этого пира.
       - *На клиенте*: исходящий пакет допускается с собственного виртуального IP к внешнему адресу через `exit_peer`; входящий — только от `exit_peer` к собственному виртуальному IP (с проверкой активного потока / conntrack, чтобы исключить незапрошенные пакеты от выходного узла).
   - При отзыве права `exit`, истечении lease или смене выходного узла:
     - немедленно блокировать транзитную ветку;
     - очищать ожидающие шифрования пакеты (`discard_peer_queue`);
     - сбрасывать транзитные потоки. Обычное продление lease потоки сохраняет.

---

## 5. Этап 3: Сетевой стек Linux (`runtime/src/platform/linux/`)

Разделить хостовые операции на изолированные модули с явным откатом при ошибках:

### 5.1. Выходной узел (`exit_gateway.rs`)
- **Preflight**:
  - Проверить `/proc/sys/net/ipv4/ip_forward == 1` (в v1 включается администратором явно, чтобы не сбрасывать sysctl-профиль хоста).
  - Проверить существование и состояние `UP` заданного `uplink`-интерфейса, собрать список локальных подсетей хоста для запрета доступа в LAN.
- **Правила `nftables` (таблица `inet portal_exit`)**:
  - Динамический set `@allowed_clients` (тип `ipv4_addr`, с `flags timeout`) — каждому авторизованному клиенту выставляется TTL, равный текущему lease карты. При аварийном `SIGKILL` агента записи истекут сами.
  - Цепочка `forward`:
    - Блокировать назначения в локальные подсети хоста, loopback, link-local, metadata, другие VPN-подсети.
    - Разрешать `iifname <tun> oifname <uplink> ip saddr @allowed_clients accept`.
    - Ответный трафик: `iifname <uplink> oifname <tun> ip daddr @allowed_clients ct state established,related accept` (проверка `@allowed_clients` гарантирует мгновенный разрыв при отзыве).
  - Цепочка `postrouting` (`type nat hook postrouting priority srcnat`):
    - `iifname <tun> oifname <uplink> ip saddr @allowed_clients masquerade`.
- **Отзыв**: удаление IP клиента из `@allowed_clients` и сброс принадлежащих Portal записей `conntrack`.

### 5.2. VPN-клиент (`vpn_client.rs`)
Порядок включения: **Kill-switch → Policy routing → DNS → WireGuard `0.0.0.0/0`**.
Порядок отключения (строго обратный): **WireGuard → DNS → Policy routing → Kill-switch**.

- **Kill-switch (`nftables`, таблица `inet portal_client`)**:
  - Блокирует весь исходящий IPv4/IPv6 трафик, не идущий через `<tun>`, за исключением:
    - пакетов с `meta mark <PORTAL_MARK>` (WireGuard, STUN, Relay, HTTPS-координатор);
    - `lo` (loopback);
    - минимального служебного трафика канала (DHCPv4, IPv6 NDP при необходимости).
  - Блокирует прямой DNS (UDP/TCP 53, DoT 853) на физических интерфейсах.
  - Блокирует forwarding с других интерфейсов хоста в `<tun>`.
  - При потере пути, отзыве, просрочке lease или падении агента kill-switch **остаётся включённым** до явного отключения.
- **Policy routing (`ip route` / `ip rule` или Netlink)**:
  - Выделенная таблица маршрутизации (например, `51820`): `default dev <tun> src <client_virtual_ipv4>`.
  - Правило: `ip -4 rule add not fwmark <PORTAL_MARK> table 51820 pref <PRIO>`.
  - Проверить совместимость с `rp_filter` (`net.ipv4.conf.all.src_valid_mark=1` или проверка текущего режима).
  - Точные маршруты к пирам виртуальной сети остаются в `main` (приоритет выше или `suppress_prefixlength 0`).
- **DNS (`systemd-resolved`)**:
  - Назначить на `<tun>` DNS-сервер(ы), объявленные выходным узлом (или настроенные клиентом, доступные по IPv4 через туннель), и маршрутный домен `~.`.
  - Если `systemd-resolved` недоступен или конфигурация DNS конфликтует — сохранять kill-switch и отображать причину ошибки в статусе.
  - При отключении снять настройки DNS с `<tun>`.
- **Состояние и аварийное восстановление**:
  - Сохранять активный режим и список созданных ресурсов в `/run/portal-vpn.state`.
  - При перезапуске агента восстанавливать выбор и ждать свежий lease/путь под активным kill-switch.
  - Добавить локальную команду `portal vpn reset`, которая снимает только ресурсы Portal (`inet portal_client`, `inet portal_exit`, `ip rule`, таблицу `51820`, настройки DNS) по `/run/portal-vpn.state` даже при мёртвом демоне.

---

## 6. Этап 4: Runtime, локальный API, CLI и веб-панель

- **Snapshot (`runtime/src/snapshot.rs`)**:
  - Добавить секцию `vpn: Option<VpnSnapshot>`:
    - `role`: `"none" | "client" | "exit"`
    - `state`: `"disabled" | "connecting" | "active" | "blocked"`
    - `selected_exit_device_id`: `Option<String>`
    - `uplink`: `Option<String>`
    - `dns_ready`: `bool`
    - `reason`: `Option<String>` (причина ожидания или блокировки)
- **Локальный API (`runtime/src/management.rs`, `runtime/src/api.rs`)**:
  - Операции `vpn_connect { device_id }`, `vpn_disconnect`, `vpn_set_exit { enabled, uplink }`.
- **CLI (`cli/src/main.rs`)**:
  - `portal vpn up --device-id <ID>`
  - `portal vpn down`
  - `portal vpn status`
  - `portal vpn exit enable --uplink <IFACE>` / `portal vpn exit disable`
  - `portal vpn reset`
- **Веб-панель (`runtime/web/`)**:
  - На карточке собственного устройства: переключатель «Разрешить выход в интернет» + выбор/указание `uplink`.
  - В редакторе политик: разрешение `exit` для выбранного устройства.
  - На карточке доступного выходного узла: кнопки «Подключить VPN» / «Отключить» и статус (`Подключение`, `Активен`, `Интернет заблокирован`).

---

## 7. Этап 5: Тестирование и приёмка

1. **Прототип в изолированных Linux `netns`** (по образцу `wireguard/scripts/check-kernel-interop.sh`):
   - Три namespace: `client`, `exit`, `internet`.
   - Проверить видимый внешний IPv4, TCP, UDP, ICMP, DNS (UDP/TCP), передачу крупных пакетов и работу PMTU (в том числе через Relay с MTU 1300).
2. **Проверка прав и изоляции**:
   - Работа при единственном праве `exit` (без TCP/SSH/WebDAV).
   - Отказ неавторизованному устройству, блокировка спуфинга `src_ip`, незапрошенных ответов, попыток доступа в LAN и на сам выходной узел.
   - Параллельная работа SSH-терминала и WebDAV по виртуальным адресам (IPv4 и IPv6) при активном VPN.
3. **Проверка отказов и отсутствия утечек**:
   - Захват трафика (`tcpdump`) на физическом интерфейсе клиента: ноль утечек пользовательского IPv4, IPv6 и DNS при переподключении, отзыве права `exit`, истечении lease, переключении direct ↔ relay, удалении TUN и `SIGKILL` процесса.
   - После `portal vpn down` и `portal vpn reset` таблицы маршрутизации, `ip rule`, `nftables` и DNS полностью возвращаются к исходному состоянию.
