# Fast VPS Setup [EN]

An automated **Go** tool for fast, safe, and hardened configuration of a fresh **Debian / Ubuntu** VPS (`amd64` / `arm64`) in a single command.

**Multi-language CLI:** Supports both **Russian (`1`)** and **English (`2`)**, selectable at startup.

## 🛠 Features & Components

At startup, an interactive **12-component menu** lets you pick only what you need using comma/space/semicolon lists, ranges (e.g., `1-4,7,12`), `'all'` for everything, or `0` to exit:

1. **Change SSH Port (optional):** Moves SSH to a custom port (`1–65535`) while blocking reserved service/proxy ports (`3`, `443`, `8443`, `9000`, `10443`, `40000`). Supports classic `sshd`/`ssh.service` and Ubuntu 22.04/24.04 `ssh.socket`, pre-allows the new port if UFW is already active, validates with `sshd -t` / `sshd -T` with automatic rollback on failure, and syncs any existing Fail2Ban `[sshd]` jail to the new port.
2. **SSH Key Hardening (optional, recommended):** Validates public key format (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp*`, `sk-*`), installs the key for `root` (and `SUDO_USER` when run via `sudo`), and disables password and keyboard-interactive authentication — verifying effective `sshd -T` config with automatic rollback to prevent lockout.
3. **Firewall (UFW, optional):** Sets `default deny incoming` / `allow outgoing`, prepends your SSH rule first to prevent lockout, removes stale SSH port rules on port change, and applies labeled rules:
   * **SSH** (`<port>/tcp`, `#SSH`) — current or newly configured SSH port.
   * **443** (`443/tcp` & `443/udp`, `#VPN`) — opened when **3x-ui** or **telemt** is selected or already installed.
   * **3/tcp** (`#PANEL`) — 3x-ui web panel (opened when **3x-ui** is selected or installed).
   * **10443/tcp** (`#SUBSCRIPTION`) — 3x-ui subscriptions (opened when **3x-ui** is selected or installed).
   * **8443/tcp** (`#telemt`) — opened when **telemt** is selected or installed.
   * **9000** (`deny`, `#nginx`) & **40000** (`deny`, `#warp`) — explicitly blocked from external access.
4. **3x-ui Panel (optional):** Installs **3x-ui** on port `3` with a cryptographically random **login**, **password**, and **secret Web Base Path**, sets up the `x-ui` console command, and enables `systemd-timesyncd` for accurate TLS / VLESS / Reality clock sync.
5. **telemt (optional):** Installs **telemt** on port `8443` and enables `systemd-timesyncd`.
6. **WARP Watchdog (optional):** Monitors a pre-installed Cloudflare WARP daemon (`warp-svc` / `warp-cli`) on local port `40000` via `/usr/local/bin/warp-watchdog.sh`, a per-minute `cron` job protected by `flock`, and weekly `logrotate` for `/var/log/warp-watchdog.log`.
7. **BBR + TCP BDP/TFO Acceleration (optional):** Enables `tcp_bbr` + `fq`, dynamically scales TCP socket buffers (`8 MB–64 MB`) based on system RAM, enables TCP Fast Open (`tcp_fastopen=3`), MTU probing, socket reuse, and tunnel keepalives (`/etc/sysctl.d/99-bbr.conf`).
8. **Fail2Ban (optional):** Installs `fail2ban` + `python3-systemd` and enables the `[sshd]` systemd jail on your active SSH port (`maxretry = 5`, `findtime = 10m`, `bantime = 1h`).
9. **DNS — Cloudflare + Google (optional):** Configures `systemd-resolved` with fast IPv4 and IPv6 resolvers (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `2606:4700:4700::1111`, `2606:4700:4700::1001`, `2001:4860:4860::8888`, `2001:4860:4860::8844`) and updates `/etc/resolv.conf`.
10. **Disable SSH Socket (optional):** Disables Ubuntu 24.04 systemd `ssh.socket` activation and switches to standalone `ssh.service` (`sshd`) while preserving your configured SSH port.
11. **System & Kernel Update (optional):** Runs non-interactive `apt-get update && apt-get dist-upgrade -y && apt-get autoremove -y` (waiting automatically for `dpkg` locks).
12. **Swap 2 GB (optional):** Creates a `2 GB` `/swapfile` (`0600`), persists it in `/etc/fstab`, and tunes `vm.swappiness=10` (automatically skipped if `zram` is active so zram settings are preserved).

**Automatic System Optimizations & Safeguards:**
* **File Descriptor Limits (`ulimit`):** Raises `nofile` limits to `65535` (soft) / `524288+` (hard, never downgrading higher OS defaults such as `1048576`) for the process, PAM (`/etc/security/limits.d/99-custom.conf`), and dedicated systemd drop-ins for `x-ui`/`telemt`, while keeping systemd's global default soft limit safe (`1024`) when BBR, 3x-ui, or telemt is selected.
* **Conntrack & Journald Tuning:** Dynamically scales `nf_conntrack_max` (`65536–262144+` by RAM), `hashsize`, and 30s TCP conntrack wait timeouts when `nf_conntrack` is active, and caps systemd journal disk usage at `SystemMaxUse=200M` / `MaxRetentionSec=7day`.
* **Essential Utilities:** Installs `curl`, `wget`, `htop`, `iftop`, `iotop`, `net-tools`, `dnsutils`, `jq`, `socat`, `tar`, `unzip`, and `ca-certificates` during system updates or network/proxy setup.

---

## 🚀 Installation

Run as **root** (or prepend `sudo` before `bash`) on a Debian / Ubuntu server:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/ohneRE-L/fast-vps-setup/main/install.sh)"
```

`install.sh` downloads the matching release binary (`amd64` / `arm64`), verifies its SHA-256 hash against `checksums.txt` (fail-closed), installs it to `/usr/local/bin/setup_server`, and launches the interactive setup. To pin a specific release tag, set `FAST_VPS_VERSION=vX.Y.Z`.

---

## 🔑 After Installation

Upon completion, the tool prints a summary with your active **SSH Port** and (if installed) **3x-ui Panel** credentials:

* **Full URL** (`http://<IP>:3/<secret_path>/`)
* **Login** (randomly generated)
* **Password** (randomly generated)
* **`x-ui` CLI command** available in the console

> **NOTE:** Visiting `http://<IP>:3` without the secret path intentionally returns `404` to hide the panel from scanners. Always use the full secret URL.
>
> **SECURITY:** By default, 3x-ui listens over plaintext HTTP on port `3`. Configure SSL/TLS certificates in the panel or connect through an SSH tunnel (`ssh -L 3:127.0.0.1:3 -p <SSH_PORT> root@<IP>`) to protect your credentials in transit. If you updated the kernel or enabled BBR, reboot the server (`reboot`) to apply all changes.

---

# Fast VPS Setup [RU]

Автоматизированная утилита на **Go** для быстрой, надёжной и безопасной настройки нового **Debian / Ubuntu** VPS-сервера (`amd64` / `arm64`) одной командой.

**Выбор языка:** Поддерживаются **русский (`1`)** и **английский (`2`)** языки (выбирается при запуске).

## 🛠 Возможности и компоненты

На старте открывается интерактивное **меню из 12 компонентов** с поддержкой списков через запятую/пробел/точку с запятой, диапазонов (например, `1-4,7,12`), ключевого слова `'all'` (выбрать всё) и выхода по `0`:

1. **Смена порта SSH (опционально):** Переносит SSH на выбранный порт (`1–65535`) с защитой от конфликтов с зарезервированными портами (`3`, `443`, `8443`, `9000`, `10443`, `40000`). Полностью поддерживает как классический `sshd`/`ssh.service`, так и `ssh.socket` в Ubuntu 22.04/24.04, заранее открывает новый порт в активном UFW, проверяет конфигурацию через `sshd -t` / `sshd -T` с автоматическим откатом при ошибке и синхронизирует порт в существующем jail `[sshd]` Fail2Ban.
2. **Установка SSH-ключа (опционально, рекомендуется):** Проверяет формат публичного ключа (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp*`, `sk-*`), добавляет его для `root` (и `SUDO_USER` при запуске через `sudo`), после чего отключает парольную и keyboard-interactive авторизацию с проверкой итогового `sshd -T` и откатом для защиты от потери доступа (lockout).
3. **Настройка Firewall (UFW, опционально):** Включает политику `deny incoming` / `allow outgoing`, добавляет правило SSH первым (`prepend`) для защиты от блокировки, автоматически удаляет старое правило при смене порта и настраивает порты с комментариями:
   * **SSH** (`<порт>/tcp`, `#SSH`) — текущий или новый порт SSH.
   * **443** (`443/tcp` и `443/udp`, `#VPN`) — открывается при выборе или наличии **3x-ui** / **telemt**.
   * **3/tcp** (`#PANEL`) — панель управления 3x-ui (открывается при выборе или наличии **3x-ui**).
   * **10443/tcp** (`#SUBSCRIPTION`) — подписки 3x-ui (открывается при выборе или наличии **3x-ui**).
   * **8443/tcp** (`#telemt`) — открывается при выборе или наличии **telemt**.
   * **9000** (`deny`, `#nginx`) и **40000** (`deny`, `#warp`) — явно закрываются для внешнего доступа.
4. **Установка 3x-ui (опционально):** Устанавливает панель **3x-ui** на порт `3`, генерирует криптостойкие случайные **логин**, **пароль** и **секретный путь** (Web Base Path), настраивает консольную команду `x-ui` и включает синхронизацию времени `systemd-timesyncd` (необходима для TLS / VLESS / Reality).
5. **Установка telemt (опционально):** Устанавливает **telemt** на порт `8443` и включает `systemd-timesyncd`.
6. **Настройка WARP Watchdog (опционально):** Мониторит предварительно установленный Cloudflare WARP (`warp-svc` / `warp-cli`) на локальном порту `40000` с помощью `/usr/local/bin/warp-watchdog.sh`, ежеминутного задания `cron` с защитой от наложения через `flock` и ротации логов `logrotate` (`/var/log/warp-watchdog.log`).
7. **Включение BBR + TCP BDP/TFO (опционально):** Активирует `tcp_bbr` + `fq`, динамически подбирает размер TCP-буферов (`8 МБ–64 МБ`) под объём RAM сервера, включает TCP Fast Open (`tcp_fastopen=3`), MTU probing, переиспользование сокетов и keepalive для туннелей (`/etc/sysctl.d/99-bbr.conf`).
8. **Установка Fail2Ban (опционально):** Устанавливает `fail2ban` + `python3-systemd` и включает systemd-jail `[sshd]` на активном порту SSH (`maxretry = 5`, `findtime = 10m`, `bantime = 1h`).
9. **Настройка DNS — Cloudflare + Google (опционально):** Настраивает `systemd-resolved` с быстрыми IPv4 и IPv6 DNS-серверами (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `2606:4700:4700::1111`, `2606:4700:4700::1001`, `2001:4860:4860::8888`, `2001:4860:4860::8844`) и обновляет симлинк `/etc/resolv.conf`.
10. **Отключение SSH Socket (опционально):** Отключает активацию через `ssh.socket` (появившуюся в Ubuntu 24.04) и переводит SSH на классическую службу `ssh.service` (`sshd`) с сохранением настроенного порта.
11. **Обновление пакетов и ядра (опционально):** Выполняет неинтерактивное обновление `apt-get update && apt-get dist-upgrade -y && apt-get autoremove -y` (с автоматическим ожиданием освобождения блокировок `dpkg`).
12. **Настройка Swap 2 GB (опционально):** Создаёт файл подкачки `/swapfile` на `2 ГБ` (`0600`), прописывает его в `/etc/fstab` и задаёт `vm.swappiness=10` (автоматически пропускается при активном `zram`, чтобы не нарушать его работу).

**Автоматические системные оптимизации и защита:**
* **Лимиты файловых дескрипторов (`ulimit`):** Повышает `nofile` до `65535` (soft) / `524288+` (hard, не снижая более высокие дефолты ОС вроде `1048576`) для текущего процесса, PAM-сессий (`/etc/security/limits.d/99-custom.conf`) и отдельных systemd drop-in'ов для `x-ui`/`telemt`, сохраняя безопасный глобальный soft-лимит `1024` в systemd при выборе BBR, 3x-ui или telemt.
* **Оптимизация Conntrack и Journald:** Масштабирует `nf_conntrack_max` (`65536–262144+` по объёму RAM), `hashsize` и 30-секундные TCP wait-таймауты при активном модуле `nf_conntrack`, а также ограничивает размер журналов systemd (`SystemMaxUse=200M`, `MaxRetentionSec=7day`).
* **Базовый набор утилит:** Автоматически устанавливает `curl`, `wget`, `htop`, `iftop`, `iotop`, `net-tools`, `dnsutils`, `jq`, `socat`, `tar`, `unzip` и `ca-certificates` при обновлении системы или установке сетевых компонентов.

---

## 🚀 Установка

Выполните от имени **root** (или добавьте `sudo` перед `bash`) на сервере с Debian / Ubuntu:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/ohneRE-L/fast-vps-setup/main/install.sh)"
```

Скрипт `install.sh` скачивает бинарный файл под архитектуру сервера (`amd64` / `arm64`), обязательно проверяет его SHA-256 хэш по `checksums.txt` (fail-closed), атомарно устанавливает в `/usr/local/bin/setup_server` и запускает интерактивную настройку. Для установки конкретной версии можно задать `FAST_VPS_VERSION=vX.Y.Z`.

---

## 🔑 После установки

По завершении работы утилита выведет итоговую сводку с активным **SSH-портом** и (если выбрана) данными для входа в **панель 3x-ui**:

* **Полная ссылка** (`http://<IP>:3/<секретный_путь>/`)
* **Логин** (сгенерирован случайно)
* **Пароль** (сгенерирован случайно)
* **Команда `x-ui`**, доступная в консоли сервера

> **ПРИМЕЧАНИЕ:** При попытке открыть `http://<IP>:3` без секретного пути сервер намеренно вернёт ошибку `404` для защиты от сетевых сканеров. Используйте только полную секретную ссылку.
>
> **БЕЗОПАСНОСТЬ:** По умолчанию панель 3x-ui работает по незашифрованному HTTP на порту `3`. Для защиты учётных данных настройте SSL/TLS-сертификат в панели или подключайтесь через SSH-туннель (`ssh -L 3:127.0.0.1:3 -p <SSH_PORT> root@<IP>`). После обновления ядра или включения BBR рекомендуется перезагрузить сервер командой `reboot`.
