package main

type Messages struct {
	LangSelect              string
	SSHPortPrompt           string
	SSHPortEmpty            string
	InvalidSSHPort          string
	SSHPortConflict         string
	SystemUpdate            string
	InstallingTools         string
	Ulimits                 string
	InstallingSwap          string
	SSHChange               string
	UFWSetup                string
	Installing3x            string
	InstallingTelemt        string
	InstallingWarp          string
	WarpNotInstalled        string
	InstallingBBR           string
	InstallingF2B           string
	Finalizing              string
	Success                 string
	CompletedWithWarnings   string
	CompletedWithErrors     string
	ToolsLabel              string
	PanelAccess             string
	PanelUnverified         string
	URL                     string
	Login                   string
	Password                string
	SSHPort                 string
	UnknownSSHPort          string
	XUICommand              string
	InstallingDNS           string
	DNSMode                 string
	EnterSSHKey             string
	InstallingSSHKey        string
	SSHKeyEmpty             string
	InvalidSSHKey           string
	SelectComponents        string
	MenuHeader              string
	MenuOptions             [12]string
	MenuOption0             string
	ExitMsg                 string
	DisablingSocket         string
	RebootNotice            string
	InvalidSelection        string
	SSHPortApplyFailed      string
	PanelSecurityNotice     string
	PanelWildcardNotice     string
	PanelTLSTunnelDNSNotice string
	PanelTLSTunnelIPNotice  string
}

var ruMsgs = Messages{
	CompletedWithErrors:   "❌ Некоторые операции завершились с ошибкой. Проверьте журнал выше.",
	ToolsLabel:            "Базовые утилиты",
	PanelAccess:           "Доступ к 3x-ui (1 — SSH-туннель, 2 — публичный HTTP без шифрования) [1]: ",
	PanelUnverified:       "⚠️ Панель сообщила о сохранении учётных данных. Проверьте настройки и запуск через x-ui.",
	LangSelect:            "👉 Выберите язык / Select language (1: RU, 2: EN): ",
	SSHPortPrompt:         "👉 Введите новый порт для SSH (например, 9049): ",
	SSHPortEmpty:          "Порт не может быть пустым",
	InvalidSSHPort:        "Некорректный номер порта. Введите число от 1 до 65535.",
	SSHPortConflict:       "Этот порт зарезервирован для системных служб или прокси. Выберите другой порт.",
	SystemUpdate:          ">>> 🛠 Обновление системы...",
	InstallingTools:       ">>> 🧰 Установка базовых сетевых утилит...",
	Ulimits:               ">>> 🚀 Настройка лимитов...",
	InstallingSwap:        ">>> 💾 Настройка файла подкачки Swap (2 GB)...",
	SSHChange:             ">>> 🔒 Смена порта SSH на ",
	UFWSetup:              ">>> 🧱 Настройка Firewall...",
	Installing3x:          ">>> 📥 Установка 3x-ui...",
	InstallingTelemt:      ">>> 📥 Установка telemt...",
	InstallingWarp:        ">>> 🛡 Настройка WARP Watchdog...",
	WarpNotInstalled:      "WARP (warp-svc) не установлен на сервере! Сначала установите Cloudflare WARP.",
	InstallingBBR:         ">>> ⚡️ Включение BBR...",
	InstallingF2B:         ">>> 🛡 Установка Fail2Ban...",
	Finalizing:            ">>> ⚙️ Финализация настроек 3x-ui...",
	Success:               "✅ УСТАНОВКА ЗАВЕРШЕНА!",
	CompletedWithWarnings: "⚠️ ОПЕРАЦИЯ ЗАВЕРШЕНА С ПРЕДУПРЕЖДЕНИЯМИ. ПРОВЕРЬТЕ ЛОГ.",
	URL:                   "🌐 Ссылка",
	Login:                 "👤 Логин",
	Password:              "🔑 Пароль",
	SSHPort:               "📡 SSH порт",
	UnknownSSHPort:        "не определён",
	XUICommand:            "Команда 'x-ui' доступна в консоли.",
	InstallingDNS:         ">>> 🌐 Настройка DNS (Cloudflare + Google)...",
	DNSMode:               "Настраиваемые глобальные DNS (1 — только IPv4, 2 — только IPv6, 3 — IPv4 и IPv6) [3]: ",
	EnterSSHKey:           "👉 Если у вас нет ключа, откройте новый терминал на вашем ПК и введите 'ssh-keygen -t ed25519'.\n👉 Затем скопируйте содержимое файла (обычно ~/.ssh/id_ed25519.pub).\n👉 Введите ваш публичный SSH-ключ:\n",
	InstallingSSHKey:      ">>> 🔑 Настройка SSH-ключа...",
	SSHKeyEmpty:           "SSH-ключ не может быть пустым",
	InvalidSSHKey:         "Некорректный формат публичного SSH-ключа (должен начинаться с ssh-ed25519, ssh-rsa, ecdsa-...)",
	SelectComponents:      "Введите номера через запятую или диапазоны (например, 1-4,7,12) или 'all' для всего: ",
	MenuHeader:            "--- СПИСОК КОМПОНЕНТОВ ---",
	MenuOptions: [12]string{
		"1. Смена порта SSH",
		"2. Установка SSH-ключа (рекомендуется)",
		"3. Настройка Firewall (UFW)",
		"4. Установка 3x-ui",
		"5. Установка telemt",
		"6. Настройка WARP Watchdog",
		"7. Включение BBR + TCP BDP/TFO (ускорение сети)",
		"8. Установка Fail2Ban",
		"9. Настройка DNS (Cloudflare + Google)",
		"10. Отключить SSH Socket (включить классический SSH Service)",
		"11. Обновить пакеты и ядро",
		"12. Настройка Swap (2 GB)",
	},
	MenuOption0:             "0. Выход",
	ExitMsg:                 "Выход из скрипта...",
	DisablingSocket:         ">>> ⚙️ Отключение SSH Socket и запуск классического SSH Service...",
	RebootNotice:            "⚠️ Рекомендуется перезагрузить сервер (команда 'reboot') для применения изменений ядра и BBR.",
	InvalidSelection:        "Некорректный выбор. Введите номера из меню (например, 1-4,7), 'all' или 0 для выхода.",
	SSHPortApplyFailed:      "Не удалось применить новый порт SSH",
	PanelSecurityNotice:     "⚠️ Панель 3x-ui работает по HTTP на порту 3. Для защиты учётных данных настройте SSL/TLS в панели или используйте SSH-туннель (ssh -L 127.0.0.1:8080:127.0.0.1:3 -p <PORT> <USER>@<IP>).",
	PanelWildcardNotice:     "ℹ️ В панели установлен wildcard-сертификат (%s) без Listen Domain: замените %s в ссылке на ваш реальный поддомен из DNS.",
	PanelTLSTunnelDNSNotice: "ℹ️ Панель ожидает обращение по имени %s: направьте его на 127.0.0.1 (например, '127.0.0.1 %s' в /etc/hosts или curl --resolve %s:127.0.0.1 %s).",
	PanelTLSTunnelIPNotice:  "ℹ️ Панель и/или сертификат привязаны к IP %s, а не к 127.0.0.1. Подключайтесь через туннель с сохранением адреса (например, curl --connect-to %s:127.0.0.1:8080 %s) или укажите 127.0.0.1 / домен в настройках панели.",
}

var enMsgs = Messages{
	CompletedWithErrors:   "❌ Some operations failed. Check the log above.",
	ToolsLabel:            "Essential utilities",
	PanelAccess:           "3x-ui access (1 — SSH tunnel, 2 — public unencrypted HTTP) [1]: ",
	PanelUnverified:       "⚠️ The panel reported saving credentials. Check settings and service status with x-ui.",
	LangSelect:            "👉 Выберите язык / Select language (1: RU, 2: EN): ",
	SSHPortPrompt:         "👉 Enter new SSH port (e.g., 9049): ",
	SSHPortEmpty:          "Port cannot be empty",
	InvalidSSHPort:        "Invalid port number. Enter a number between 1 and 65535.",
	SSHPortConflict:       "This port is reserved for system services or proxies. Choose another port.",
	SystemUpdate:          ">>> 🛠 System update...",
	InstallingTools:       ">>> 🧰 Installing essential network utilities...",
	Ulimits:               ">>> 🚀 Setting limits...",
	InstallingSwap:        ">>> 💾 Setting up Swap file (2 GB)...",
	SSHChange:             ">>> 🔒 Changing SSH port to ",
	UFWSetup:              ">>> 🧱 Configuring Firewall...",
	Installing3x:          ">>> 📥 Installing 3x-ui...",
	InstallingTelemt:      ">>> 📥 Installing telemt...",
	InstallingWarp:        ">>> 🛡 Setting up WARP Watchdog...",
	WarpNotInstalled:      "WARP (warp-svc) is not installed on this server! Please install Cloudflare WARP first.",
	InstallingBBR:         ">>> ⚡️ Enabling BBR...",
	InstallingF2B:         ">>> 🛡 Installing Fail2Ban...",
	Finalizing:            ">>> ⚙️ Finalizing 3x-ui settings...",
	Success:               "✅ INSTALLATION COMPLETED!",
	CompletedWithWarnings: "⚠️ COMPLETED WITH WARNINGS. CHECK THE LOG.",
	URL:                   "🌐 URL",
	Login:                 "👤 Login",
	Password:              "🔑 Password",
	SSHPort:               "📡 SSH Port",
	UnknownSSHPort:        "unknown",
	XUICommand:            "The 'x-ui' command is available in the console.",
	InstallingDNS:         ">>> 🌐 Configuring DNS (Cloudflare + Google)...",
	DNSMode:               "Configured global DNS (1 — IPv4 only, 2 — IPv6 only, 3 — IPv4 and IPv6) [3]: ",
	EnterSSHKey:           "👉 If you don't have a key, open a new terminal on your PC and run 'ssh-keygen -t ed25519'.\n👉 Then copy the contents of the file (usually ~/.ssh/id_ed25519.pub).\n👉 Enter your public SSH key:\n",
	InstallingSSHKey:      ">>> 🔑 Configuring SSH key...",
	SSHKeyEmpty:           "SSH key cannot be empty",
	InvalidSSHKey:         "Invalid SSH public key format (must start with ssh-ed25519, ssh-rsa, ecdsa-...)",
	SelectComponents:      "Enter numbers separated by comma or ranges (e.g., 1-4,7,12) or 'all': ",
	MenuHeader:            "--- COMPONENT LIST ---",
	MenuOptions: [12]string{
		"1. Change SSH Port",
		"2. Setup SSH Key (Recommended)",
		"3. Configure Firewall (UFW)",
		"4. Install 3x-ui",
		"5. Install telemt",
		"6. Setup WARP Watchdog",
		"7. Enable BBR + TCP BDP/TFO (network optimization)",
		"8. Install Fail2Ban",
		"9. Configure DNS (Cloudflare + Google)",
		"10. Disable SSH Socket (enable classic SSH Service)",
		"11. Update packages and kernel",
		"12. Setup Swap (2 GB)",
	},
	MenuOption0:             "0. Exit",
	ExitMsg:                 "Exiting script...",
	DisablingSocket:         ">>> ⚙️ Disabling SSH Socket and starting classic SSH Service...",
	RebootNotice:            "⚠️ It is recommended to reboot the server ('reboot' command) to apply kernel and BBR changes.",
	InvalidSelection:        "Invalid selection. Enter menu numbers (e.g., 1-4,7), 'all', or 0 to exit.",
	SSHPortApplyFailed:      "Failed to apply new SSH port",
	PanelSecurityNotice:     "⚠️ 3x-ui panel runs over plaintext HTTP on port 3. Configure SSL/TLS in the panel or use an SSH tunnel (ssh -L 127.0.0.1:8080:127.0.0.1:3 -p <PORT> <USER>@<IP>) to protect credentials.",
	PanelWildcardNotice:     "ℹ️ The panel uses a wildcard certificate (%s) without Listen Domain: replace %s in the URL with your actual DNS subdomain.",
	PanelTLSTunnelDNSNotice: "ℹ️ The panel expects hostname %s: map it to 127.0.0.1 locally (e.g., '127.0.0.1 %s' in /etc/hosts or curl --resolve %s:127.0.0.1 %s).",
	PanelTLSTunnelIPNotice:  "ℹ️ The panel and/or TLS certificate is bound to IP %s, not 127.0.0.1. Connect through the tunnel while preserving the target address (e.g., curl --connect-to %s:127.0.0.1:8080 %s) or configure 127.0.0.1 / a domain name in the panel.",
}

var T = ruMsgs
