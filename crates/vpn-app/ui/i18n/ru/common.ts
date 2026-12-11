import type { common as en } from "../en/common";
import type { Messages } from "../types";

export const common: Messages<typeof en> = {
  "common.cancel": "Отмена",
  "common.close": "Закрыть",
  "common.back": "Назад",
  "common.dismiss": "Скрыть",
  "common.save": "Сохранить",
  "common.edit": "Изменить",
  "common.remove": "Удалить",
  "common.delete": "Удалить",
  "common.retry": "Повторить",
  "common.open": "Открыть",
  "common.working": "Выполняется",
  "common.show": "Показать: {label}",
  "common.hide": "Скрыть: {label}",
  "common.password": "пароль",
  "common.copyLabel": "Копировать: {label}",
  "common.more": "Ещё",

  "nav.label": "Основная навигация",
  "nav.home": "Главная",
  "nav.network": "Сеть",
  "nav.accounts": "Аккаунты",
  "nav.subscriptions": "Подписки",
  "nav.speedtest": "Скорость",
  "nav.settings": "Настройки",

  "app.name": "matswuuu VPN",
  "app.couldNotStart": "Не удалось запустить: {error}",
  "app.couldNotStartTitle": "Не удалось запустить приложение",
  "app.connectedThrough": "Подключено через {label}",
  "app.switchTitle": "Сменить подключение",
  "app.switchText":
    "Это устройство подключено через {current}. Отключиться и подключиться через {user} · {label}?",
  "app.switchOk": "Сменить",
  "app.disconnected": "Отключено",
  "app.copied": "Скопировано в буфер обмена",
  "app.couldNotCopy": "Не удалось скопировать: {error}",
  "app.loggingIn": "Вход на {url}…",
  "app.trusting": "Добавление в доверенные…",
  "app.notTrusted": "{endpoint} не добавлен в доверенные",

  "busy.step": "Шаг {current} из {total}",

  "trust.titleVpnServer": "Доверять этому vpn-server?",
  "trust.titleServer": "Доверять этому серверу?",
  "trust.ok": "Доверять и продолжить",
  "trust.cert":
    "Первое подключение к {endpoint}; у него самоподписанный сертификат. Прежде чем доверять, убедитесь, что отпечаток совпадает (на сервере: vpn-server fingerprint).",
  "trust.node":
    "vpn-server впервые подключается к узлу {endpoint}. Прежде чем доверять, убедитесь, что отпечаток ключа хоста узла совпадает (на узле: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).",
  "trust.ssh":
    "Первое подключение к {endpoint} для установки vpn-server. Прежде чем доверять, убедитесь, что отпечаток ключа хоста машины совпадает (на машине: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).",

  "result.qrAlt": "QR-код: {label}",
  "result.clientConfig": "Клиентский config.json",
  "result.everything": "Всё (JSON)",
  "result.server": "Адрес сервера",

  "issue.ok": "Выпустить",
  "issue.subscriptionTitle": "Новая ссылка подписки",
  "issue.subscriptionText":
    "Выпустить новую ссылку подписки для {name}? Текущая перестанет работать, и в клиентские приложения нужно будет импортировать новую.",
  "issue.subscriptionBusy": "Выпуск новой ссылки подписки…",
  "issue.keyTitle": "Новый API-ключ",
  "issue.keyText": "Выпустить новый API-ключ для {name}? Текущий ключ перестанет работать.",
  "issue.keyTextMine":
    "Выпустить новый API-ключ для {name}? Текущий ключ перестанет работать; приложение перейдёт на новый.",
  "issue.keyBusy": "Выпуск нового ключа…",
};
