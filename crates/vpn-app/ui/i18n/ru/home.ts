// `ru`: the Home page.
import type { home as en } from "../en/home";
import type { Messages } from "../types";

export const home: Messages<typeof en> = {
  "home.title": "Главная",
  "home.status": "Состояние подключения",
  "home.reconnecting": "Переподключение…",
  "home.disconnecting": "Отключение…",
  "home.failed": "Не удалось подключиться",
  "home.stopConnecting": "Остановить",
  "home.connectedFor": "Подключено {time}",
  "home.noServerText": "Войдите на vpn-server или создайте новый, чтобы подключить это устройство.",
  "home.serverNotOpenText": "{name} не открыт: войдите на него снова, чтобы подключить это устройство.",
  "home.noConnectionsAdmin":
    "У вашего аккаунта нет подписки, через которую может подключиться это устройство. Добавьте её своему аккаунту на странице «Аккаунты».",
  "home.noConnectionsUser":
    "У вашего аккаунта нет подписки, через которую может подключиться это устройство. Добавьте её на странице «Подписки».",
  "home.noDeviceConnections":
    "У этого устройства пока нет подключения. Настройте его через «Это устройство» на странице «Сеть».",
  "home.openNetwork": "Открыть «Сеть»",
  "home.openAccounts": "Открыть «Аккаунты»",
  "home.openSubscriptions": "Открыть «Подписки»",
  "home.server": "Сервер",
  "home.connectedThrough": "Подключено через",
  "home.location": "Расположение",
  "home.address": "Адрес",
  "home.traffic": "Ваш трафик",
  "home.protocol": "Протокол",
  "home.showServer": "Показать сведения о сервере",
  "home.hideServer": "Скрыть сведения о сервере",

  "home.map.label": "Глобус с вашими серверами и связями между ними",
  "home.map.drag": "Перетащите, чтобы повернуть глобус",
  "home.map.device": "Это устройство",

  "home.route.open": "Маршрут до сервера",
  "home.route.title": "Маршрут до {name}",
  "home.route.tracing": "Трассировка маршрута…",
  "home.route.again": "Проверить ещё раз",
  "home.route.label": "Глобус с маршрутом от этого устройства до {name}",
  "home.route.steps": "Шаги маршрута",
  "home.route.summary": {
    one: "{count} шаг, {ms} до {host} и обратно",
    few: "{count} шага, {ms} до {host} и обратно",
    many: "{count} шагов, {ms} до {host} и обратно",
    other: "{count} шага, {ms} до {host} и обратно",
  },
  "home.route.unreached": "{host} не ответил: маршрут показан до места, где он оборвался.",
  "home.route.failed": "Не удалось проследить маршрут: {error}",
  "home.route.local": "Локальная сеть",
  "home.route.noAnswer": "Нет ответа",
  "home.route.noAnswerText": "Этот маршрутизатор не отвечает на трассировку",
  "home.route.unknownPlace": "Место неизвестно",
  "home.route.overTcp": "по TCP",
  "home.route.ms": "{ms} мс",
  "home.route.added": "+{ms}",
  "home.route.slowest": "Самый медленный шаг",
  "home.route.approximate":
    "Время — путь туда и обратно от этого устройства. Где находятся маршрутизаторы, определено по их адресам, поэтому лишь приблизительно.",

  "home.ip.title": "Ваш IP-адрес",
  "home.ip.dialogTitle": "IP-адрес",
  "home.ip.checking": "Проверка…",
  "home.ip.checkAgain": "Проверить снова",
  "home.ip.unknown": "Не удалось определить",
  "home.ip.failed": "Не удалось проверить IP-адрес: {error}",
  "home.ip.address": "IP-адрес",
  "home.ip.ipv6": "IPv6-адрес",
  "home.ip.isp": "Провайдер",
  "home.ip.asn": "Сеть (AS)",
  "home.ip.timezone": "Часовой пояс",
  "home.ip.hostname": "Имя хоста",
  "home.ip.checkedAt": "Проверено в {time}",
  "home.ip.differs": "Другой IP",
  "home.ip.othersVpn":
    "Некоторые сервисы видят другой адрес: трафик к ним идёт не через VPN-сервер. При раздельной маршрутизации сайты в России открываются напрямую.",
  "home.ip.othersDirect":
    "Некоторые сервисы видят другой адрес: трафик к ним выходит из этой сети другим путём (через другого провайдера или прокси).",
  "home.ip.servicesRu": "Сервисы в России",
  "home.ip.servicesWorld": "Зарубежные сервисы",
  "home.ip.asking": "Запрос…",
};
