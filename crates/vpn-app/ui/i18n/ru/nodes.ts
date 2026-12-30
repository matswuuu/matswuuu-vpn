import type { nodes as en } from "../en/nodes";
import type { Messages } from "../types";

export const nodes: Messages<typeof en> = {
  // Busy texts many actions share.
  "nodes.forgetting": "Удаление {name} из списка…",
  "nodes.deleting": "Удаление {name}…",
  "nodes.forget": "Забыть",
  "nodes.onlyForget": "Только забыть",
  "nodes.cantUndo": "Это нельзя отменить.",

  // Deleting a cloud server.
  "nodes.cloudDelete.forgetTitle": "Забыть облачный сервер",
  "nodes.cloudDelete.localText":
    "{name} — машина, на которой работает этот vpn-server, и удалить себя она не может. Если забыть её здесь, она продолжит работать и останется узлом, но её файрвол больше нельзя будет менять из приложения. Чтобы избавиться от неё, удалите её в консоли {provider}.",
  "nodes.cloudDelete.title": "Удалить облачный сервер",
  "nodes.cloudDelete.ok": "Удалить сервер",
  "nodes.cloudDelete.text":
    "Удалить {name} в {provider} вместе с диском и файрволом? Его узел и пользователи VPN на нём сразу будут забыты здесь. Это нельзя отменить.",
  "nodes.cloudDelete.orForget": "Или только забыть его здесь, оставив работать у провайдера.",

  // A protocol on a node.
  "nodes.protocol.users": {
    one: "{count} пользователь",
    few: "{count} пользователя",
    many: "{count} пользователей",
    other: "{count} пользователя",
  },
  "nodes.protocol.readingConfig": "Чтение конфигурации {label} с {node}…",
  "nodes.protocol.viewConfig": "Показать конфигурацию {label} на {node}",
  "nodes.protocol.splitRouting": "Раздельная маршрутизация {label} на {node}",
  "nodes.protocol.configHint":
    "Только что прочитано с узла. ID и пароли пользователей, приватные и общие ключи, short id REALITY, ключи TLS и токены показаны как <hidden>.",

  // Uninstalling a protocol.
  "nodes.uninstall.title": "Удалить {label}",
  "nodes.uninstall.ok": "Удалить",
  "nodes.uninstall.busy": "Удаление {label} с {node}…",
  "nodes.uninstall.done": "{label} удалён с {node}",
  "nodes.uninstall.label": "Удалить {label} с {node}",
  "nodes.uninstall.stopInterface":
    "Остановить интерфейс {label} на {node} и удалить его конфигурацию вместе с пользователями и коннекторами?",
  "nodes.uninstall.stopInstance":
    "Остановить экземпляр {label} на {node} и удалить его конфигурацию вместе с пользователями и коннекторами?",
  "nodes.uninstall.stopService":
    "Остановить службу {label} на {node} и удалить её конфигурацию вместе с пользователями и коннекторами?",
  "nodes.uninstall.usersLose": {
    one: "Его {count} пользователь потеряет доступ.",
    few: "Его {count} пользователя потеряют доступ.",
    many: "Его {count} пользователей потеряют доступ.",
    other: "Его {count} пользователя потеряют доступ.",
  },
  "nodes.uninstall.software": "Если на узле больше ничего не использует {software}, сам {software} тоже будет удалён с узла.",
  "nodes.uninstall.connectors": {
    one: "Здесь заканчивается {count} коннектор. Протоколы на другом конце сохранят то, что коннектор в них добавил, пока их не переустановят.",
    few: "Здесь заканчиваются {count} коннектора. Протоколы на другом конце сохранят то, что коннектор в них добавил, пока их не переустановят.",
    many: "Здесь заканчиваются {count} коннекторов. Протоколы на другом конце сохранят то, что коннектор в них добавил, пока их не переустановят.",
    other:
      "Здесь заканчиваются {count} коннектора. Протоколы на другом конце сохранят то, что коннектор в них добавил, пока их не переустановят.",
  },
  "nodes.uninstall.orForget": "Или только забыть его здесь, оставив работать на узле.",

  // Cloud accounts.
  "nodes.cloud.deleteTitle": "Удалить облачный аккаунт",
  "nodes.cloud.deleteText":
    "Удалить облачный аккаунт {name} с vpn-server вместе с его API-ключом? У провайдера ничего не изменится.",
  "nodes.cloud.title": "Облачные аккаунты",
  "nodes.cloud.hint":
    "С аккаунтом vpn-server арендует новые серверы и добавляет их как узлы: «Добавить узел» → «Новый облачный сервер» на странице «Сеть».",
  "nodes.cloud.add": "Добавить облачный аккаунт",

  // The DNS provider.
  "nodes.dns.removeTitle": "Удалить DNS-провайдера",
  "nodes.dns.removeText": "Удалить {label} с vpn-server вместе с ключом? У провайдера ничего не изменится.",
  "nodes.dns.removeTextUnnamed": "Удалить DNS-провайдера с vpn-server вместе с ключом? У провайдера ничего не изменится.",
  "nodes.dns.removing": "Удаление DNS-провайдера…",
  "nodes.dns.title": "DNS-провайдер",
  "nodes.dns.hint":
    "С DNS-провайдером vpn-server регистрирует DNS-имя узла при его добавлении (или позже — пунктом DNS в его меню) и удаляет его вместе с узлом.",
  "nodes.dns.add": "Добавить Cloudflare или Namecheap",

  // A cloud server being set up.
  "nodes.setup.deleting": "Удаление {name}",
  "nodes.setup.step": "Шаг {current} из {total}: {status}",
  "nodes.setup.hint": "Он станет узлом после настройки; проверка повторяется каждые несколько секунд.",
  "nodes.setup.reload": "Обновить",

  // Cloud and DNS providers.
  "nodes.providers.title": "Облако и DNS",
  "nodes.providers.none": "Этот vpn-server не поддерживает облачных и DNS-провайдеров.",

  // A node's menu.
  "nodes.menu.thisServer": "Этот сервер",
  "nodes.menu.inPool": "Пул {name}",
  "nodes.menu.poolHint":
    "Этот узел принадлежит пулу {name}: он переезжает на новый сервер всякий раз, когда его адрес блокируют. Он удаляется вместе с пулом: удалите пул через его заголовок на карте.",
  "nodes.menu.deleteTitle": "Удалить узел",
  "nodes.menu.deleteText": "Забыть узел {name} на vpn-server? На самом узле ничего не изменится.",
  "nodes.menu.deleteTextUsers": {
    one: "Забыть узел {name} на vpn-server? На самом узле ничего не изменится. Его {count} пользователь тоже будет забыт, но продолжит работать, пока его не удалят с узла.",
    few: "Забыть узел {name} на vpn-server? На самом узле ничего не изменится. Его {count} пользователя тоже будут забыты, но продолжат работать, пока их не удалят с узла.",
    many: "Забыть узел {name} на vpn-server? На самом узле ничего не изменится. Его {count} пользователей тоже будут забыты, но продолжат работать, пока их не удалят с узла.",
    other:
      "Забыть узел {name} на vpn-server? На самом узле ничего не изменится. Его {count} пользователя тоже будут забыты, но продолжат работать, пока их не удалят с узла.",
  },
  "nodes.menu.deletingNode": "Удаление узла {name}…",
  "nodes.menu.online": "В сети",
  "nodes.menu.offline": "Не в сети",
  "nodes.menu.checking": "Проверка",
  "nodes.resetUsage": "Сбросить трафик",
  "nodes.resetUsageTitle": "Сбросить использованный трафик",
  "nodes.resetUsageText":
    "Начать считать трафик на {name} заново с нуля? Использование у его пользователей и аккаунтов тоже уменьшится.",
  "nodes.resettingUsage": "Сброс трафика {name}…",
  "nodes.menu.firewall": "Файрвол",
  "nodes.menu.dnsLabel": "DNS-имя",
  "nodes.menu.dns": "DNS",
  "nodes.menu.protocols": "Протоколы",
  "nodes.menu.noProtocols": "На этом узле пока ничего не установлено.",
  "nodes.menu.install": "Установить протокол",

  // VPN users.
  "nodes.users.removeTitle": "Удалить пользователя",
  "nodes.users.removeText": "Удалить {name} из всех входящих {protocol} на узле? Его ссылки перестанут работать.",
  "nodes.users.removing": "Удаление {name}…",
  "nodes.users.connected": "Подключено",
  "nodes.users.connecting": "Подключение",
  "nodes.users.disconnect": "Отключить это устройство",
  "nodes.users.connect": "Подключить это устройство через {name}",
  "nodes.users.showConfig": "Показать конфигурацию {name}",
  "nodes.users.remove": "Удалить {name}",

  // Connectors.
  "nodes.connector.type": "Тип коннектора",
  "nodes.connector.settings": "Настройки коннектора (JSON)",
  "nodes.connector.installTitle": "Установить коннектор",
  "nodes.connector.install": "Установить",
  "nodes.connector.installing": "Установка коннектора…",
  "nodes.connector.confirmAwg":
    "Направить клиентов AmneziaWG {a} на {node} в {b}, чтобы к ним применялась его маршрутизация? {b} получит tun и будет перезапущен, затем сторона AmneziaWG получит policy routing.",
  "nodes.connector.confirmSame": "Установить коннектор {kind} внутри {a} на {node}? Он будет перезапущен.",
  "nodes.connector.confirm":
    "Установить коннектор {kind}: {nodeB} ({b}) получит входящий, затем {nodeA} ({a}) — исходящий. Оба бэкенда будут перезапущены.",
  "nodes.connector.nothing": "На этом узле пока ничего не установлено: сначала установите на него протокол.",
  "nodes.connector.noAwg": "Коннектор amneziawg начинается с AmneziaWG: сначала установите его на этот узел.",
  "nodes.connector.noTarget":
    "Коннектор amneziawg заканчивается на sing-box или xray на том же узле: сначала установите один из них здесь.",
  "nodes.connector.nodeA": "Узел A: {name}",
  "nodes.connector.nodeB": "Узел B",
  "nodes.connector.nodeBSame": "Узел B: {name} (тот же узел)",
  "nodes.connector.backend": "Бэкенд",
  "nodes.connector.singboxOrXray": "sing-box или xray",
  "nodes.connector.reinstallTitle": "Переустановить коннектор",
  "nodes.connector.connectTitle": "Соединить",
  "nodes.connector.awgText":
    "Клиенты AmneziaWG {a} идут в tun {b}, и к ним применяется его маршрутизация (включая раздельную). Сначала {b} получит tun и будет перезапущен, затем сторона AmneziaWG получит policy routing.",
  "nodes.connector.awgWrong":
    "Коннектор amneziawg идёт от протокола AmneziaWG (A) к sing-box или xray (B) на том же узле: проведите его между ними.",
  "nodes.connector.sameText":
    "{a} получит оба конца: пришедшее через коннектор выходит как раньше, всё остальное идёт через него. Он будет перезапущен.",
  "nodes.connector.text":
    "Трафик, выходящий из {a}, идёт дальше через {b}. Сначала {b} получит входящий, затем {a} — исходящий; оба будут перезапущены.",
  "nodes.connector.reinstallHint":
    "vpn-server не хранит настройки коннекторов, поэтому здесь начинается с примера с тем же id: установка заменит то, что коннектор добавил на обоих концах.",

  // Split routing.
  "nodes.routing.connectorExit": "коннектор {name} → {place}",
  "nodes.routing.fastest": "Самый быстрый выходной узел",
  "nodes.routing.fastestIn": "Самый быстрый выходной узел в {country}",
  "nodes.routing.saving": "Настройка раздельной маршрутизации на {name}…",
  "nodes.routing.removeTitle": "Удалить раздельную маршрутизацию",
  "nodes.routing.removeText":
    "Снять раздельную маршрутизацию с {name}? Его sing-box вернётся к собственной конфигурации (всё выходит напрямую или через коннектор), а пользователи на выходных узлах будут удалены.",
  "nodes.routing.removing": "Удаление раздельной маршрутизации с {name}…",
  "nodes.routing.title": "Раздельная маршрутизация · {name}",
  "nodes.routing.apply": "Применить",
  "nodes.routing.hint":
    "Частные адреса и региональные сайты (региональные TLD, geosite и geoip списки региона) выходят из {name} напрямую. Остальное идёт на выходной узел в стране назначения (по TLD и geoip), иначе — на узел по умолчанию. На каждом выходном узле создаётся пользователь, от имени которого подключается этот sing-box; несколько выходных узлов в одной стране делят нагрузку по скорости.",
  "nodes.routing.failed": "Не удалось применить повторно: {error}",
  "nodes.routing.exits": "Выходные узлы",
  "nodes.routing.noExits": "На других узлах пока нет протокола xray, sing-box или AmneziaWG: сначала установите его там.",
  "nodes.routing.exitLabel": "{label} · {country}",
  "nodes.routing.countryUnknown": "страна неизвестна",
  "nodes.routing.noCountry":
    "Выходной узел без страны используется только по умолчанию. Укажите или определите страну в редакторе узла (при применении маршрутизации её запрашивают у самого узла).",
  "nodes.routing.default": "Выходной узел по умолчанию",
  "nodes.routing.defaultHint": "Куда идёт трафик, который не направило в другое место ни одно правило стран или сервисов",
  "nodes.routing.services": "Правила сервисов",
  "nodes.routing.servicesHint":
    "По одному в строке: списки sing-geosite = страны в порядке предпочтения; их получает первая страна с выходным узлом",
  "nodes.routing.fewer": "Меньше параметров",
  "nodes.routing.dnsOptions": "Параметры DNS",
  "nodes.routing.dnsDirect": "Резолвер для доменов региона",
  "nodes.routing.dnsDirectHint": "local или IP-адрес",
  "nodes.routing.dnsRemote": "DoH-сервер для остальных",
  "nodes.routing.dnsRemoteHint": "IP-адрес, доступный через выходной узел по умолчанию",
  "nodes.routing.resolve": "Резолвить домены на входном узле",
  "nodes.routing.resolveHint":
    "Чтобы правила geoip сопоставляли сайты по их расположению; если выключено, домены уходят на выходные узлы как есть",
  "nodes.routing.regionCascade": "Каскад региона: заблокировано vs только изнутри",
  "nodes.routing.regionCascadeHint":
    "Заблокированные проверки идут ПЕРЕД проверками региона (домен + адрес); «только изнутри» — перед проверками региона. Цель заблокированных — зарубежный выход; заблокированное побеждает.",
  "nodes.routing.blockedDomainSuffix": "Заблокировано в регионе: доменные суффиксы",
  "nodes.routing.blockedDomainSuffixHint":
    "Через запятую; проверка перед региональными; например example.com, example.org, .example",
  "nodes.routing.blockedDomainKeyword": "Заблокировано в регионе: ключевые слова в домене",
  "nodes.routing.blockedDomainRuleSets": "Заблокировано в регионе: rule-set'ы доменов",
  "nodes.routing.blockedIpCidr": "Заблокировано в регионе: IP / CIDR",
  "nodes.routing.blockedIpRuleSets": "Заблокировано в регионе: rule-set'ы адресов",
  "nodes.routing.blockedTarget": "Зарубежная цель для заблокированного",
  "nodes.routing.blockedTargetHint":
    "Пусто = маршрут по умолчанию; exit-* / connector-*-out / зарубежный outbound; не direct / block / freedom / шлюз региона",
  "nodes.routing.availableOnlyInside": "Доступно только внутри региона: доменные суффиксы",
  "nodes.routing.regionGateway": "Отдельный шлюз региона",
  "nodes.routing.regionGatewayHint": "direct или существующий outbound; региональное + доступное только изнутри; не generated exit-*",
  "nodes.routing.remove": "Удалить раздельную маршрутизацию",
};
