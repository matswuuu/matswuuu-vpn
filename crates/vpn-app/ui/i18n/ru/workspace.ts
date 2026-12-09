import type { workspace as en } from "../en/workspace";
import type { Messages } from "../types";

export const workspace: Messages<typeof en> = {
  "workspace.title": "Главная",
  "workspace.open": "Открыть",
  "workspace.reload": "Обновить",
  "workspace.logOut": "Выйти",
  "workspace.moveToAnother": "Перенести на другую машину",
  "workspace.cancelMove": "Отменить перенос",
  "workspace.openAtNew": "Открыть по новому адресу",
  "workspace.opening": "Открытие {url}…",
  "workspace.movedHint":
    "Этот сервер переехал на {url}. Он показывает только то, что было на момент переноса, и ничего не меняет. Ваш ключ работает там: откройте сервер по новому адресу.",
  "workspace.movingHint": "Этот сервер переносится на другую машину и пока ничего не меняет.",
  "workspace.movingHintAdmin":
    "Этот сервер переносится на другую машину и пока ничего не меняет. Если перенос не завершился, отмените его, чтобы снова управлять всем здесь.",
  "workspace.removeTitle": "Удалить вход",
  "workspace.removeText": "Удалить вход {name} ({url}) из приложения вместе с ключом? На сервере ничего не изменится.",
  "workspace.removeBusy": "Удаление входа…",
  "workspace.cancelMoveText":
    "Снова передать управление всем этому серверу? Делайте это, только если никакой другой сервер не принял управление: два сервера, управляющие одними и теми же узлами, мешают друг другу.",
  "workspace.cancelMoveBusy": "Отмена переноса…",
  "workspace.addTitle": "Добавить сервер",
  "workspace.addHint":
    "Войдите в уже работающий vpn-server или установите новый: на свою машину по SSH или на новый сервер в Oracle Cloud.",
  "workspace.logInToServer": "Войти на сервер",
  "workspace.createNew": "Создать новый сервер",
  "workspace.updateServer": "Обновить vpn-server",

  "workspace.login.server": "Сервер",
  "workspace.login.supporting": "Откройте уже работающий vpn-server с API-ключом, выданным вашему аккаунту.",
  "workspace.login.urlLabel": "URL сервера",
  "workspace.login.keyLabel": "API-ключ",
  "workspace.login.logIn": "Войти",
  "workspace.login.useHttps": "Используйте адрес https://",
  "workspace.login.fullAddress": "Введите полный адрес, например https://203.0.113.10:8443",

  "workspace.source.release": "Релиз на GitHub",
  "workspace.source.url": "Свой URL",
  "workspace.source.binary": "Бинарный файл",
  "workspace.source.version": "Версия",
  "workspace.source.thisVersion": "{tag} (версия этого приложения)",
  "workspace.source.prerelease": "{tag} (предварительный релиз)",
  "workspace.source.noRelease": "На GitHub ещё не опубликовано ни одного релиза vpn-server",
  "workspace.source.loading": "Загрузка релизов с GitHub…",
  "workspace.source.refresh": "Обновить список релизов",
  "workspace.source.binaryUrl": "URL бинарного файла",
  "workspace.source.binaryUrlHint":
    "Бинарный файл vpn-server или архив .tar.gz с ним. {arch} заменяется на x86_64 или aarch64.",
  "workspace.source.sha256Hint": "Скачанного файла. Оставьте пустым, чтобы пропустить проверку.",
  "workspace.source.urlEmpty": "Введите URL бинарного файла vpn-server",
  "workspace.source.urlSpaces": "В URL не должно быть пробелов",
  "workspace.source.urlScheme": "Используйте адрес https:// или http://",
  "workspace.source.urlFull": "Введите полный адрес",
  "workspace.source.urlExample": "Введите полный адрес, например https://example.com/vpn-server-{arch}",
  "workspace.source.sha256Bad": "SHA-256 состоит из 64 шестнадцатеричных цифр",
  "workspace.source.apiPort": "Порт API",
  "workspace.source.addNode": "Управлять этой машиной как узлом",
  "workspace.source.addNodeSupporting": "Добавить её в сеть, чтобы устанавливать на неё VPN-протоколы",

  "workspace.create.where": "Где установить",
  "workspace.create.ssh": "Существующая машина",
  "workspace.create.cloud": "Новый облачный сервер",
  "workspace.create.machine": "Машина",
  "workspace.create.button": "Создать сервер",
  "workspace.create.busy": "Установка vpn-server на {host}…",
  "workspace.create.cloudBusy": "Установка vpn-server в Oracle Cloud…",
  "workspace.create.oracleAccount": "Аккаунт Oracle Cloud",
  "workspace.create.server": "Сервер",
  "workspace.create.serverSupporting":
    "При первой загрузке сервер защищает себя, прежде чем на него можно будет войти: SSH только по ключам, на случайном порту, под новым пользователем-администратором; файрвол, отбрасывающий всё, кроме SSH, порта API и портов ниже; fail2ban. Он сообщает свой ключ хоста SSH через Oracle Cloud, поэтому приложение доверяет ему без вопросов. Создание и установка занимают 5–15 минут.",
  "workspace.create.name": "Имя",
  "workspace.create.size": "Размер",
  "workspace.create.openPorts": "Открытые порты (помимо API)",
  "workspace.create.keepProvider": "Хранить облачный аккаунт Oracle Cloud на сервере",
  "workspace.create.keepProviderSupporting":
    "Чтобы арендовать новые серверы как узлы на странице «Сеть» и менять файрвол этой машины",

  "workspace.move.title": "Перенос сервера",
  "workspace.move.ok": "Перенести",
  "workspace.move.textKeep":
    "Установить vpn-server на {host} и перенести туда {name}? Сервер по адресу {url} сначала замораживается и с этого момента ничего не меняет. Все аккаунты сохранят свои ключи, но ссылки подписки получат новый адрес.",
  "workspace.move.textRemove":
    "Установить vpn-server на {host} и перенести туда {name}? Сервер по адресу {url} сначала замораживается, а затем удаляется со своей машины. Все аккаунты сохранят свои ключи, но ссылки подписки получат новый адрес.",
  "workspace.move.textRemoveNode":
    "Установить vpn-server на {host} и перенести туда {name}? Сервер по адресу {url} сначала замораживается, а затем удаляется со своей машины вместе с VPN-протоколами узла {node}. Все аккаунты сохранят свои ключи, но ссылки подписки получат новый адрес.",
  "workspace.move.busy": "Перенос сервера на {host}…",
  "workspace.move.newMachine": "Новая машина",
  "workspace.move.newMachineSupporting":
    "vpn-server устанавливается туда по SSH, как для нового сервера; данные для входа используются только для этого и не сохраняются. Узлы, пользователи VPN, аккаунты с их ключами и подписками, облачные аккаунты и DNS-провайдеры переносятся туда; сами узлы не меняются.",
  "workspace.move.replace": "Заменить то, что там есть",
  "workspace.move.replaceSupporting":
    "Если на новой машине работает vpn-server со своими узлами или аккаунтами, заменить их",
  "workspace.move.oldMachine": "Старая машина",
  "workspace.move.oldMachineSupporting":
    "Сейчас сервер управляет машиной, на которой работает, как узлом {node}. Для нового сервера это просто ещё одна машина: подключитесь к ней по SSH, чтобы сохранить её протоколы и пользователей VPN, или забудьте их.",
  "workspace.move.oldSsh": "Управлять по SSH",
  "workspace.move.oldForget": "Забыть",
  "workspace.move.afterwards": "После переноса",
  "workspace.move.removeOld": "Удалить vpn-server со старой машины",
  "workspace.move.removeOldSupporting":
    "Его служба, бинарный файл и данные (с хранившимися ключами) удаляются после завершения переноса. Сообщите новый адрес другим аккаунтам сами.",
  "workspace.move.removeOldSupportingForget":
    "Его служба, бинарный файл и данные (с хранившимися ключами) удаляются после завершения переноса, а вместе с ними и VPN-протоколы узла {node}, которые больше никому не нужны. Сообщите новый адрес другим аккаунтам сами.",
  "workspace.move.removeOldSupportingKeep":
    "Его служба, бинарный файл и данные (с хранившимися ключами) удаляются после завершения переноса; VPN-протоколы узла {node} остаются для нового сервера. Сообщите новый адрес другим аккаунтам сами.",
  "workspace.move.keepOldSupporting":
    "Он продолжит работать только для чтения: покажет другим аккаунтам, куда переехал («Открыть по новому адресу»), и будет отдавать подписки в прежнем виде. Остановите его, когда все переключатся.",
  "workspace.move.button": "Перенести сервер",

  "workspace.version.tooOld": "Слишком старый, чтобы обновляться самостоятельно",
  "workspace.version.tooOldHint":
    "Обновите его один раз по SSH: приложение заменит бинарный файл и перезапустит службу; ключи и все данные сохранятся. После этого он будет обновляться сам — отсюда или автоматически.",
  "workspace.version.overSsh": "Обновить по SSH",
  "workspace.version.installing": "Установка {version}…",
  "workspace.version.installingLabel": "Установка {version}",
  "workspace.version.outChecked": "Вышла {version} · проверено {date}",
  "workspace.version.outNotChecked": "Вышла {version} · ещё не проверялось",
  "workspace.version.upToDateChecked": "Актуальная версия · проверено {date}",
  "workspace.version.upToDateNotChecked": "Актуальная версия · ещё не проверялось",
  "workspace.version.checked": "Проверено {date}",
  "workspace.version.notChecked": "Ещё не проверялось",
  "workspace.version.title": "Обновление vpn-server",
  "workspace.version.text":
    "Обновить {name} с {from} до {to}? Сервер скачает обновление с GitHub, проверит его и перезапустится: несколько секунд он не будет отвечать. VPN-подключения это не затронет.",
  "workspace.version.ok": "Обновить",
  "workspace.version.busy": "Обновление vpn-server до {version}…",
  "workspace.version.available": "Доступно обновление",
  "workspace.version.auto": "Обновлять автоматически",
  "workspace.version.autoSupporting":
    "Проверять наличие нового релиза каждый час и сразу устанавливать его; сервер перезапускается на несколько секунд",
  "workspace.version.autoOn": "Включение автоматических обновлений…",
  "workspace.version.autoOff": "Отключение автоматических обновлений…",
  "workspace.version.check": "Проверить обновления",
  "workspace.version.checking": "Поиск новой версии…",
  "workspace.version.updateTo": "Обновить до {version}",

  "workspace.ssh.textVersion":
    "Заменить vpn-server {from} на {host} версией {to} и перезапустить его службу? Ключи и все данные сохранятся; несколько секунд он не будет отвечать.",
  "workspace.ssh.textUrl":
    "Заменить vpn-server {from} на {host} бинарным файлом по этому URL и перезапустить его службу? Ключи и все данные сохранятся; несколько секунд он не будет отвечать.",
  "workspace.ssh.busy": "Обновление vpn-server на {host}…",
  "workspace.ssh.machine": "Машина",
  "workspace.ssh.machineSupporting":
    "Машина, на которой работает {name}, установленный этим приложением (служба systemd vpn-server). Данные для входа используются только для этого и не сохраняются.",

  "workspace.tunnel.connecting": "Подключение…",
  "workspace.tunnel.connected": "Подключено",
  "workspace.tunnel.notConnected": "Не подключено",
  "workspace.tunnel.connect": "Подключиться",
  "workspace.tunnel.disconnect": "Отключиться",
  "workspace.tunnel.through": "Подключаться через",
  "workspace.tunnel.ping": "{ms} мс",
  "workspace.tunnel.noAnswer": "Нет ответа",
  "workspace.tunnel.pinging": "Измерение пинга…",
  "workspace.tunnel.fastest": "Подключиться к самому быстрому",

  "workspace.speed.title": "Тест скорости",
  "workspace.speed.direct": "Измеряет скорость интернета этого устройства: через VPN, когда подключитесь.",
  "workspace.speed.throughVpn": "Измеряет скорость через ваше VPN-подключение.",
  "workspace.speed.ping": "Пинг",
  "workspace.speed.download": "Загрузка",
  "workspace.speed.upload": "Выгрузка",
  "workspace.speed.run": "Запустить тест скорости",
  "workspace.speed.running": "Тестирование…",
  "workspace.speed.failed": "Тест скорости не удался: {error}",

  "workspace.install.title": "Установка",
  "workspace.install.ok": "Установить",
  "workspace.install.awgText":
    "Установить {label} на узел {node} и перезаписать конфигурацию его интерфейса по этим настройкам? Существующие пиры сохранятся.",
  "workspace.install.awgTextPath":
    "Установить {label} на узел {node} и перезаписать конфигурацию его интерфейса {path} по этим настройкам? Существующие пиры сохранятся.",
  "workspace.install.text":
    "Установить {label} на узел {node} и заменить его серверную конфигурацию этой? Существующие пользователи входящих подключений, у которых тег и протокол не меняются, сохранятся.",
  "workspace.install.textPath":
    "Установить {label} на узел {node} и заменить его серверную конфигурацию {path} этой? Существующие пользователи входящих подключений, у которых тег и протокол не меняются, сохранятся.",
  "workspace.install.busy": "Установка {label} на {node}…",
  "workspace.install.backend": "Бэкенд",
  "workspace.install.location": "Место установки",
  "workspace.install.xrayInstance": "Экземпляр xray",
  "workspace.install.xrayConfig": "Путь к конфигурации xray",
  "workspace.install.awgInterface": "Интерфейс AmneziaWG",
  "workspace.install.singBoxConfig": "Путь к конфигурации sing-box",
  "workspace.install.interfaceSettings": "Настройки интерфейса (JSON)",
  "workspace.install.serverConfig": "Серверная конфигурация (JSON)",
  "workspace.install.autoReality": "Выбирать сайт REALITY автоматически",
  "workspace.install.autoRealitySupporting":
    "Узел перебирает известные сайты и выбирает самый быстрый из поддерживающих TLS 1.3 и HTTP/2. При переустановке он сохраняет выбранный ранее сайт, поэтому клиентские ссылки остаются рабочими.",
  "workspace.install.dns": "DNS-серверы",
  "workspace.install.dnsXray":
    "Через запятую: 1.1.1.1, tcp://, https://…/dns-query, quic:// или local. Заменяет dns.servers в конфигурации; исходящие freedom разрешают имена через них. Если пусто, конфигурация не меняется.",
  "workspace.install.dnsSingBox":
    "Через запятую: 1.1.1.1, tcp://, tls://, https://…/dns-query, quic://, h3:// или local. Первый сервер разрешает имена для узла (dns.final и резолвер доменов по умолчанию). Если пусто, конфигурация не меняется.",
  "workspace.install.dnsAwg":
    "IP-адреса через запятую; передаются клиентам как их DNS. Переопределяют dns в настройках; если пусто, они сохраняются.",
  "workspace.install.dnsNaive": "Для naiveproxy не задаётся: Caddy разрешает имена через системный DNS. Оставьте пустым.",
  "workspace.install.button": "Установить на {node}",
};
