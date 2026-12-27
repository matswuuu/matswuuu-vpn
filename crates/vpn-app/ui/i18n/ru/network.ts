import type { network as en } from "../en/network";
import type { Messages } from "../types";

export const network: Messages<typeof en> = {
  "network.addNode": "Добавить узел",
  "network.emptyCloud": "Узлов пока нет. Добавьте машину по SSH или арендуйте облачный сервер.",
  "network.empty": "Узлов пока нет. Добавьте машину по SSH.",
  "network.cloudAndDns": "Облако и DNS",

  "network.forgetTitle": "Забыть коннектор",
  "network.forgetText":
    "Убрать {name} ({subtitle}) с карты? Его забудет только vpn-server: оба узла сохранят то, что он добавил в их конфигурации, поэтому трафик будет идти так же, пока протоколы не переустановят.",
  "network.forgetOk": "Забыть",
  "network.forgetting": "Удаление {name} с карты…",

  "network.hintChooseInput": "Выберите вход для {place}. Esc — отмена.",
  "network.hintChooseOutput": "Выберите выход для {place}. Esc — отмена.",
  "network.hintNarrow": "Нажмите на узел, чтобы управлять им. Тяните от выхода ко входу, чтобы соединить.",
  "network.hintWide": "Нажмите на узел, чтобы управлять им. Тяните от выхода ко входу, чтобы соединить. Ctrl + прокрутка — масштаб.",

  "network.thisServer": "Этот сервер",
  "network.cloudServer": "Облачный сервер",
  "network.nodeLabel": "Узел {name}",
  "network.nodeHeadTitle": "{subtitle}",
  "network.manageNode": "Управление: {name}",
  "network.nothingInstalled": "Ничего не установлено",
  "network.outputLabel": "Выход {node} · {protocol}",
  "network.inputLabel": "Вход {node} · {protocol}",
  "network.outputTitle": "Выход",
  "network.inputTitle": "Вход",
  "network.users": {
    one: "{count} пользователь",
    few: "{count} пользователя",
    many: "{count} пользователей",
    other: "{count} пользователя",
  },

  "network.routeTitle": "{entry} → {exit} ({tag})",
  "network.routeTitleDefault": "{entry} → {exit} ({tag}), по умолчанию",
  "network.routeDefault": "{country} · по умолчанию",

  "network.map": "Карта",
  "network.zoomIn": "Увеличить",
  "network.zoomOut": "Уменьшить",
  "network.fit": "Вписать в экран",
  "network.arrange": "Расставить автоматически",
  "network.providers": "Облачные и DNS-провайдеры",
  "network.connector": "Коннектор",
  "network.reinstall": "Переустановить",
  "network.forget": "Забыть",

  "network.device.title": "Это устройство",
  "network.device.headTitle": "Как подключаются устройства этого аккаунта",
  "network.device.manage": "Настроить подключение этого устройства",
  "network.device.connections": {
    one: "{count} подключение",
    few: "{count} подключения",
    many: "{count} подключений",
    other: "{count} подключения",
  },
  "network.device.outputLabel": "Выход этого устройства",
  "network.device.outputTitle": "Подключить к протоколу, на котором у вас есть подписка",
  "network.device.hintChoose": "Выберите вход протокола, на котором у вас есть подписка. Esc — отмена.",
  "network.device.connection": "Подключение этого устройства",
  "network.device.menuHint":
    "Способы, которыми подключаются устройства этого аккаунта; их показывает Главная. Протяните связь от «Это устройство» к протоколу, на котором у вас есть подписка, или добавьте здесь.",
  "network.device.none": "Пока нет: добавьте подключение, чтобы подключаться с Главной.",
  "network.device.edit": "Изменить {name}",
  "network.device.editOnMap": "Изменить на карте сети",
  "network.device.newConnection": "Новое подключение",
  "network.device.newTitle": "Новое подключение",
  "network.device.editTitle": "Подключение {name}",
  "network.device.hint":
    "Хранится на vpn-server для вашего аккаунта, поэтому через него может подключиться любое ваше устройство.",
  "network.device.addTo": "Добавить в",
  "network.device.name": "Название",
  "network.device.mode": "Как подключаться",
  "network.device.simple": "Одна подписка",
  "network.device.split": "Раздельная маршрутизация",
  "network.device.simpleHint": "Весь трафик идёт через одну подписку, ядром её протокола.",
  "network.device.through": "Подписка",
  "network.device.splitHint":
    "sing-box на устройстве: частные адреса и сайты Региона идут напрямую, остальное — через выход в стране назначения, иначе через выход по умолчанию.",
  "network.device.splitUnsupported":
    "Это устройство не может подключаться с раздельной маршрутизацией (нужен sing-box); другие ваши устройства могут.",
  "network.device.noSubscriptions": "У вас пока нет подписок: сначала добавьте её в разделе «Аккаунты».",
  "network.device.splitName": "Раздельная маршрутизация",
  "network.device.saving": "Сохранение {name}…",
  "network.device.remove": "Удалить подключение",
  "network.device.removeTitle": "Удалить подключение",
  "network.device.removeText":
    "Удалить {name}? Ваши устройства больше не смогут подключаться через него; подписки останутся.",
  "network.device.removing": "Удаление {name}…",
};
