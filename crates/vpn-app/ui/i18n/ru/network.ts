import type { network as en } from "../en/network";
import type { Messages } from "../types";

export const network: Messages<typeof en> = {
  "network.addNode": "Добавить узел",
  "network.emptyCloud":
    "Узлов пока нет. Добавьте свою машину по адресу и SSH-ключу или паролю либо арендуйте новый облачный сервер. Затем нажмите на узел, чтобы установить на него протокол, и соедините узлы здесь.",
  "network.empty":
    "Узлов пока нет. Добавьте узел по адресу и SSH-ключу или паролю — vpn-server подключится к нему. Затем нажмите на узел, чтобы установить на него протокол, и соедините узлы здесь.",
  "network.cloudAndDns": "Облако и DNS",

  "network.forgetTitle": "Забыть коннектор",
  "network.forgetText":
    "Убрать {name} ({subtitle}) с карты? Его забудет только vpn-server: оба узла сохранят то, что он добавил в их конфигурации, поэтому трафик будет идти так же, пока протоколы не переустановят.",
  "network.forgetOk": "Забыть",
  "network.forgetting": "Удаление {name} с карты…",

  "network.hintChooseInput": "Теперь выберите вход (слева), к которому подключить {place}. Esc — отмена.",
  "network.hintChooseOutput": "Теперь выберите выход (справа), к которому подключить {place}. Esc — отмена.",
  "network.hintNarrow":
    "Нажмите на узел, чтобы управлять им. Перетащите от выхода (справа) ко входу (слева), чтобы соединить два протокола.",
  "network.hintWide":
    "Нажмите на узел, чтобы управлять им и устанавливать протоколы. Перетащите от выхода протокола (справа) ко входу другого (слева): трафик из первого пойдёт дальше через второй. Карточки можно перетаскивать; прокрутка двигает карту, Ctrl + прокрутка меняет масштаб.",

  "network.thisServer": "Этот сервер",
  "network.cloudServer": "Облачный сервер",
  "network.nodeLabel": "Узел {name}",
  "network.nodeHeadTitle":
    "{subtitle}\nНажмите, чтобы управлять узлом и устанавливать протоколы; перетащите, чтобы переместить.",
  "network.manageNode": "Управление: {name}",
  "network.nothingInstalled": "Ничего не установлено",
  "network.outputLabel": "Выход {node} · {protocol}",
  "network.inputLabel": "Вход {node} · {protocol}",
  "network.outputTitle": "Выход: перетащите ко входу, чтобы направить этот трафик дальше",
  "network.inputTitle": "Вход: перетащите к выходу, чтобы принимать его трафик",
  "network.users": {
    one: "{count} пользователь",
    few: "{count} пользователя",
    many: "{count} пользователей",
    other: "{count} пользователя",
  },

  "network.routeTitle": "Раздельная маршрутизация {entry} → {exit} ({tag}). Нажмите, чтобы изменить.",
  "network.routeTitleDefault":
    "Раздельная маршрутизация {entry} → {exit} ({tag}), выходной узел по умолчанию. Нажмите, чтобы изменить.",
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
};
