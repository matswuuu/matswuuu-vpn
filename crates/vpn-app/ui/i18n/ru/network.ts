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
};
