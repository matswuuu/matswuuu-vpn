// `ru`: the speed test page.
import type { speedtest as en } from "../en/speedtest";
import type { Messages } from "../types";

export const speedtest: Messages<typeof en> = {
  "speedtest.title": "Скорость",
  "speedtest.direct": "Измеряет скорость интернета этого устройства: через VPN, когда подключитесь.",
  "speedtest.throughVpn": "Измеряет скорость через ваше VPN-подключение.",
  "speedtest.ping": "Пинг",
  "speedtest.download": "Загрузка",
  "speedtest.upload": "Выгрузка",
  "speedtest.run": "Запустить тест скорости",
  "speedtest.again": "Повторить тест",
  "speedtest.running": "Тестирование…",
  "speedtest.failed": "Тест скорости не удался: {error}",
  "speedtest.results": "Результаты",
  "speedtest.viaVpn": "Через {label}",
  "speedtest.viaDirect": "Без VPN",
  "speedtest.ms": "мс",
  "speedtest.mbps": "Мбит/с",
};
