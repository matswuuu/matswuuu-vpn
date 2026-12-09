import type { forms as en } from "../en/forms";
import type { Messages } from "../types";

export const forms: Messages<typeof en> = {
  "forms.ssh.authKey": "Закрытый ключ",
  "forms.ssh.authPassword": "Пароль",
  "forms.ssh.hostRequired": "Укажите хост",
  "forms.ssh.ipOctet": "Каждая часть IP-адреса — от 0 до 255",
  "forms.ssh.ipLike": "Укажите IP-адрес, например 203.0.113.7",
  "forms.ssh.ipOrDomain": "Укажите IP-адрес или доменное имя",
  "forms.ssh.portRange": "Порт — это число от 0 до 65535",
  "forms.ssh.keyBegin": "Ключ должен начинаться строкой -----BEGIN … PRIVATE KEY-----",
  "forms.ssh.keyEnd": "Ключ должен заканчиваться строкой -----END … PRIVATE KEY-----",
  "forms.ssh.host": "Хост",
  "forms.ssh.hostHint": "IP-адрес или доменное имя",
  "forms.ssh.port": "Порт SSH",
  "forms.ssh.user": "Пользователь",
  "forms.ssh.auth": "Аутентификация",
  "forms.ssh.privateKey": "Закрытый ключ",
  "forms.ssh.privateKeyHint": "Ключ целиком, от -----BEGIN до -----END",
  "forms.ssh.passphrase": "Пароль ключа",
  "forms.ssh.passphraseHint": "Оставьте пустым, если у ключа его нет",
  "forms.ssh.password": "Пароль",
  "forms.ssh.sudo": "Использовать sudo",
  "forms.ssh.sudoSupporting": "Выполнять установку от root через sudo, если пользователь не root",

  "forms.oracle.help":
    "В консоли Oracle Cloud: Profile → API keys → Add API key. Там показаны регион, tenancy, пользователь и отпечаток; вставьте закрытый ключ, который можно там скачать. Пользователю нужны права «manage instance-family» и «manage virtual-network-family» в compartment.",
  "forms.oracle.accountName": "Название аккаунта",
  "forms.oracle.region": "Регион",
  "forms.oracle.tenancy": "OCID tenancy",
  "forms.oracle.user": "OCID пользователя",
  "forms.oracle.fingerprint": "Отпечаток",
  "forms.oracle.privateKey": "Закрытый ключ API",
  "forms.oracle.privateKeyKeep": "Оставьте пустым, чтобы сохранить текущий ключ. Он больше не показывается.",
  "forms.oracle.privateKeyHint": "PEM-ключ целиком, от -----BEGIN до -----END; без шифрования",
  "forms.oracle.compartment": "OCID compartment",
  "forms.oracle.compartmentHint": "По умолчанию: tenancy (корневой compartment)",
  "forms.oracle.subnet": "OCID подсети",
  "forms.oracle.subnetHint":
    "Публичная подсеть. По умолчанию: VCN и подсеть vpn-server, создаваемые при первом использовании",
  "forms.oracle.availabilityDomain": "Домен доступности",
  "forms.oracle.availabilityDomainHint": "По умолчанию: по очереди, пока в одном не найдутся ресурсы",
  "forms.oracle.image": "OCID образа",
  "forms.oracle.imageHint": "По умолчанию: новейший образ Canonical Ubuntu для этой формы",
  "forms.oracle.ubuntuVersion": "Версия Ubuntu",
  "forms.oracle.bootVolume": "Загрузочный том (ГБ)",
  "forms.oracle.bootVolumePlaceholder": "как в образе",

  "forms.moreOptions": "Больше параметров",
  "forms.fewerOptions": "Меньше параметров",

  "forms.firewall.label": "Открытые порты",
  "forms.firewall.hint":
    "По одному правилу на строку: tcp 443, udp 51820-51830, tcp 8080 from 203.0.113.0/24, с необязательной заметкой после #. Весь прочий входящий трафик отбрасывается, поэтому откройте порты устанавливаемых протоколов.",
  "forms.sshSources.label": "SSH разрешён с",
  "forms.sshSources.placeholder": "любых адресов",
  "forms.sshSources.hint":
    "Адреса или блоки CIDR через запятую. Укажите и адрес самого vpn-server, иначе он потеряет доступ.",

  "forms.template.startFrom": "Начать с примера",
  "forms.template.recommended": "{name} (рекомендуется)",
  "forms.template.legacy": "{name} (устаревший: голый TCP)",
  "forms.node": "Узел",
  "forms.protocol": "Протокол",

  "forms.country.label": "Страна",
  "forms.country.placeholder": "определяется",
  "forms.country.hintDetected": "ISO-код, например DE; если пусто — определённая {country}",
  "forms.country.hint": "ISO-код, например DE; если пусто — та, что сообщает узел",
  "forms.country.detect": "Определить",
  "forms.country.detecting": "Определение местоположения {name}…",

  "forms.mode.existing": "Существующая машина",
  "forms.mode.cloud": "Новый облачный сервер",
  "forms.mode.label": "Где находится узел",

  "forms.dns.needProvider":
    "Чтобы зарегистрировать DNS-имя для узла, сначала добавьте DNS-провайдер (Cloudflare или Namecheap) на vpn-server.",
  "forms.dns.addProvider": "Добавить DNS-провайдер",
  "forms.dns.register": "Зарегистрировать DNS-имя",
  "forms.dns.registerSupporting": "A-запись в {provider}, указывающая на узел; ссылки клиентов будут использовать имя",
  "forms.dns.name": "DNS-имя",
  "forms.dns.nameHint": "Полное имя в домене, который есть у провайдера",
  "forms.dns.ip": "Адрес записи",
  "forms.dns.ipPlaceholder": "адрес узла",
  "forms.dns.ipHintRequired": "Публичный IPv4-адрес машины vpn-server",
  "forms.dns.ipHint": "IPv4; оставьте пустым для адреса узла",

  "forms.cloud.addAccount": "Добавить аккаунт",
  "forms.cloud.needAccount":
    "vpn-server арендует сервер в вашем аккаунте Oracle Cloud, защищает его при первой загрузке (SSH только по ключам на случайном порту, файрвол, fail2ban) и добавляет как узел. Сначала добавьте аккаунт.",
  "forms.cloud.about":
    "vpn-server арендует сервер, защищает его при первой загрузке (SSH только по ключам на случайном порту, файрвол, fail2ban) и добавляет как узел. Это занимает несколько минут; тем временем сервер виден на странице «Сеть».",
  "forms.cloud.account": "Облачный аккаунт",
  "forms.cloud.name": "Имя",
  "forms.cloud.size": "Размер",
  "forms.cloud.adminUser": "Администратор",
  "forms.cloud.sshPort": "Порт SSH",
  "forms.cloud.sshPortPlaceholder": "случайный",

  "forms.node.creating": "Создание {name}…",
  "forms.node.saving": "Сохранение узла {name}…",
  "forms.node.forgetting": "Удаление ключа хоста…",
  "forms.node.addTitle": "Добавить узел",
  "forms.node.editTitle": "Изменить узел",
  "forms.node.createServer": "Создать сервер",
  "forms.node.name": "Имя",
  "forms.node.local": "Сама машина vpn-server",
  "forms.node.publicAddress": "Публичный адрес",
  "forms.node.publicAddressPlaceholder": "необязательно",
  "forms.node.limit": "Лимит трафика (ГБ)",
  "forms.node.limitHint": "Общий для всех, кто использует этот узел; пусто — без ограничения",
  "forms.node.hostKey": "Доверенный ключ хоста",
  "forms.node.forgetHostKey": "Забыть ключ хоста",

  "forms.firewallEditor.updating": "Обновление файрвола {name}…",
  "forms.firewallEditor.title": "Файрвол {name}",
  "forms.firewallEditor.apply": "Применить",
  "forms.firewallEditor.hint":
    "SSH (порт {port}) открыт всегда. Правила заменяют текущие в собственном файрволе сервера; если он их не примет, ничего не изменится.",
  "forms.firewallEditor.hintProvider":
    "SSH (порт {port}) открыт всегда. Правила заменяют текущие в собственном файрволе сервера и в {provider}; ничего не меняется, если их не примут оба.",
};
