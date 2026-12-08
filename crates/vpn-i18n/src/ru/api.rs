//! Messages of api.
pub(crate) static ENTRIES: &[(&str, &str)] = &[
    ("AmneziaWG can only be A of an amneziawg connector, not an end of a {} one", "AmneziaWG может быть только концом A коннектора amneziawg, а не концом коннектора типа {}"),
    ("amneziawg connector: A (AmneziaWG) and B (sing-box or xray) must be the same server", "коннектор amneziawg: A (AmneziaWG) и B (sing-box или xray) должны быть на одном сервере"),
    ("DNS servers are not set on naiveproxy: Caddy resolves with the system's", "DNS-серверы для naiveproxy не задаются: Caddy разрешает имена через системный DNS"),
    ("a naive user can't be a sing-box exit: the entry's sing-box has no naive outbound; use another inbound of the exit", "пользователь naive не может быть выходом sing-box: у sing-box на входе нет исходящего naive; используйте другой inbound выхода"),
    ("a naive user can't be a sing-box exit; use an xray or sing-box protocol", "пользователь naive не может быть выходом sing-box; используйте протокол xray или sing-box"),
    ("an AmneziaWG user can't be a sing-box exit; use an xray or sing-box protocol", "пользователь AmneziaWG не может быть выходом sing-box; используйте протокол xray или sing-box"),
    ("an amneziawg connector ends at sing-box or xray (B), not {b}", "коннектор amneziawg заканчивается на sing-box или xray (B), а не на {b}"),
    ("an amneziawg connector needs A and B on the same server: the clients' packets are routed into a tun there", "коннектору amneziawg нужны A и B на одном сервере: пакеты клиентов направляются туда в tun"),
    ("an amneziawg connector starts at AmneziaWG (A), not {a}", "коннектор amneziawg начинается на AmneziaWG (A), а не на {a}"),
    ("connector settings: {e}", "настройки коннектора: {e}"),
    ("no server host configured for {0}: set it in the manager config or pass an address", "для {0} не задан адрес сервера: укажите его в конфигурации менеджера или передайте адрес"),
    ("{kind} connector: B's host is unknown; set \"address\"", "коннектор {kind}: адрес B неизвестен; задайте \"address\""),
    ("ok {protocol} config: REALITY borrows the handshake of the own site {}", "ok конфигурация {protocol}: REALITY заимствует рукопожатие собственного сайта {}"),
    ("self-steal REALITY is for xray and sing-box", "self-steal REALITY доступен только для xray и sing-box"),
    ("lint checks xray and sing-box configs", "lint проверяет конфигурации xray и sing-box"),
    ("a warp connector runs on xray or sing-box (A), not AmneziaWG", "коннектор warp работает на xray или sing-box (A), а не на AmneziaWG"),
];
