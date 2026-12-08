use super::*;

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.clone().next() == Some('[') {
                chars.next();
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

const JSON: &str = r#"{
  "inbounds": [
    {
      "tag": "vless-xhttp",
      "port": 443,
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "sniffing": { "enabled": true, "routeOnly": false, "metadataOnly": null },
      "extra": { "name": "x\"y", "path": "\\", "snowman": "☃", "ratio": -1.5e3 }
    }
  ]
}"#;

const CONF: &str = "\
# AmneziaWG interface
[Interface]
PrivateKey = <hidden>
Address = 10.8.0.1/24, fd00::1/64
Jc = 4
Jmin = 40

# a peer
[Peer]
PublicKey = <hidden>
AllowedIPs = 10.8.0.2/32, fd00::2/128
PersistentKeepalive = 25
";

#[test]
fn format_detection() {
    assert_eq!(Format::detect(JSON), Format::Json);
    assert_eq!(Format::detect(" [1,2,3]"), Format::Json);
    assert_eq!(Format::detect(r#"["a=b", "c"]"#), Format::Json);
    assert_eq!(Format::detect("[Interface]\nPrivateKey = x"), Format::Ini);
    assert_eq!(Format::detect("[Peer]\nPublicKey = x"), Format::Ini);
    assert_eq!(Format::detect(CONF), Format::Ini);
    assert_eq!(Format::detect("PrivateKey = x\nPublicKey = y"), Format::Ini);
    assert_eq!(
        Format::detect("vless://uuid@host:443?security=reality#name"),
        Format::Link
    );
    assert_eq!(
        Format::detect("naive+https://user:pass@host#n"),
        Format::Link
    );
    assert_eq!(Format::detect("vmess://aGVsbG8=+/x="), Format::Link);
    assert_eq!(Format::detect("hello world"), Format::Text);
    assert_eq!(Format::detect(""), Format::Text);
}

#[test]
fn json_is_colored_and_reproduces_input() {
    let colored = colorize(JSON, true);
    assert_ne!(colored, JSON);
    assert_eq!(strip_ansi(&colored), JSON);
    // Keys, strings, numbers, booleans, null, punctuation all get color.
    assert!(colored.contains("\x1b[36m\"inbounds\"\x1b[0m")); // key
    assert!(colored.contains("\x1b[32m\"vless\"\x1b[0m")); // string value
    assert!(colored.contains("\x1b[33m443\x1b[0m")); // number
    assert!(colored.contains("\x1b[33m-1.5e3\x1b[0m")); // number
    assert!(colored.contains("\x1b[35mtrue\x1b[0m")); // bool
    assert!(colored.contains("\x1b[35mfalse\x1b[0m")); // bool
    assert!(colored.contains("\x1b[35mnull\x1b[0m")); // null
    assert!(colored.contains("\x1b[90m{\x1b[0m")); // punctuation
    assert!(colored.contains("\x1b[32m\"x\\\"y\"\x1b[0m")); // escaped quote inside string
    assert!(colored.contains("\x1b[32m\"☃\"\x1b[0m")); // unicode
}

#[test]
fn ini_is_colored_and_reproduces_input() {
    let colored = colorize(CONF, true);
    assert_ne!(colored, CONF);
    assert_eq!(strip_ansi(&colored), CONF);
    assert!(colored.contains("\x1b[1;36m[Interface]\x1b[0m")); // section
    assert!(colored.contains("\x1b[1;36m[Peer]\x1b[0m"));
    assert!(colored.contains("\x1b[36mPrivateKey \x1b[0m")); // key keeps spacing
    assert!(colored.contains("\x1b[90m=\x1b[0m")); // punctuation
    assert!(colored.contains("\x1b[32m <hidden>\x1b[0m")); // value keeps leading space
    assert!(colored.contains("\x1b[90m# AmneziaWG interface\x1b[0m")); // comment
    assert!(colored.contains("\x1b[90m# a peer\x1b[0m"));
    // `;` comments accepted
    let semicolon = colorize_as("; note\n[X]\na = b", Format::Ini, true);
    assert!(semicolon.contains("\x1b[90m; note\x1b[0m"));
}

#[test]
fn ini_crlf_and_equals_in_values() {
    let text = "[Interface]\r\nPrivateKey = abc=\r\n\r\n[Peer]\r\nPublicKey = x\r\n";
    let colored = colorize(text, true);
    assert_eq!(strip_ansi(&colored), text);
}

#[test]
fn links_are_colored_and_reproduce_input() {
    let link = "vless://uuid@example.com:443?security=reality&sni=example.com&fp=chrome#my%20name";
    let colored = colorize(link, true);
    assert_ne!(colored, link);
    assert_eq!(strip_ansi(&colored), link);
    assert!(colored.contains("\x1b[36mvless\x1b[0m")); // scheme
    assert!(colored.contains("\x1b[90m://\x1b[0m"));
    assert!(colored.contains("\x1b[32muuid@example.com:443\x1b[0m")); // target
    assert!(colored.contains("\x1b[90m?\x1b[0m"));
    assert!(colored.contains("\x1b[36msecurity\x1b[0m")); // query key
    assert!(colored.contains("\x1b[32mreality\x1b[0m")); // query value
    assert!(colored.contains("\x1b[90m&\x1b[0m"));
    assert!(colored.contains("\x1b[90m#\x1b[0m"));
    assert!(colored.contains("\x1b[32mmy%20name\x1b[0m")); // fragment

    // vmess payloads are base64, not URL parts; slashes and `=` are preserved.
    let vmess = "vmess://aGVsbG8=+/w==";
    let colored = colorize(vmess, true);
    assert_eq!(strip_ansi(&colored), vmess);
}

#[test]
fn plain_text_is_untouched_either_way() {
    let text = "hello world\nnothing to see here";
    assert_eq!(colorize(text, true), text);
    assert_eq!(colorize(JSON, false), JSON);
    assert_eq!(colorize(CONF, false), CONF);
    assert_eq!(colorize("", true), "");
}

#[test]
fn explicit_format_and_text_format() {
    let ini = "a = b\nc = d";
    let colored = colorize_as(ini, Format::Ini, true);
    assert_eq!(strip_ansi(&colored), ini);
    let plain = colorize_as(JSON, Format::Text, true);
    assert_eq!(plain, JSON);
}

#[test]
fn color_choice() {
    // NO_COLOR only matters for Auto; explicit choices win.
    // (Environment can't be changed safely in tests; just check the explicit arms.)
    assert!(color_enabled(ColorChoice::Always));
    assert!(!color_enabled(ColorChoice::Never));
}
