use serde::Serialize;
use vpn_api::{AddUserResponse, ClientConfig};
use vpn_i18n::tr;
use vpn_server::api::Account;

use crate::qr;

use super::session::Session;
/// Something to show, copy and maybe scan: a share link with its client config, a
/// subscription URL or an API key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Shown {
    pub title: String,
    pub hint: String,
    pub link_label: String,
    pub link: String,
    /// QR code of `link`, as SVG.
    pub qr: Option<String>,
    pub client_config: Option<String>,
    pub json: Option<String>,
    /// The server address to log in at with an API key.
    pub server: Option<String>,
}

impl Shown {
    /// `text` to copy, with a QR code of it if `qr`.
    pub fn text(title: &str, label: &str, text: &str, hint: &str, qr: bool) -> Self {
        Self {
            title: title.into(),
            hint: hint.into(),
            link_label: label.into(),
            link: text.into(),
            qr: if qr { qr::svg(text) } else { None },
            client_config: None,
            json: None,
            server: None,
        }
    }

    /// A user's share link (with QR code), client config and everything as JSON.
    pub fn client_config(title: &str, config: &AddUserResponse) -> Self {
        let client = config
            .client_config_text()
            .unwrap_or_else(|e| e.to_string());
        let json = serde_json::to_string_pretty(config).unwrap_or_else(|e| e.to_string());
        Self {
            client_config: Some(client),
            json: Some(json),
            ..Self::text(
                title,
                &tr!("Share link"),
                &config.share_string(),
                &tr!(
                    "Scan the QR code or import the link in v2rayNG, v2rayN, Nekobox, Hiddify, \
                     Streisand or a similar client."
                ),
                true,
            )
        }
    }

    pub fn subscription(session: &Session, account: &Account) -> Self {
        Self::text(
            &tr!("Subscription of {}", account.name),
            &tr!("Subscription URL"),
            &session.subscription_url(account),
            &tr!(
                "Add this URL as a subscription in v2rayNG, Hiddify, Nekobox, Streisand or a \
                 similar app. It lists every subscription of the account. Keep it secret."
            ),
            true,
        )
    }

    /// The SSH key of a new cloud server's admin user; `login` is `(user, address, port)` once
    /// the address is known.
    pub fn ssh_key(server: &str, private_key: &str, login: Option<(&str, &str, u16)>) -> Self {
        let file = format!("{server}_ed25519");
        let how = match login {
            Some((user, host, port)) => {
                tr!("Log in with: ssh -i {file} -p {port} {user}@{host}")
            }
            None => tr!(
                "Once it is ready, its node shows the address, port and user to log in with \
                 (ssh -i FILE -p PORT USER@ADDRESS)."
            ),
        };
        Self::text(
            &tr!("SSH key of {server}"),
            &tr!("Private key ({file})"),
            private_key,
            &tr!(
                "The key of the server's admin user (sudo; passwords and root logins are off). \
                 It is shown only this once: save it as {file}, readable only by you \
                 (chmod 600). {how}"
            ),
            false,
        )
    }

    pub fn key(url: &str, account: &str, key: &str) -> Self {
        Self {
            server: Some(url.into()),
            ..Self::text(
                &tr!("API key of {account}"),
                &tr!("API key"),
                key,
                "",
                false,
            )
        }
    }
}
