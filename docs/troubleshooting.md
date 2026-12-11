# Troubleshooting

- **`ssh user@host failed (code 255)`**: SSH itself failed (unreachable host,
  rejected key, unknown host key). Run `ssh user@host` by hand once to check
  access and accept the host key.
- **`sudo: a password is required`**: `--sudo` uses `sudo -n`. Log in as root
  or set up passwordless sudo for the SSH user.
- **`no server host configured`**: pass `--host`. This happens when running
  locally or when `--ssh` is an alias rather than an IP or domain.
- **`xray run -test failed`**: xray rejected the settings file. The live
  config was left untouched, and the error shows xray's message.
- **`backend xray is not installed`**: run `xray install` first (likewise
  `sing-box install`).
- **`sing-box check failed`**: sing-box rejected the config; the live one was
  left untouched. sing-box rejects unknown fields, so check field names.
- **Clients connect but get no traffic**: check that the inbound port is open
  in the server's firewall or your cloud provider's security group.
