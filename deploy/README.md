# Running Kasiru as a service

## Docker

```bash
docker build -t kasiru:0.2.0 .
docker run -d --name kasiru -p 127.0.0.1:8081:8081 -v kasiru-data:/data kasiru:0.2.0
```

The volume holds everything that is yours: `/data/conf` (`kasiru.json`, `env`, `entities.json`) and `/data/state` (tokens,
quotas, audit). The process runs as uid 10001, which must own both. Inside a container set `"listen": "0.0.0.0:8081"` and give
every client a key. Publish the port on a private address only. To go back, start the previous image on the same volume.

## Without Docker

Both templates expect the package installed into a virtualenv (`VENV`) and the config in `~/.config/kasiru`.

## macOS (launchd)

```bash
sed -e "s#{{VENV}}#$HOME/.venv-kasiru#g" -e "s#{{HOME}}#$HOME#g" deploy/org.kasiru.gateway.plist.template \
  > ~/Library/LaunchAgents/org.kasiru.gateway.plist
launchctl load ~/Library/LaunchAgents/org.kasiru.gateway.plist
tail -f ~/Library/Logs/kasiru.log
```

## Linux (systemd --user)

```bash
sed -e "s#{{VENV}}#$HOME/.venv-kasiru#g" deploy/kasiru.service.template > ~/.config/systemd/user/kasiru.service
systemctl --user daemon-reload && systemctl --user enable --now kasiru
journalctl --user -u kasiru -f
```

## Behind a reverse proxy

Kasiru checks client keys itself, so a proxy is optional. If you terminate TLS or expose it on a LAN, keep `listen`
on `127.0.0.1` and proxy to it; do not strip the `Authorization` header. A proxy on the same
machine makes every caller look like loopback, so give every client a key and leave `trust_localhost` off. Do not let the
proxy write request bodies to its log.

## Backups

`~/.config/kasiru/` (config, keys, dictionary) and `~/.local/state/kasiru/` (tokens, quotas, cache, audit). The token
table is the file that turns pseudonyms back into people: back it up encrypted and nowhere else.
