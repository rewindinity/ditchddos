# First-run setup

The three ways to answer the first-run questions, and how to recover the panel account.

Back to the [ditchddos-l7 README](../README.md).

A first start without `config.json` runs the setup before anything else binds:

- **On a terminal** it asks in the console.
- **Without one**, as under systemd, it serves a browser wizard on `0.0.0.0:8998` with a self-signed
  certificate. The URL and the certificate's fingerprint are in the journal; the page asks for the
  one-time token in `/etc/ditchddos/setup-token`, which stays out of the journal. Once finished, the
  node carries on booting. **Quick** asks for the panel's address, the admin account and a first
  domain, and leaves the rest at its defaults; **Every setting** asks for all of it.
- **Unattended**, `ditchddos setup --non-interactive` takes the answers from flags and writes the file:

```sh
sudo ditchddos setup --non-interactive --role all --panel-host panel.example.com --panel-tls acme \
    --acme-email ops@example.com --admin-user admin --admin-password-file /root/panel-password \
    --domain example.com --backend http://127.0.0.1:8080 --panel-allow 203.0.113.0/24
```

Every path asks who may open the panel (`panel.allowed_networks`): the browser wizard fills in the
address it is used from, the console wizard the one of the SSH session, and `--panel-allow` sets it
unattended. Empty lets anyone. A worker that finds `ca.pem` and one `worker-<host>` pair copied from
the panel under `certs/cluster/` serves its API with them and admits only the panel's client
certificate.

`ditchddos setup` on an existing configuration edits it and keeps the secrets it is not given.
`ditchddos check-config` runs every check the node would run for its role and writes nothing. If the
panel password is lost, `ditchddos admin reset-password` and `ditchddos admin disable-totp` recover the
account; a running node applies them on reload.

During setup, a WAF node with XDP that finds no attached filter names the unit to enable, such as
`systemctl enable --now ditchddos-xdp@ens3` for the interface of the default route.
