# Getting started

New to this? [homelab.md](homelab.md) is the short version.

This page takes you from an empty server to a protected site. Each step links to the full
reference.

## 1. Check the server

| | Needed |
|---|---|
| OS | Debian 12 or 13, Ubuntu 22.04 or newer (other distributions with systemd should work) |
| Kernel | 6.1 or newer for the XDP filter; 6.9 or newer for the full SYN proxy |
| CPU | x86_64 for the prebuilt releases; other architectures [build from source](../ditchddos-l7/docs/building.md) |
| Memory | 2 to 4 GB recommended; 1 GB works with swap |
| Access | root, and the provider's console (VNC or serial) in case filtering locks you out |

Know which network interface carries your public traffic (`ip -br addr`).

## 2. Install

```sh
curl -fsSL https://sh.rewindinity.dev/ditchddos.sh | sudo bash
```

The installer downloads the newest release, checks it against `SHA256SUMS`, asks which layers to
install (both, or L7 only on a host without XDP) and which interface the filter goes on, starts
everything and prints the setup link. Unattended:

```sh
curl -fsSL https://sh.rewindinity.dev/ditchddos.sh | sudo bash -s -- install --yes --interface eth0
```

Every option, packages and updates: [installing.md](../ditchddos-l7/docs/installing.md).

## 3. First setup

```sh
journalctl -u ditchddos            # the setup URL (https://<host>:8998) and its certificate fingerprint
sudo cat /etc/ditchddos/setup-token
```

Open the link. **Quick** setup asks for the panel's address, the admin account and a first domain;
**Every setting** also asks for the node's role (single node, panel or worker), certificates,
statistics, a cluster and notifications. Under the panel's address, open "Listening address and who
may connect" to set **who may open the panel** (set this: an empty list lets
anyone reach the sign-in page). Details:
[setup.md](../ditchddos-l7/docs/setup.md).

## 4. Before you turn on blocking

- Add your own address under **Firewall → Trusted networks**, so no country block or feed can lock
  you out of SSH.
- Point your domain's DNS at the server; certificates are issued with ACME once it resolves here.
- Run `sudo ditchddos doctor`: it checks the configuration, backends, certificates and DNS, and says
  how to fix each problem.
- Watch **Overview** and **Logs** for a while with the defaults before tightening anything.

## 5. If something goes wrong

From the provider's console:

```sh
ditchddos-off      # all filtering off within a second, across restarts, until:
ditchddos-on
```

`ditchddos admin reset-password` recovers the panel account. An update that fails its checks puts
the previous release back by itself.

## Next

- Everyday commands, ports and deployment shapes: the [README](../README.md).
- How the parts fit together: [architecture.md](architecture.md).
- Automate with the panel API: [ditchddos-l7/docs/api/](../ditchddos-l7/docs/api/README.md).
