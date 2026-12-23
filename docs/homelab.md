# DitchDDoS for a homelab

A short guide for one server and a few sites, without networking or security background. Everything
here is in the web panel or in one command.

## The idea in one minute

Your visitors connect to DitchDDoS, and DitchDDoS passes the good requests on to your sites:

```
visitor ─▶ router (ports 80, 443) ─▶ DitchDDoS ─▶ 192.168.1.20:8080 (your site)
```

- The **WAF** reads every web request and stops attack tools, scanners, bots and floods.
- The **network firewall** (XDP) drops bad packets before the server spends time on them. It is
  optional: without it, web protection still works.

It cannot help when an attack is larger than your internet connection.

## From nothing to a protected site

1. Install: `curl -fsSL https://sh.rewindinity.dev/ditchddos.sh | sudo bash`
2. Open the link it prints and paste the token. Keep **Quick (recommended)**: it asks only for the
   panel's address, your account and a first site.
3. Forward ports 80 and 443 (TCP, and UDP 443 for HTTP/3) from your router to this server, and point
   the domain's DNS at your public address. The certificate then arrives on its own.
4. Do not forward port 8998, the panel. Open it from your own network or through a VPN.
5. Run `sudo ditchddos doctor`. It checks each part and says how to fix what is wrong.

For a name that only works at home, there is no Let's Encrypt certificate:

```sh
sudo ditchddos domain add wiki.home.example 192.168.1.30:3000 --no-certificate
```

## What to do when …

| You want to | In the panel | On the command line |
|---|---|---|
| See whether everything works | **Overview**, the card at the top | `ditchddos status` |
| Find out what is wrong | the same card lists it with a button | `ditchddos doctor` |
| Protect another site | **Domains → Add domain** | `ditchddos domain add NAME ADDRESS` |
| Keep someone out everywhere | **Blocked addresses → Block an address** | `ditchddos ban ADDRESS --for 1h` |
| Let someone in, or block a country | the domain, **Allow or block a visitor** | |
| Undo a ban | **Blocked addresses** | `ditchddos unban ADDRESS` |
| Stop a flood right now | **Overview**, Under Attack mode **On** | `ditchddos under-attack on --for 1h` |
| See why someone was refused | the domain, **Logs**: the reason and its setting | |
| Get back into the panel | | `ditchddos admin reset-password` |
| Turn everything off in an emergency | | `ditchddos-off`, later `ditchddos-on` |

Do not remember a command? `sudo ditchddos menu` offers them as a list. In the panel, press `Ctrl K`
(or `/`) and type what you want, such as "backup", "upload size" or an IP address.

## The panel in the simple view

The panel starts in the **Simple** view. Rare settings are folded under a title that says what is
inside, and pages for special cases are under **More tools**. Nothing is missing or switched off.
**Expert**, at the bottom of the menu, opens every fold and lists every page. The choice stays in
your browser.

## Three things worth doing

- Turn on two-factor sign-in under **Account**.
- Turn on daily restore points under **Backup**, so any change can be undone.
- Add a notification channel, so that you hear about an attack before your visitors tell you.

The **Getting started** list on the overview ticks them off.

## When a real visitor is stopped

Open the domain's **Logs** and click the request. It names the rule and links to the setting. If
it happens often, choose the **Low** security level on the domain's overview, or allow that visitor's
address.

Next: [getting started](getting-started.md) in more detail, and the
[full documentation](README.md).
