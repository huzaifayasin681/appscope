# AppScope

AppScope turns an Ubuntu laptop into a Wi-Fi hotspot, shows which hosts each Android app talks to, and lets you block any
of them live to find out which ones the app cannot work without.

It is made for network teams who have to answer: *"This app is broken on our network. Which URL is being blocked?"*

![AppScope live traffic, shown with sample data](docs/screenshot.png)

## Features

- **Live traffic per app**, busiest host first, while you keep using the phone.
- **Real app names**: Android itself reports which app owns each connection (USB debugging, no root).
- **Filters** by app, type, status, protocol, host, IP or port. Background phone traffic can be hidden.
- **Live blocking** of a host, a whole domain, an IP, an IP range or a port. Open connections are cut at once.
- **Allow-only mode**, to prove that a firewall allow list is complete.
- **Block test**: blocks one host at a time and records whether the app works, partly works or breaks.
- **Reports** as Excel or CSV, plus plain allow lists.
- **Cleans up after itself**: the hotspot and firewall rules are removed on exit, even if the program is killed.

## Requirements

- Ubuntu 26.04 (the version it was tested on), with NetworkManager and a Wi-Fi card that supports hotspot (AP) mode
- Internet from something other than that Wi-Fi card: Ethernet, or a **second** phone with USB tethering
- An Android test phone
- `adb` and a USB cable, for exact app detection (optional)

The phone that supplies the internet cannot also be the test phone.

## Install

```sh
git clone https://github.com/huzaifayasin681/appscope.git
cd appscope
packaging/build_deb.sh
sudo apt install ./dist/appscope_1.0.0_all.deb
```

Then open **AppScope** from the app menu.

<details>
<summary>Run from source instead</summary>

```sh
sudo apt install python3-venv nftables network-manager dnsmasq-base pkexec adb iptables
python3 -m venv --system-site-packages .venv
.venv/bin/pip install PySide6 cryptography openpyxl
.venv/bin/python -m appscope
```

The root service runs with the system Python, so it also needs `sudo apt install python3-cryptography`.
</details>

## Quick start

1. Connect the laptop to the internet by cable and turn its Wi-Fi on, without joining a network.
2. Click **Start hotspot** and enter your Ubuntu password.
3. Join the hotspot from the test phone. The name and password are shown at the top of the window.
4. On the phone, turn **off** mobile data and any VPN, and set Private DNS to Off or Automatic. Otherwise a blocked app can
   keep working another way.
5. Connect the phone by USB with **USB debugging** allowed.
6. Choose the app in the **App** box, click **Start capture**, and use the app.
7. Click **Block** on a host and see what stops working, or use the **Block test** tab to go through them one by one.

The **Setup guide** tab in the app has the full workflow.

### The Match column

| Match | Meaning |
|---|---|
| Confirmed | Android reported that this app owns the connection |
| Likely | The same host was confirmed for this app on another connection |
| Session | No USB: counted for the app being captured |
| Guess | The app was on screen at that time, nothing more |
| Unknown | No app could be matched |

## How it works

| Job | How |
|---|---|
| Hotspot | NetworkManager shared connection |
| Capture | A Python sniffer on a Linux raw socket (`AF_PACKET`) |
| Host names | DNS answers, TLS and QUIC server names (SNI), HTTP requests; otherwise the IP is shown |
| App owner | `adb` reads the phone's connection tables |
| Blocking | nftables, a Python NFQUEUE client, TCP resets and a small DNS proxy |

The window runs as a normal user. Only a small service (`appscope/helper.py`) runs as root, started through the Ubuntu
password prompt.

## Limits

- **HTTPS is not decrypted.** You see and block `api.example.com`, not `/v1/login`. Plain HTTP shows the full URL. In return,
  the phone needs no certificate, and apps with certificate pinning keep working.
- A block applies to the whole phone, not to one app.
- Blocking an IP also blocks every other host on that address.
- Hosts that use Encrypted Client Hello may show only an outer name or an IP.
- IPv4 only: IPv6 is switched off on the hotspot.
- Some app names are guessed from the package name, because `adb` cannot read the real label. You can rename them.

## Your data

Captures stay on the laptop, in `~/.local/share/appscope/appscope.db`. Nothing is uploaded.

## Development

```
appscope/
  gui.py  live.py  store.py  adb.py          window, app matching, storage and reports, phone link
  helper.py  system.py                       root service, hotspot, firewall and cleanup
  engine.py  parsers.py  rules.py            connection tracking, TLS/QUIC/HTTP/DNS names, block decisions
  dnsproxy.py  nfqueue.py                    DNS proxy, packet queue
packaging/build_deb.sh                       builds the Ubuntu package
tests/  tests/lab/                           unit and window tests; full tests in Docker containers
```

Tests:

```sh
.venv/bin/pip install pytest aioquic
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest -q tests   # parsers, rules, window

docker build -t appscope-lab tests/lab
python3 tests/lab/run.py                                         # real blocking, in containers
python3 tests/lab/stress.py                                      # bad input, load, fast rule changes
.venv/bin/python tests/lab/gui_e2e.py                            # real window and root service
```

## Responsible use

Only capture traffic from phones and networks that you own or have permission to test.
