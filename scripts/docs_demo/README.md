# The documentation demo

The screenshots in [`docs/images`](../../docs/images) come from a Home
Assistant set up against a simulated firewall, made by `run.sh` in this
folder. Run it again after a change to the interface, and the pictures follow.

```bash
DEMO_PY=<venv>/bin/python CHROME=<chromium> \
  bash scripts/docs_demo/run.sh /tmp/sophos_firewall_demo
```

It takes about three minutes and writes the pictures of `docs/images`.
Look at them before committing: a Home Assistant release that renames a
button or moves a dialog breaks a step, or changes a picture.

`parental-control.png` is not one of them: it was taken by hand on
26 December 2026, in the same kind of demo with a dashboard made for the
picture.

## What it needs

| | |
|---|---|
| `DEMO_PY` | A Python 3.14 environment with `homeassistant` (2026.10 or later), `home-assistant-frontend` as Home Assistant pins it, `pytest-homeassistant-custom-component` (the fakes use its response class), `playwright` and `Pillow`. Playwright needs no browser download: it uses `CHROME`. |
| `CHROME` | A Chrome or Chromium binary, `/usr/bin/google-chrome` by default. |
| `openssl` | For the firewall's self-signed certificate. |
| `sudo` (Linux) | The integration asks SNMP on port 161, so `run.sh` starts `firewall.py`, and only it, with `sudo`. Home Assistant and Chrome run as you. On macOS no root is needed. |

Home Assistant installs the packages of the integrations it always loads at the
first start, so that start needs PyPI. Nothing else leaves the machine: the
firewall and Home Assistant listen on `127.0.0.1` only.

## How it works

| File | Plays |
|---|---|
| `firewall.py` | The firewall: the XML API of `tests/fake_sophos.py` over HTTPS on port 4444, and the SNMP agent of `tests/fake_snmp.py` on UDP 161, which knows the SNMPv3 users created over the XML API. |
| `demo.py` | The steps: onboarding, then in the browser the setup with an account of its own that may also switch, the options pages and the device, with a screenshot of each; then cropping and shrinking them. |
| `run.sh` | All of it in order. |

The firewall is the one the tests talk to: a virtual appliance named
MyFirewall with invented rules, interfaces, VPN connections and a placeholder
serial number. Its address is `127.0.0.1`, and it takes Home Assistant for
`192.0.2.10` (RFC 5737), so that the pictures show an address as in a network;
the passwords exist only in the demo.

With `run.sh` stopped after the screenshots, the Home Assistant in the demo
folder is an ordinary one: start the firewall and Home Assistant again and log
in as `demo` with the password `demo-demo-demo` at `http://127.0.0.1:8123`.
