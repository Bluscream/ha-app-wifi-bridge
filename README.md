# WiFi Bridge for Home Assistant

A Home Assistant app (add-on) for homes with a separate Wi-Fi for smart devices. If Home Assistant is on your LAN by
cable and joined to that Wi-Fi, chosen devices on your LAN (a server, a PC) can reach the smart devices through it,
without joining that Wi-Fi themselves.

- **One way only:** devices on the Wi-Fi can answer, but not open connections to your LAN through the bridge.
- **You choose who may use it.** Until you name a device, nobody can.
- **Sidebar page:** devices with their names from Home Assistant, open connections, and a switch to block each one. It updates live.
- **Discovery:** the LAN can find the kinds of devices you name (ESPHome by default). [What that means for security](wifi_bridge/DOCS.md#discovery).
- **API** with a token, off by default.

## Install

1. Settings → Apps → App store → ⋮ → Repositories → add `https://github.com/Bluscream/ha-app-wifi-bridge`.
2. Install **WiFi Bridge**, enter your device under `allowed_sources`, and start it.
3. Tell that device the way to the Wi-Fi network: see [the documentation](wifi_bridge/DOCS.md#the-route).

Settings, API and limits are in [wifi_bridge/DOCS.md](wifi_bridge/DOCS.md).

## Development

`./check.sh` runs formatter, linter, type checker and tests. It needs Python 3.13, for example in the `python:3.13-alpine` image.

## License

MIT
