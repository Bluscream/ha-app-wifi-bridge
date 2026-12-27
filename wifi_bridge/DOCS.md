# WiFi Bridge

## Requirements

- A current Home Assistant OS, connected to your LAN by cable and joined to the other Wi-Fi (Settings → System → Network).
- The two networks have different addresses, for example `192.168.1.x` and `192.168.50.x`.

## Settings

| Setting | Meaning |
| --- | --- |
| `allowed_sources` | Devices or networks on your LAN that may use the bridge, for example `192.168.1.10` or `192.168.1.0/28`. A network has to start with its first address. Empty: nobody. |
| `discovery` | Kinds of devices that can be discovered from the LAN, as part of their mDNS name, for example `esphome` or `_hap`. Empty: none. |
| `lan_interface`, `wifi_interface`, `wifi_subnet` | Only needed if the app doesn't find the right ones by itself. |
| `api_port`, `api_token` | The API listens on this port of the LAN address, and only if a token is set. |

Give allowed devices a fixed address in your router. Whoever has an allowed address can use the bridge.

## The route

The allowed device has to send traffic for the Wi-Fi network to Home Assistant. With Home Assistant at `192.168.1.4` and
the Wi-Fi network `192.168.50.0/24`:

- Linux: `ip route add 192.168.50.0/24 via 192.168.1.4`
- Windows (as administrator): `route -p add 192.168.50.0 mask 255.255.255.0 192.168.1.4`

The Linux command lasts until the next restart; make it permanent in your system's network settings.

## Discovery

Discovery is the one thing that crosses from the Wi-Fi to the LAN without an open connection: the parts of
mDNS answers about the chosen kinds of devices, with addresses inside the Wi-Fi network only. A malicious device on the Wi-Fi
can still pretend to be such a device, and can claim any `.local` name for an address on the Wi-Fi. If you don't need discovery, leave `discovery` empty. It is off while the bridge is off or nobody is allowed.

## The page

Blocking a device cuts it off from the allowed devices, and ends open connections. A block belongs to the device's MAC
address, so it stays when the router gives the device another IP address. Home Assistant's own connections don't go
through the bridge and are never blocked.

## API

Every request needs the header `Authorization: Bearer <api_token>`, and changes also `Content-Type: application/json`:

```sh
curl -X PUT http://homeassistant.local:8179/api/devices/02:00:00:00:00:16 \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"blocked": true}'
```

The API refuses devices on the Wi-Fi. Only devices the app has seen can be blocked.

| Request | Body | Effect |
| --- | --- | --- |
| `GET /api/state` | | Bridge state and devices |
| `GET /api/live` | | WebSocket that sends the state on every change |
| `PUT /api/devices/<mac>` | `{"blocked": true}` | Blocks or allows a device |
| `PUT /api/bridge` | `{"enabled": false}` | Switches the bridge off or on |

The API is plain HTTP, so the token is readable on the network. Use it only on a network you trust.

## Limits

- IPv4 only.
- To the devices on the Wi-Fi, every connection seems to come from Home Assistant. The page shows the address on your LAN;
  containers usually appear as the server they run on.
- The app remembers up to 500 devices; the ones not seen for longest go first, but never blocked ones.
- If the app stops, nothing gets through. Turn on **Watchdog** on its page so that Home Assistant starts it again.
- If Home Assistant is off, so is the bridge.
- Other apps that route traffic through Home Assistant, such as Tailscale, don't use the bridge and its blocks.
