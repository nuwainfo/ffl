# Tunnel configuration

A tunnel makes the sender's HTTP service accessible through a public link. See [Using Tunnels](../../README.md#4--using-tunnels) for supported providers and basic usage.

## Add or modify a tunnel

Edit `~/.fastfilelink/tunnels.json`. Install the corresponding tunnel program before selecting a provider with `ffl --preferred-tunnel <name>`.

### Example configuration

```json
{
  "tunnels": {
      "cloudflare": {
          "name": "Cloudflare Tunnel",
          "binary": "cloudflared",
          "args": ["tunnel", "--url", "http://127.0.0.1:{port}"],
          "url_pattern": "https://[^\\s]+\\.trycloudflare\\.com",
          "timeout": 30,
          "enabled": true
      },
      "cloudflare-fixed": {
          "name": "Cloudflare Fixed Domain",
          "url": "https://my-tunnel.example.com",
          "enabled": false,
          "_comment": "Example of fixed URL tunnel, just specify the URL. Enable and set your own domain."
      },
      "ngrok": {
          "name": "ngrok",
          "binary": "ngrok",
          "args": ["http", "{port}", "--log", "stdout"],
          "url_pattern": "https://[^\\s]+\\.ngrok[^\\s]*",
          "timeout": 30,
          "enabled": true
      },
      "localtunnel": {
          "name": "LocalTunnel",
          "binary": "lt",
          "args": ["--port", "{port}"],
          "url_pattern": "https://[^\\s]+\\.loca\\.lt",
          "timeout": 30,
          "enabled": true
      },
      "loophole": {
          "name": "loophole",
          "binary": "loophole",
          "args": ["http", "{port}"],
          "url_pattern": "https://[^\\s]+\\.loophole\\.site",
          "timeout": 30,
          "enabled": true
      },
      "devtunnel": {
          "name": "Dev Tunnel",
          "binary": "devtunnel",
          "args": ["host", "-p", "{port}"],
          "url_pattern": "https://[^\\s]+\\.asse\\.devtunnels\\.ms",
          "timeout": 30,
          "enabled": true
      },
      "bore": {
          "name": "bore",
          "binary": "bore",
          "args": ["local", "{port}", "--to", "bore.pub"],
          "url_pattern": "bore\\.pub:\\d+",
          "timeout": 30,
          "enabled": true
      }
  },
  "settings": {
      "preferred_tunnel": "cloudflare",
      "fallback_order": ["cloudflare", "ngrok", "localtunnel", "loophole", "devtunnel", "bore", "default"]
  }
}
```

## Fixed tunnels

A fixed tunnel uses a stable URL, such as a custom domain or permanent Cloudflare tunnel address. Set the `url` and `enabled: true` fields as shown in the `cloudflare-fixed` example. Select the configured tunnel name and specify the listening port to match the tunnel's upstream service:

```bash
ffl myfile.bin --preferred-tunnel cloudflare-fixed --port 8080
```

For predictable delivery links with an alias, see [Automation Tips](../../README.md#3--automation-tips).

