# ICE server configuration

ICE (Interactive Connectivity Establishment) helps peers find a working connection. STUN discovers public-facing network addresses, and TURN provides a relay when needed.

## Configure STUN and TURN

Create `~/.fastfilelink/ice.json` with an `ice_servers` array. Each entry contains `urls` and optional TURN `username` and `credential` fields.

```json
{
  "ice_servers": [
    {"urls": "stun:stun.example.com:3478"},
    {
      "urls": "turn:turn.example.com:3478",
      "username": "your-username",
      "credential": "your-credential"
    }
  ]
}
```

Replace the example endpoints and credentials with your own services. WebRTC supports STUN and TURN; native P2P uses the STUN entries. FFL uses its built-in defaults for missing or unusable configuration.

For public link routing and relay configuration, see [Using Tunnels](../../README.md#4--using-tunnels).
