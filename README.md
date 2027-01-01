# phantom-honeypot

Asynchronous multi-protocol threat deception sensor in Python (`asyncio`).

## Architecture

Runs non-privileged decoy listeners for SSH (port 2222), Redis (port 6379), and HTTP (port 8080) to record scanner banners, brute-force credentials, post-exploitation commands, and web exploit probes as structured JSON events.

## Usage

Start all traps:
```bash
python3 -m phantom.cli start --traps ssh,redis,http
```

Send test probes:
```bash
curl http://127.0.0.1:8080/.env
redis-cli -p 6380 PING
```

## License

MIT License. Maintained by [0xlazorr](https://github.com/0xlazorr).
