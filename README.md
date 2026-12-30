# shutdown-watch

A Computer Networks research and engineering project exploring **internet shutdowns and censorship during civil protests in India**, approached from two angles:

1. **Detection:** how can targeted service blocking be distinguished from general network degradation or a total blackout?
2. **Resilience:** when cellular and broadband networks go dark, how can people keep exchanging messages through peer-to-peer ad-hoc meshes?

Zero external dependencies: built with the Python standard library and native web standards.

**Live dashboard:** https://shivamraghuvanshi2006.github.io/shutdown-watch/ (or open `docs/index.html` locally in a browser).

![Shutdown Watch interface](docs/screenshots/hero_dashboard.png)

## 1. Layer-by-layer blocking detector (`scan`)

The scanner probes each target sequentially across the network stack and records where connectivity breaks:

![Layer detection pipeline](docs/screenshots/layer_detection.png)

| Layer | Probe | Failure signature and classification |
|---|---|---|
| **DNS** | OS resolver vs. RFC 1035 UDP query to a control resolver (`8.8.8.8:53`) | `NXDOMAIN` or bogus/private answer locally where the control resolver succeeds -> `dns_tampering` |
| **TCP** | 3-way handshake to port 443 with configurable timeout | Handshake timeout or reset -> `tcp_blocked` |
| **TLS** | ClientHello with SNI matching the target hostname | Connection reset during the handshake -> `tls_interference` |
| **HTTP** | `HEAD /` with standard headers | Status `451` or a failed HTTP exchange over a working TLS session -> `http_blocked` |

If almost every target fails together at DNS or TCP, `summarize()` classifies the incident as a `likely_outage` rather than selective censorship.

```bash
python -m shutdownwatch scan --targets data/targets.txt --out results.json
```

## 2. Delay-tolerant mesh simulator (`mesh`)

When telecommunication infrastructure is severed, phones can communicate over short-range radio using store-carry-and-forward delay-tolerant networking. The simulator moves nodes with a bounded random walk and compares:

- **Direct delivery:** messages are delivered only when the source physically meets the destination.
- **Epidemic routing:** nodes replicate messages to every peer they encounter.

```bash
python -m shutdownwatch mesh --nodes 30 --seed 1
```

Verified output for the default 30-node, 300-step, 10-message run (`--seed 1`):

| Mode | Delivery ratio | Average latency | Transmissions |
|---|---:|---:|---:|
| Direct | 0.50 | 72.0 steps | 5 |
| Epidemic | 1.00 | 11.0 steps | 290 |

Epidemic routing delivers more reliably and faster, at the cost of far more transmissions. The `ttl` parameter (default: full simulation length) bounds how long messages circulate.

![Mesh simulator](docs/screenshots/mesh_simulator.png)

## Tests

Requires Python 3.8+ (no third-party packages).

```bash
python -m unittest discover -s tests -v
```

The suite contains **27 tests** covering DNS packet parsing, hostname validation, probe socket cleanup, classification rules, mesh simulation defaults and validation, and CLI error handling. Tests use synthetic packets and mocks so they run offline.

## Project layout

```text
shutdownwatch/
  analyze.py       # Pure classification logic
  cli.py           # Command-line interface
  dns_client.py    # RFC 1035 DNS query builder and response parser
  mesh_sim.py      # Delay-tolerant network simulator
  probes.py        # DNS/TCP/TLS/HTTP probes
data/targets.txt   # Sample target domains
docs/              # Dashboard, report, screenshots
tests/             # unittest suite
```

## Limitations

- **Single vantage point:** a local scan cannot by itself rule out local Wi-Fi or ISP faults. Platforms such as OONI aggregate measurements from many vantage points.
- **Mobility model:** the simulator uses a 2D bounded random walk, not clustered crowd dynamics.
- **Responsible testing:** probes only make ordinary connections to public endpoints and generate no disruptive traffic. Check local law and get consent before running measurements on networks you do not own.
- **Static demo data:** the dashboard's screenshots and report describe the model; run the CLI locally for real measurements.

## License

MIT License. See [LICENSE](LICENSE) for details.
