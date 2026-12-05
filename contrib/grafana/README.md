# A Grafana dashboard for okena

`okena.json`: requests a second by status class, the 5xx ratio, p50/p90/p99
latency, traffic, open connections, refusals by reason (auth, limit,
banned...), each backend's health, answers and failed connects, TLS
handshakes, cache hits, reloads and worker restarts. Every metric it reads is
one okena exports on its `metrics` address (`okena { metrics :9464 }`).

Import it in Grafana (Dashboards, New, Import, upload `okena.json`) and pick
the Prometheus data source; `job` and `instance` narrow it to some instances.
With the Helm chart's ServiceMonitor (or any scrape of `/metrics`) nothing
else is needed.
