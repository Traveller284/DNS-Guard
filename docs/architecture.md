# Architecture

DNS Guard runs as a single local Python process. `server.py` serves the static browser interface and a JSON API. Locally, it defaults to port 8000; on Render, it binds to the `PORT` environment variable and `0.0.0.0`. The browser fetches summaries, domain analyses, graph data, current settings, and dataset status. Upload and settings actions update the in-memory `Store`, which rebuilds derived structures once and then serves consistent data to every page.

```text
CSV or synthetic sample
          |
          v
CSV validation --> Store rows --> analysis engine
                               |--> custom adjacency-list graph
                               |--> custom separate-chaining hash map
                               |--> custom Trie
                               |--> frequency counters and merge sort
                               |--> explainable detection and risk scores
          |
          v
local REST API <--> browser UI (seven pages, interactive canvas graph)
```

## Data flow

1. Load deterministic synthetic records or parse an uploaded CSV.
2. Validate required fields, timestamps, domains, and IP addresses; discard duplicates and report invalid rows.
3. Build a device-domain-IP undirected graph, domain hash map, Trie, frequency counts, and per-domain statistics.
4. Evaluate five configurable behavioral rules and produce evidence text, scores, classification, and recommended action.
5. Serve derived data to dashboard, graph, intelligence, alert, and DSA screens.

The graph is authoritative for relationships and traversals; the browser lays out returned graph vertices in three visual columns and supplies interaction only.
