# DNS Guard

Graph-Based Detection of Suspicious DNS Communication

A local, explainable DNS investigation platform for a DSA academic project. It analyzes provided CSV records only; it does not generate DNS traffic or contact external resolvers. The included records are synthetic demonstration data.

## Run locally

Requires Python 3.10 or newer. No third-party packages or internet access are required.

```powershell
python server.py
```

Open http://127.0.0.1:8000. To use another local port, run `python server.py 8080`. Stop with Ctrl+C. The first startup uses the generated synthetic dataset. Settings and imported records stay in memory for the current server session.

## Deploy on Render

The repository includes `render.yaml` for a free Render web service. The service binds to Render's `PORT` on `0.0.0.0` and exposes `/api/summary` as its health check.

1. Push this project folder to a GitHub repository.
2. In Render, choose **New → Blueprint**, connect that repository, and select the branch containing `render.yaml`.
3. Review the `dns-guard` web service and create it. Render builds and starts the service from the Blueprint.
4. Open the public `onrender.com` URL shown by the completed deploy.

The included Render plan is `free`; Render may spin down an idle free service and the next request can take longer. Uploaded records and changed settings are in memory, so they reset whenever Render restarts or redeploys the service.

## Import format

CSV columns required: `device_id,timestamp,domain,ip_address,query_type`. `response_code` is optional. Timestamps must be ISO 8601 (for example `2026-11-30T10:20:00Z`). Invalid rows are listed and skipped; duplicate records are ignored. Download `data/sample_dns_logs.csv` from the app or use the sample generated on startup.

## Pages

Overview, DNS Graph, Domain Intelligence, Threat Detection, DSA Explorer, Dataset Manager, Settings. The graph can be panned, zoomed, dragged, searched, filtered, and inspected. Domain rows open an evidence panel. CSV imports and settings rebuild all views.

## Project structure

- `server.py` — local HTTP server and REST API
- `backend/dsa.py` — adjacency-list graph, separate-chaining hash map, Trie, merge sort
- `backend/engine.py` — CSV validation, synthetic data, behavioral analysis, scoring
- `frontend/` — responsive application shell and seven-page interface
- `data/sample_dns_logs.csv` — offline sample dataset
- `tests/` — Python unit tests
- `docs/` — architecture, algorithms, academic report, viva preparation

## Tests

Run `python -m unittest discover -s tests -v`. It covers core data structures, traversal, sorting, CSV validation, and detection indicators.

## Interpretation and limits

This is a rule-based educational demonstration, not an enterprise IDS. DNS tunnel detection is an indicator assembled from multiple observed characteristics, not a confirmation. Root-domain grouping uses a small explicit set of common multi-label public suffixes and otherwise falls back to the final two labels; this is an approximation, not a complete Public Suffix List. No external threat intelligence, passive DNS, or live packet capture is used. Data and settings are in memory, not persisted between restarts. Locally the server listens on loopback; on Render it binds to 0.0.0.0 and the PORT environment variable.



