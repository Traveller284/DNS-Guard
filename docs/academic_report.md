# Academic Project Report: DNS Guard

## Abstract
DNS Guard models DNS communication as relationships among devices, domains, and IP addresses. A custom graph and supporting data structures power an offline investigation interface. Five explainable behavioral rules rank domains using evidence from request records. The project demonstrates how data structures and algorithms can support a practical cybersecurity workflow while keeping the analysis transparent.

## Introduction and problem statement
DNS is essential to network communication, but DNS records can reveal abnormal behavior such as rapid address rotation, bursts of queries, unusual labels, or many related subdomains. A flat log is difficult to investigate because it hides the relationships between devices, names, and addresses. The problem is to organize records so an analyst can explore those relationships and prioritize unusual behavior.

## Objectives
- Represent device, domain, and IP relationships as a graph.
- Implement graph traversal, hash lookup, prefix search, and sorting manually.
- Count DNS activity and apply configurable detection rules.
- Present evidence and risk scores in a usable local interface.
- Accept and validate user-provided CSV data.

## Existing and proposed systems
A basic spreadsheet or flat log viewer supports filtering but does not naturally express multi-step communication relationships. DNS Guard constructs an adjacency-list graph and dedicated lookup structures, then combines these with frequency-based rules. It is an educational local prototype, not a replacement for a production network sensor.

## System architecture and data flow
The Python local server serves a browser UI and JSON endpoints. Records flow through validation, duplicate removal, structure construction, analysis, and presentation. The `docs/architecture.md` file describes the components and flow in more detail.

## Data structures and application mapping
| DSA concept | Application feature |
|---|---|
| Graph | Device-domain-IP communication relationships |
| Adjacency list | Efficient storage of each entity's neighbors |
| BFS | Explore nearby relationships level by level |
| DFS | Follow a path of connected relationships |
| Hash map | Retrieve a domain's statistics by name |
| Trie | Find domain names by prefix and perform exact search |
| Merge sort | Rank domains by risk, activity, IP count, or subdomains |
| Frequency counting | Requests by domain/device/minute and query type |

## Detection and risk scoring
The engine checks rapid IP changes, domain structure, excessive sibling subdomains, high per-minute volume, and combined possible tunnelling indicators. Each rule returns evidence. Triggered weights are added and capped at 100; default risk bands are Low (0–29), Medium (30–59), and High (60–100). Recommendations are investigation prompts, not automatic remediation. Rule details and limitations are documented in `docs/algorithms.md`.

## Implementation and complexity
The graph, hash map, Trie, and merge sort are implemented in `backend/dsa.py`. The analysis and validation pipeline is in `backend/engine.py`; API and local serving are in `server.py`; the seven views are in `frontend/`. Main complexities: graph build O(n) expected with hash-based adjacency construction; BFS/DFS O(V+E); hash lookup average O(1), worst O(n); Trie prefix work O(p+k); merge sort O(n log n); frequency counting O(n). Space is O(V+E) for the graph and O(n) for records and derived indexes.

## Test cases and results
Automated tests in `tests/test_core.py` exercise graph insertion/traversal/path, hash collisions/update/deletion, Trie exact/prefix search, merge sort including empty and duplicate input, five rule signals, and CSV valid/invalid/missing-column cases. Run the command in README to reproduce results.

## Limitations
The sample is synthetic. No live packet capture, DNS lookup, reputation feeds, or machine learning is used. Registrable-domain grouping only approximates the Public Suffix List. Locally the server listens on loopback; on Render it binds to 0.0.0.0 and PORT. Session data and settings are memory-resident. The frequency model can flag legitimate bursts; operators must review evidence and tune thresholds.

## Future scope
Persist datasets and settings in SQLite, use a maintained public-suffix dataset, add streaming ingestion, enrich with approved threat-intelligence feeds, create role-based access and audit logs, and evaluate thresholds against labeled real-world data.

## Conclusion
DNS Guard demonstrates a complete workflow connecting DSA implementations to explainable DNS behavior analysis. The graph gives investigators a relationship view, and supporting structures enable search and ranking. The interface makes algorithm results inspectable and supports safe offline demonstrations.



