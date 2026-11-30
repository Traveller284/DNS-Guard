# Algorithms and complexity

| Structure / algorithm | Application use | Typical complexity |
|---|---|---|
| Adjacency-list graph | device-domain-IP relationships | Space O(V+E); neighbor lookup O(degree) |
| BFS with queue | level-order relationship investigation | O(V+E) |
| DFS with explicit stack | depth-oriented investigation | O(V+E) |
| Separate-chaining hash map | domain statistics lookup | Average O(1), worst O(n) |
| Trie | exact and prefix domain search | O(m) exact; O(p+k) prefix output |
| Frequency counting | requests per domain/device/minute and query type | O(n) time, O(u) space |
| Merge sort | rank domains by risk and activity | O(n log n) time, O(n) extra space |

## Risk model

Each triggered rule contributes a configurable weight and the total is capped at 100. Default weights: rapid IP changes 25, domain structure 15, excessive subdomains 20, request frequency 20, possible tunnelling 30. Default classifications: 0–29 Low, 30–59 Medium, 60–100 High. Evidence is shown per rule. A long label alone is not treated as proof of tunnelling; that rule combines long labels, repeated activity, and distinct subdomain prefixes.

## Detection signals

- Rapid IP changes: at least configured distinct addresses and observations span no more than one hour.
- Structure: long overall domain/labels, unusually high digit ratio, or high entropy in combination with digit content.
- Excessive subdomains: many distinct names sharing an approximate registrable-domain suffix.
- Frequency: peak requests in any UTC minute reaches configured limit.
- Possible tunnelling: repeated long-label records plus burst behavior and varied leading labels.

Thresholds are demonstration values. Real environments need baseline learning and false-positive review.
