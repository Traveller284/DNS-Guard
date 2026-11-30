# Viva Preparation

## Short introduction
DNS SENTINEL is a local DNS log investigation platform. It represents devices, domains, and IP addresses as a graph and uses custom data structures to search, traverse, and rank communication patterns. Its rule-based alerts show evidence and are intended for investigation, not as proof of malicious activity.

## Likely questions and answers

**Why did you choose DNS monitoring?** DNS is used by nearly every network application, and its records can show abnormal request bursts, address rotation, or unusual name patterns.

**Why is a graph suitable?** A domain can be contacted by many devices and resolve to multiple IPs. A graph directly represents these many-to-many relationships and supports traversal.

**How is your graph represented?** A Python dictionary maps each vertex to a set of neighboring vertices. This adjacency-list representation uses O(V+E) space.

**Explain BFS.** BFS uses a queue. It visits the start, then its neighbors, then vertices farther away. With an adjacency list it takes O(V+E).

**Explain DFS and compare it to BFS.** DFS uses a stack in this implementation and follows one branch deeply before backtracking. Both take O(V+E); BFS is useful for distance layers while DFS is useful for path exploration.

**What is a hash collision and how do you handle it?** Two keys can map to the same bucket. The custom table stores a list of key-value pairs in each bucket (separate chaining), then compares keys during lookup.

**Why use a Trie?** Domain strings share prefixes. A Trie stores characters along paths and supports exact and prefix searches in time related to the string length and number of returned results.

**How does merge sort work?** It splits a list into halves, sorts each half recursively, and merges them. Its time complexity is O(n log n), and it needs O(n) extra space.

**How do you calculate risk?** Each observed rule contributes its configured weight. The sum is capped at 100 and mapped to configured risk bands. The UI displays each evidence item so the score can be explained.

**How do you avoid saying a domain is malicious based on one clue?** The engine reports behavioral indicators. Possible tunnelling needs multiple signals, and the app explicitly says an alert is not confirmation of compromise.

**What does rapid IP change mean here?** The configured number of unique addresses must be observed within a one-hour span for that domain.

**What are the limitations?** Synthetic data, heuristic thresholds, approximate public-suffix parsing, no live capture or threat feed, and in-memory settings/data.

**What would you improve next?** Persist data, use a complete public-suffix list, test against labeled traffic, add streaming ingestion and carefully controlled enrichment.

## DSA defense checklist
- Demonstrate a graph edge and inspect the adjacency list.
- Run BFS and DFS from the same node and compare order.
- Describe the hash function, bucket collision, update, and delete behavior.
- Search a domain prefix in the Trie and explain character paths.
- Run merge sort on a selected feature and explain divide/merge.
- Show request counts and explain why the scan is O(n).
