from collections import deque


class HashMap:
    """Separate-chaining hash table with load-factor growth."""
    def __init__(self, capacity=17):
        self.buckets = [[] for _ in range(capacity)]
        self.size = 0

    def _index(self, key):
        return sum((i + 1) * ord(c) for i, c in enumerate(str(key))) % len(self.buckets)

    def set(self, key, value):
        bucket = self.buckets[self._index(key)]
        for pair in bucket:
            if pair[0] == key:
                pair[1] = value
                return
        bucket.append([key, value]); self.size += 1
        if self.size / len(self.buckets) > .75:
            old = self.buckets; self.buckets = [[] for _ in range(len(old) * 2 + 1)]; self.size = 0
            for b in old:
                for k, v in b: self.set(k, v)

    def get(self, key, default=None):
        for k, v in self.buckets[self._index(key)]:
            if k == key: return v
        return default

    def delete(self, key):
        bucket = self.buckets[self._index(key)]
        for i, pair in enumerate(bucket):
            if pair[0] == key:
                del bucket[i]; self.size -= 1; return True
        return False

    def __contains__(self, key): return self.get(key, _MISSING) is not _MISSING
    def items(self): return [(k, v) for b in self.buckets for k, v in b]


_MISSING = object()


class TrieNode:
    def __init__(self): self.children = {}; self.terminal = False


class Trie:
    def __init__(self): self.root = TrieNode()
    def insert(self, word):
        node = self.root
        for char in word.lower(): node = node.children.setdefault(char, TrieNode())
        node.terminal = True
    def _walk(self, prefix):
        node = self.root
        for char in prefix.lower():
            node = node.children.get(char)
            if node is None: return None
        return node
    def search(self, word):
        node = self._walk(word); return bool(node and node.terminal)
    def starts_with(self, prefix, limit=100):
        node = self._walk(prefix)
        if not node: return []
        out = []; stack = [(node, prefix.lower())]
        while stack and len(out) < limit:
            cur, text = stack.pop()
            if cur.terminal: out.append(text)
            for char, child in sorted(cur.children.items(), reverse=True): stack.append((child, text + char))
        return out


class Graph:
    def __init__(self): self.adj = {}
    def add_vertex(self, vertex): self.adj.setdefault(vertex, set())
    def add_edge(self, a, b):
        self.add_vertex(a); self.add_vertex(b); self.adj[a].add(b); self.adj[b].add(a)
    def remove_vertex(self, vertex):
        if vertex not in self.adj: return False
        for neighbor in self.adj[vertex]: self.adj[neighbor].discard(vertex)
        del self.adj[vertex]; return True
    def search(self, vertex): return vertex in self.adj
    def neighbors(self, vertex): return sorted(self.adj.get(vertex, ()))
    def bfs(self, start):
        if start not in self.adj: return []
        seen = {start}; queue = deque([start]); out = []
        while queue:
            vertex = queue.popleft(); out.append(vertex)
            for neighbor in sorted(self.adj[vertex]):
                if neighbor not in seen: seen.add(neighbor); queue.append(neighbor)
        return out
    def dfs(self, start):
        if start not in self.adj: return []
        seen = set(); out = []; stack = [start]
        while stack:
            vertex = stack.pop()
            if vertex in seen: continue
            seen.add(vertex); out.append(vertex); stack.extend(sorted(self.adj[vertex] - seen, reverse=True))
        return out
    def path(self, start, end):
        if start not in self.adj or end not in self.adj: return []
        prev = {start: None}; queue = deque([start])
        while queue:
            vertex = queue.popleft()
            if vertex == end: break
            for neighbor in sorted(self.adj[vertex]):
                if neighbor not in prev: prev[neighbor] = vertex; queue.append(neighbor)
        if end not in prev: return []
        path = []; vertex = end
        while vertex is not None: path.append(vertex); vertex = prev[vertex]
        return path[::-1]


def merge_sort(values, key=lambda item: item):
    if len(values) < 2: return list(values)
    mid = len(values) // 2; left = merge_sort(values[:mid], key); right = merge_sort(values[mid:], key)
    out = []; i = j = 0
    while i < len(left) and j < len(right):
        if key(left[i]) <= key(right[j]): out.append(left[i]); i += 1
        else: out.append(right[j]); j += 1
    return out + left[i:] + right[j:]
