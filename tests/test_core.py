import unittest
from backend.dsa import Graph,HashMap,Trie,merge_sort
from backend.engine import validate_csv,analyse,sample_rows,DEFAULT_SETTINGS

class DSATests(unittest.TestCase):
 def test_graph_traversal_and_path(self):
  g=Graph();g.add_edge('a','b');g.add_edge('a','c');g.add_edge('b','d')
  self.assertEqual(g.bfs('a'),['a','b','c','d']);self.assertEqual(set(g.dfs('a')),set('abcd'));self.assertEqual(g.neighbors('a'),['b','c']);self.assertEqual(g.path('a','d'),['a','b','d'])
 def test_hash_collisions_update_delete(self):
  h=HashMap(1);h.set('x',1);h.set('y',2);self.assertEqual(h.get('y'),2);h.set('y',3);self.assertEqual(h.get('y'),3);self.assertTrue(h.delete('x'));self.assertNotIn('x',h)
 def test_trie(self):
  t=Trie();[t.insert(x) for x in ['login-example.com','login-example.net','logout.example.org']]
  self.assertTrue(t.search('login-example.com'));self.assertFalse(t.search('login'));self.assertEqual(t.starts_with('login'),['login-example.com','login-example.net'])
 def test_merge_sort(self):
  self.assertEqual(merge_sort([4,1,3,1]),[1,1,3,4]);self.assertEqual(merge_sort([]),[])
 def test_detection_sample_signals(self):
  a=analyse(sample_rows(),DEFAULT_SETTINGS);rules={s['rule'] for d in a['domains'] for s in d['signals']}
  self.assertTrue({'rapid_ip','structure','subdomains','frequency','tunneling'}<=rules)
 def test_csv_validation(self):
  text='device_id,timestamp,domain,ip_address,query_type\nd1,2026-11-30T10:00:00Z,valid.test,192.0.2.1,A\nd1,bad,bad,notip,A\n'
  rows,errors=validate_csv(text);self.assertEqual(len(rows),1);self.assertEqual(len(errors),1)
  with self.assertRaises(ValueError):validate_csv('wrong,columns\na,b\n')
if __name__=='__main__':unittest.main()
