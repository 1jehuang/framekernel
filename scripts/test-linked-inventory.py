"""Coverage accounting and fail-closed ledger tests, independent of real proof results."""
import json
from pathlib import Path
import runpy
import unittest

m = runpy.run_path(str(Path(__file__).with_name('linked-inventory.py')))
partition, check = m['partition'], m['check_map']


class Coverage(unittest.TestCase):
    sections = [(1, '.text', 4096, 12), (4, '.kentry', 8192, 2)]
    procs = [(1, 1, 4, 'a'), (1, 3, 3, 'a'), (1, 6, 6, 'b')]

    def test_partition(self):
        spans, counts = partition(self.sections, self.procs)
        self.assertEqual(counts, dict(unnamed=3, multiple=2, single=9))
        self.assertEqual([s['procedures'] for s in spans], [[], [0], [0, 1], [1], [2], []])
        self.assertEqual([s['rva'] for s in spans], [4096, 4097, 4099, 4101, 4102, 8192])
        for bad in [(2, 0, 1, 'x'), (1, -1, 1, 'x'), (1, 11, 2, 'x'), (1, 0, 0, 'x')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                partition(self.sections, [bad])
        with self.assertRaises(ValueError):
            partition(self.sections + [(5, '.x', 4097, 1)], self.procs)

    def test_labels_are_points(self):
        spans, counts = partition(self.sections, self.procs, [
            (4, 1, 'stub'), (4, 1, 'alias'), (1, 2, 'inside'), (2, 1, 'data')])
        self.assertEqual(counts, dict(unnamed=3, multiple=2, single=9))
        self.assertEqual([(s['rva'], s['procedures'], s['labels_at_start']) for s in spans
                          if s['labels_at_start']], [(4098, [0], ['inside']),
                                                    (8193, [], ['alias', 'stub'])])
        with self.assertRaises(ValueError):
            partition(self.sections, self.procs, [(4, 2, 'past end')])

    def test_map(self):
        spans, _ = partition(self.sections, self.procs)
        report = dict(efi_sha256='a', pdb_sha256='b', spans=spans)
        items = [dict(rva=s['rva'], size=s['size'], procedure=i,
                      kind='proof-obligation' if s['procedures']
                      else 'trust-assumption', reference='fixture')
                 for s in spans for i in s['procedures'] or [None]]
        ledger = dict(efi_sha256='a', pdb_sha256='b', obligations=items)
        self.assertEqual(check(report, ledger), {'proof-obligation': 11, 'trust-assumption': 3})
        mixed = items.copy()
        mixed[3] = dict(items[3], kind='trust-assumption')
        for order in (mixed, mixed[::-1]):
            self.assertEqual(check(report, dict(ledger, obligations=order)),
                             {'proof-obligation': 9, 'trust-assumption': 5})
        for bad in [dict(ledger, obligations=items[:3] + items[4:]),
                    *[dict(ledger, obligations=items[:3] + [dict(items[3], procedure=p)] + items[4:])
                      for p in (True, None, 0, 2, 1.0)],
                    dict(ledger, efi_sha256='x'), dict(ledger, pdb_sha256='x'),
                    dict(ledger, obligations=items[1:]), dict(ledger, obligations=items + items[:1]),
                    *[dict(ledger, obligations=[dict(items[0], **edit)] + items[1:])
                      for edit in (dict(reference=' '), dict(size=True), dict(rva=4095),
                                   dict(kind='verified'), dict(size=3))]]:
            with self.assertRaises(ValueError):
                check(report, bad)
        with self.assertRaises(ValueError):
            json.loads('{"size":1,"size":2}', object_pairs_hook=m['unique_object'])

    def test_extractors(self):
        import linked_functions, linked_identity, linked_sections, linked_publics
        for module in (linked_functions, linked_identity, linked_sections, linked_publics):
            with self.subTest(module=module.__name__):
                module.selftest()


if __name__ == '__main__':
    unittest.main()
