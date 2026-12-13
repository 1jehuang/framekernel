"""Synthetic records only. Never emit a release decision or modify candidate evidence."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

scope = runpy.run_path(str(Path(__file__).with_name('serverless-scope.py')))


class Review(unittest.TestCase):
    def setUp(self):
        self.template = scope['worksheet'](b'synthetic pin')
        self.data = deepcopy(self.template)
        self.data['charge_domain'].update(reuse='forbidden', enforcement='fixture', test_reference='fixture')
        for row in self.data['exclusions'].values():
            row.update(evidence='fixture', exposure='fixture')
            for role in ('owner', 'reviewer'):
                row[role].update(name=f'synthetic {role}', decision='accept', date='2026-01-01', reference='fixture')

    def check(self, data):
        scope['check_review'](data, self.template)

    def test_closed_only(self):
        self.check(self.data)
        self.assertEqual(self.data['admission'], 'closed')
        for change in (dict(admission='open'), dict(pin_sha256='wrong'), dict(extra='unknown')):
            with self.assertRaises(ValueError):
                self.check(self.data | change)
        with self.assertRaises(ValueError):
            self.check(self.template)
        with self.assertRaises(ValueError):
            json.loads('{"role":"owner","role":"reviewer"}', object_pairs_hook=scope['unique_keys'])

    def test_each_row_required(self):
        for key in self.data['exclusions']:
            data = deepcopy(self.data)
            del data['exclusions'][key]
            with self.assertRaises(ValueError):
                self.check(data)
            for role in ('owner', 'reviewer'):
                for change in (dict(decision='reject'), dict(decision='pending'), dict(date='2026-02-30'),
                               dict(reference=' '), dict(name='different person'), dict(name=' Synthetic   OWNER ')):
                    data = deepcopy(self.data)
                    data['exclusions'][key][role].update(change)
                    if change.get('name') == ' Synthetic   OWNER ' and role == 'owner':
                        self.check(data)
                    else:
                        with self.assertRaises(ValueError):
                            self.check(data)

    def test_policy_requires_evidence(self):
        for change in (dict(reuse='unknown'), dict(enforcement=''), dict(test_reference='Pending')):
            data = deepcopy(self.data)
            data['charge_domain'].update(change)
            with self.assertRaises(ValueError):
                self.check(data)

    def test_consistent_but_invalid_reviewers(self):
        # Mutate all rows so cross-row inconsistency cannot mask a failure.
        for change in (dict(name='Ｓynthetic owner'), dict(name='synthetic\u200b owner'),
                       dict(name='ＰＥＮＤＩＮＧ'), dict(name='\u202eowner'),
                       dict(date='9999-12-31')):
            data = deepcopy(self.data)
            for row in data['exclusions'].values():
                row['reviewer'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(data)

    def test_canonical_names(self):
        for row in self.data['exclusions'].values():
            row['owner']['name'] = 'Renée Example'
            row['reviewer']['name'] = 'Rene\u0301e Example'
        with self.assertRaisesRegex(ValueError, 'independent reviewer'):
            self.check(self.data)
        for row in self.data['exclusions'].values():
            row['reviewer']['name'] = '李 Example'
        self.check(self.data)


if __name__ == '__main__':
    unittest.main()
