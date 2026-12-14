"""Synthetic records only. Never emit a release decision or modify candidate evidence."""
from copy import deepcopy
from itertools import product
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

scope = runpy.run_path(str(Path(__file__).with_name('serverless-scope.py')))


class Review(unittest.TestCase):
    def test_evidence_snapshot(self):
        read = scope['read_evidence']
        with tempfile.TemporaryDirectory(dir=os.getenv('JCODE_SCRATCH_DIR')) as tmp:
            path = Path(tmp) / 'review'
            path.write_bytes(b'abc')
            self.assertEqual(read(path, 3), b'abc')
            with self.assertRaisesRegex(ValueError, 'size limit'):
                read(path, 2)
            replacement = path.with_name('replacement')
            replacement.write_bytes(b'abc')
            real_stat = Path.stat

            def swap(p):
                original = real_stat(p)
                replacement.replace(p)
                return original

            with patch.object(Path, 'stat', swap), self.assertRaisesRegex(ValueError, 'changed before'):
                read(path, 3)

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

    def test_vote_truth_table(self):
        # The four rows and two roles in ScopeReview.complete_iff, holding
        # the other metadata fixed. No successful check grants admission.
        votes = [row[role] for row in self.data['exclusions'].values()
                 for role in ('owner', 'reviewer')]
        self.assertEqual(len(votes), 8)
        for decisions in product(('pending', 'refuse', 'accept'), repeat=8):
            for vote, decision in zip(votes, decisions):
                vote['decision'] = decision
            if decisions == ('accept',) * 8:
                self.check(self.data)
            else:
                with self.assertRaises(ValueError, msg=str(decisions)):
                    self.check(self.data)
            self.assertEqual(self.data['admission'], 'closed')

    def test_ordered_identity_pairs(self):
        rows = list(self.data['exclusions'].values())
        self.assertEqual(len(rows), 4)
        # Both orientations are legal, but swapping roles in only some rows
        # must fail even though the unordered set of people never changes.
        for names in product(('fixture A', 'fixture B'), repeat=8):
            for i, row in enumerate(rows):
                row['owner']['name'], row['reviewer']['name'] = names[2*i:2*i+2]
            if names[0] != names[1] and names == names[:2] * 4:
                self.check(self.data)
            else:
                with self.assertRaises(ValueError, msg=str(names)):
                    self.check(self.data)

    def test_visible_evidence_required(self):
        row = next(iter(self.data['exclusions'].values()))
        for container, field in [(row, 'evidence'), (row, 'exposure'),
                                 (row['owner'], 'reference'), (row['reviewer'], 'reference'),
                                 (self.data['charge_domain'], 'test_reference'),
                                 (self.data['charge_domain'], 'enforcement')]:
            old = container[field]
            for value in ('\u200b', 'ＰＥＮＤＩＮＧ', 'T\u200bBD', '\u0301', '\ufe0f',
                          '\U000e0100', 'PEND\ufe0fING', 'T\U000e0100BD'):
                container[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.check(self.data)
            container[field] = old

    def test_policy_requires_evidence(self):
        for change in (dict(reuse='unknown'), dict(enforcement=''), dict(test_reference='Pending')):
            data = deepcopy(self.data)
            data['charge_domain'].update(change)
            with self.assertRaises(ValueError):
                self.check(data)

    def test_consistent_but_invalid_reviewers(self):
        # Mutate all rows so cross-row inconsistency cannot mask a failure.
        for change in (dict(name='Ｓynthetic owner'), dict(name='synthetic\u200b owner'),
                       dict(name='synthetic owner\ufe0f'), dict(name='synthetic owner\U000e0100'),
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
            row['reviewer']['name'] = 'Rene\ufe0f\u0301e Example'
        with self.assertRaisesRegex(ValueError, 'independent reviewer'):
            self.check(self.data)
        for row in self.data['exclusions'].values():
            row['reviewer']['name'] = '李 Example'
        self.check(self.data)


if __name__ == '__main__':
    unittest.main()
