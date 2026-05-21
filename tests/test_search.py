# pyright: reportPrivateUsage=none

import importlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch


os.environ.setdefault('AWS_EC2_METADATA_DISABLED', 'true')
os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
os.environ.setdefault('AWS_REGION', 'us-east-1')
os.environ.setdefault('WATCHLIST_TABLE', 'watchlist-table')
os.environ.setdefault('OSINT_TABLE', 'osint-table')
os.environ.setdefault('MALWARE_TABLE', 'malware-table')
os.environ.setdefault('DAILYREMOVE_TABLE', 'dailyremove-table')
os.environ.setdefault('DAILYUPDATE_TABLE', 'dailyupdate-table')
os.environ.setdefault('WEEKLYREMOVE_TABLE', 'weeklyremove-table')
os.environ.setdefault('WEEKLYUPDATE_TABLE', 'weeklyupdate-table')
os.environ.setdefault('MONTHLYREMOVE_TABLE', 'monthlyremove-table')
os.environ.setdefault('MONTHLYUPDATE_TABLE', 'monthlyupdate-table')
os.environ.setdefault('USERS_TABLE', 'users-table')


class _FakeBatchWriter:
    def __init__(self):
        self.put_items = []
        self.delete_keys = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def put_item(self, Item):
        self.put_items.append(Item)

    def delete_item(self, Key):
        self.delete_keys.append(Key)


class _FakeTable:
    def __init__(self):
        self.writer = _FakeBatchWriter()

    def batch_writer(self):
        return self.writer


class _FakeS3Client:
    def __init__(self, source_path):
        self.source_path = source_path
        self.download_calls = 0
        self.head_calls = 0

    def head_object(self, Bucket, Key):
        del Bucket
        del Key
        self.head_calls += 1
        return {
            'ETag': 'etag-1',
            'ContentLength': os.path.getsize(self.source_path),
        }

    def download_file(self, Bucket, Key, Filename):
        del Bucket
        del Key
        self.download_calls += 1
        shutil.copyfile(self.source_path, Filename)


class SearchLambdaTests(unittest.TestCase):
    def setUp(self):
        self.search_lambda = importlib.import_module('search.search')
        self.search_lambda = importlib.reload(self.search_lambda)
        self.search_lambda.TABLE_CACHE.clear()

    def test_sqlite_connect_downloads_and_reuses_local_copy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = os.path.join(temp_dir, 'source.sqlite3')
            local_path = os.path.join(temp_dir, 'local.sqlite3')
            meta_path = os.path.join(temp_dir, 'local.sqlite3.meta.json')

            conn = sqlite3.connect(source_path)
            conn.execute('CREATE TABLE example (id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
            conn.execute("INSERT INTO example(value) VALUES ('alpha')")
            conn.commit()
            conn.close()

            fake_s3_client = _FakeS3Client(source_path)

            with patch.object(self.search_lambda, 'S3_CLIENT', fake_s3_client), \
                    patch.object(self.search_lambda, 'SQLITE_BUCKET_NAME', 'sqlite-bucket'), \
                    patch.object(self.search_lambda, 'TARGET_SQLITE_KEY', 'osint.sqlite3'), \
                    patch.object(self.search_lambda, '_sqlite_local_path', return_value=local_path), \
                    patch.object(self.search_lambda, '_sqlite_local_metadata_path', return_value=meta_path):
                first_conn = self.search_lambda._sqlite_connect('osint.sqlite3')
                first_rows = first_conn.execute('SELECT value FROM example').fetchall()
                first_conn.close()

                second_conn = self.search_lambda._sqlite_connect('osint.sqlite3')
                second_rows = second_conn.execute('SELECT value FROM example').fetchall()
                second_conn.close()

            self.assertEqual([row['value'] for row in first_rows], ['alpha'])
            self.assertEqual([row['value'] for row in second_rows], ['alpha'])
            self.assertEqual(fake_s3_client.download_calls, 1)
            self.assertEqual(fake_s3_client.head_calls, 2)
            self.assertTrue(os.path.exists(local_path))
            self.assertTrue(os.path.exists(meta_path))

    def test_threshold_exceeded_turns_permutation_off_and_updates_once(self):
        watchlist_item = {
            'sld': 'alpha',
            'permutations': [
                {'permutation': 'bad', 'enabled': 'ON', 'unique_domains': 0, 'unique_sources': 0},
            ],
        }

        final_rows = {
            'alpha': [('alpha', 'com', 'https://source/alpha')],
            'bad': [
                ('bad-1', 'com', 'https://source/bad-a'),
                ('bad-2', 'com', 'https://source/bad-b'),
            ],
        }

        with patch.object(self.search_lambda, '_get_watchlist_item', return_value=watchlist_item), \
                patch.object(self.search_lambda, '_get_user_threshold', return_value=1), \
                patch.object(self.search_lambda, '_sqlite_fetch_rows', return_value=final_rows) as sqlite_fetch_rows, \
                patch.object(self.search_lambda, '_update_watchlist_permutations') as update_watchlist, \
                patch.object(self.search_lambda, '_list_table_domains', return_value={}), \
                patch.object(self.search_lambda, '_sync_table', return_value=(1, 0)) as sync_osint:
            self.search_lambda._process_message('alpha.com', 'user@example.com', 'NO', 'YES')

        sqlite_fetch_rows.assert_called_once_with('osint.sqlite3', 'alpha', {'bad'})
        self.assertEqual(update_watchlist.call_count, 1)

        updated_permutations = update_watchlist.call_args_list[0].args[2]
        self.assertEqual(updated_permutations[0]['permutation'], 'bad')
        self.assertEqual(updated_permutations[0]['enabled'], 'OFF')
        self.assertEqual(updated_permutations[0]['unique_domains'], 2)
        self.assertEqual(updated_permutations[0]['unique_sources'], 2)

        self.assertEqual(sync_osint.call_count, 1)

    def test_sync_table_uses_batch_writes(self):
        fake_table = _FakeTable()
        sqlite_results = {
            'new.com': ('new', 'com', ['https://source/new']),
            'keep.com': ('keep', 'com', ['https://source/keep']),
        }
        stored_items = {
            'keep.com': {
                'sk': 'OSINT#user@example.com#alpha.com#keep.com#',
                'sources': ['https://source/keep'],
            },
            'old.com': {
                'sk': 'OSINT#user@example.com#alpha.com#old.com#',
                'sources': ['https://source/old'],
            },
        }

        with patch.object(self.search_lambda, '_get_table', return_value=fake_table):
            added, removed = self.search_lambda._sync_table(
                email='user@example.com',
                domain='alpha.com',
                sqlite_results=sqlite_results,
                stored_items=stored_items,
                table_name='osint-table',
            )

        self.assertEqual(added, 1)
        self.assertEqual(removed, 1)
        self.assertEqual(len(fake_table.writer.put_items), 1)
        self.assertEqual(fake_table.writer.put_items[0]['result'], 'new.com')
        self.assertEqual(fake_table.writer.put_items[0]['source'], ['https://source/new'])
        self.assertIn('ttl', fake_table.writer.put_items[0])
        self.assertEqual(len(fake_table.writer.delete_keys), 1)
        self.assertEqual(
            fake_table.writer.delete_keys[0]['sk'],
            'OSINT#user@example.com#alpha.com#old.com#',
        )

    def test_collect_sqlite_results_merges_multiple_sources_per_domain(self):
        rows_by_term = {
            'alpha': [
                ('shared', 'com', 'https://source/a'),
                ('shared', 'com', 'https://source/b'),
            ],
            'alt': [
                ('shared', 'com', 'https://source/c'),
            ],
        }

        permutations = [
            {'permutation': 'alt', 'enabled': 'ON', 'unique_domains': 0, 'unique_sources': 0},
        ]

        with patch.object(self.search_lambda, '_sqlite_fetch_rows', return_value=rows_by_term):
            sqlite_results = self.search_lambda._collect_sqlite_results('osint.sqlite3', 'alpha', permutations)

        self.assertIn('shared.com', sqlite_results)
        self.assertEqual(
            sqlite_results['shared.com'],
            ('shared', 'com', ['https://source/a', 'https://source/b', 'https://source/c']),
        )

    def test_sync_table_updates_existing_record_when_new_sources_found(self):
        fake_table = _FakeTable()
        sqlite_results = {
            'keep.com': ('keep', 'com', ['https://source/keep', 'https://source/new']),
        }
        stored_items = {
            'keep.com': {
                'sk': 'OSINT#user@example.com#alpha.com#keep.com#',
                'sources': ['https://source/keep'],
            },
        }

        with patch.object(self.search_lambda, '_get_table', return_value=fake_table):
            added, removed = self.search_lambda._sync_table(
                email='user@example.com',
                domain='alpha.com',
                sqlite_results=sqlite_results,
                stored_items=stored_items,
                table_name='osint-table',
            )

        self.assertEqual(added, 0)
        self.assertEqual(removed, 0)
        self.assertEqual(len(fake_table.writer.put_items), 1)
        self.assertEqual(
            fake_table.writer.put_items[0]['source'],
            ['https://source/keep', 'https://source/new'],
        )

    def test_handler_cleans_up_local_sqlite_copy(self):
        event = {
            'Records': [
                {
                    'messageId': 'msg-1',
                    'body': json.dumps(
                        {
                            'domain': 'alpha.com',
                            'email': 'user@example.com',
                            'subscription': 'NO',
                            'osintsearch': 'YES',
                        }
                    ),
                }
            ]
        }

        with patch.object(self.search_lambda, '_process_message') as process_message, \
                patch.object(self.search_lambda, '_sqlite_cleanup_local_copy') as cleanup_local_copy:
            response = self.search_lambda.handler(event, None)

        process_message.assert_called_once_with('alpha.com', 'user@example.com', 'NO', 'YES')
        cleanup_local_copy.assert_called_once()
        self.assertEqual(response, {'batchItemFailures': []})

    def test_sqlite_target_table_mapping_is_one_to_one(self):
        expected_mapping = {
            'osint.sqlite3': os.environ['OSINT_TABLE'],
            'malware.sqlite3': os.environ['MALWARE_TABLE'],
            'dailyremove.sqlite3': os.environ['DAILYREMOVE_TABLE'],
            'dailyupdate.sqlite3': os.environ['DAILYUPDATE_TABLE'],
            'weeklyremove.sqlite3': os.environ['WEEKLYREMOVE_TABLE'],
            'weeklyupdate.sqlite3': os.environ['WEEKLYUPDATE_TABLE'],
            'monthlyremove.sqlite3': os.environ['MONTHLYREMOVE_TABLE'],
            'monthlyupdate.sqlite3': os.environ['MONTHLYUPDATE_TABLE'],
        }
        self.assertEqual(self.search_lambda.SQLITE_TARGET_TABLE_BY_KEY, expected_mapping)


if __name__ == '__main__':
    unittest.main()
