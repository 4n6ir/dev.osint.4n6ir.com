import importlib
import os
import unittest
from unittest.mock import patch


os.environ.setdefault('AWS_EC2_METADATA_DISABLED', 'true')
os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
os.environ.setdefault('AWS_REGION', 'us-east-1')
os.environ.setdefault('DIGEST_TABLE', 'digest-table')


class _FakeDigestTable:
    def __init__(self):
        self.items = []

    def put_item(self, Item):
        self.items.append(Item)


class ActionLambdaTests(unittest.TestCase):
    def setUp(self):
        self.action_lambda = importlib.import_module('action.action')
        self.action_lambda = importlib.reload(self.action_lambda)

    def test_insert_event_writes_digest_entry(self):
        fake_digest = _FakeDigestTable()
        event = {
            'Records': [
                {
                    'eventName': 'INSERT',
                    'eventSourceARN': 'arn:aws:dynamodb:us-east-1:111122223333:table/dailyupdate/stream/2026-01-01T00:00:00.000',
                    'dynamodb': {
                        'NewImage': {
                            'email': {'S': 'User@Example.COM'},
                            'domain': {'S': 'Example.COM'},
                        }
                    },
                }
            ]
        }

        with patch.object(self.action_lambda, 'DIGEST', fake_digest):
            result = self.action_lambda.handler(event, None)

        self.assertEqual(result['statusCode'], 200)
        self.assertEqual(result['processed'], 1)
        self.assertEqual(len(fake_digest.items), 1)
        self.assertEqual(fake_digest.items[0]['email'], 'user@example.com')
        self.assertEqual(fake_digest.items[0]['domain'], 'example.com')
        self.assertEqual(fake_digest.items[0]['tbl'], 'dailyupdate')


if __name__ == '__main__':
    unittest.main()
