import json
from urllib.parse import unquote_plus


TARGET_KEY = 'osint.sqlite3'


def handler(event, context):
	del context

	failures = []
	processed = []

	for record in event.get('Records', []):
		message_id = record.get('messageId', '')
		try:
			body = json.loads(record.get('body', '{}'))
			for s3_record in body.get('Records', []):
				if s3_record.get('eventSource') != 'aws:s3':
					continue

				event_name = s3_record.get('eventName', '')
				if not event_name.startswith('ObjectCreated:'):
					continue

				bucket_name = s3_record.get('s3', {}).get('bucket', {}).get('name', '')
				key = unquote_plus(s3_record.get('s3', {}).get('object', {}).get('key', ''))
				if key != TARGET_KEY:
					continue

				print(f'Received create event for s3://{bucket_name}/{key}')
				processed.append(
					{
						'bucket': bucket_name,
						'key': key,
					}
				)
		except ValueError:
			if message_id:
				failures.append({'itemIdentifier': message_id})

	return {
		'batchItemFailures': failures,
		'processed': processed,
	}
