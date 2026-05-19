import os

import boto3


S3_CLIENT = boto3.client('s3')


def _latest_source_key(bucket_name: str, target_key: str) -> str:
	paginator = S3_CLIENT.get_paginator('list_objects_v2')
	latest_key = ''
	latest_modified = None

	for page in paginator.paginate(Bucket=bucket_name):
		for obj in page.get('Contents', []):
			key = obj.get('Key', '')
			if not key or key == target_key or not key.endswith('.sqlite3'):
				continue

			modified = obj.get('LastModified')
			if latest_modified is None or (modified is not None and modified > latest_modified):
				latest_key = key
				latest_modified = modified

	if not latest_key:
		raise RuntimeError(f'No source sqlite objects found in s3://{bucket_name}')

	return latest_key


def handler(event, context):
	del event
	del context

	bucket_name = os.environ['S3_SQLITE_BUCKET_NAME']
	target_key = os.environ.get('TARGET_SQLITE_KEY', 'osint.sqlite3')

	source_key = _latest_source_key(bucket_name, target_key)

	S3_CLIENT.copy_object(
		Bucket=bucket_name,
		Key=target_key,
		CopySource={'Bucket': bucket_name, 'Key': source_key},
	)

	print(f'Copied s3://{bucket_name}/{source_key} to s3://{bucket_name}/{target_key}')

	return {
		'bucket': bucket_name,
		'source_key': source_key,
		'target_key': target_key,
	}
