import json
import os


def handler(event, context):

    print(event)

    del event
    del context

    bucket_name = os.getenv('S3_SQLITE_BUCKET_NAME', '').strip()
    if not bucket_name:
        return {
            'statusCode': 500,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': 'S3_SQLITE_BUCKET_NAME is not set'}),
        }

    mount_path = '/mnt/s3files'
    if not os.path.exists(mount_path):
        return {
            'statusCode': 500,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({'error': f'mount path not found: {mount_path}'}),
        }

    files = []
    for root, _, names in os.walk(mount_path):
        for name in names:
            full_path = os.path.join(root, name)
            relative_key = os.path.relpath(full_path, mount_path)
            stats = os.stat(full_path)
            files.append(
                {
                    'key': relative_key,
                    'size': stats.st_size,
                    'last_modified': stats.st_mtime,
                }
            )

    return {
        'statusCode': 200,
        'headers': {'Content-Type': 'application/json'},
        'body': json.dumps(
            {
                'bucket': bucket_name,
                'count': len(files),
                'files': files,
            },
            default=str,
        ),
    }
