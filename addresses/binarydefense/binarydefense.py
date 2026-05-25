import boto3
import datetime
import ipaddress
import json
import os
import requests
import tempfile


def handler(event, context):

    count = 0

    year = datetime.datetime.now().strftime('%Y')
    month = datetime.datetime.now().strftime('%m')
    day = datetime.datetime.now().strftime('%d')
    hour = datetime.datetime.now().strftime('%H')
    minute = datetime.datetime.now().strftime('%M')

    github_url = os.environ['GITHUB_URL']
    headers = {'User-Agent': f'OSINT ({github_url})'}

    response = requests.get('https://www.binarydefense.com/banlist.txt', headers=headers, timeout=60)
    print(f'HTTP Status Code: {response.status_code}')
    data = response.text

    fname = f'{year}-{month}-{day}-{hour}-{minute}-binarydefense.csv'

    with tempfile.TemporaryDirectory(dir='/tmp') as tmpdir:
        fpath = os.path.join(tmpdir, fname)

        with open(fpath, 'w', encoding='utf-8') as f:
            for line in data.splitlines():
                if line.startswith('#'):
                    continue
                line = line.strip()
                if not line:
                    continue
                try:
                    addr = ipaddress.ip_address(line)
                    if isinstance(addr, ipaddress.IPv4Address):
                        addr_type = 'IPv4'
                    else:
                        addr_type = 'IPv6'
                    f.write(f"{line},{addr_type},1\n")
                    count += 1
                except ValueError:
                    continue

        print(f'{count} Addresses')

        s3 = boto3.resource('s3')

        s3.meta.client.upload_file(
            fpath,
            os.environ['S3_ADDRESSES_BUCKET'],
            f'binarydefense/{fname}',
            ExtraArgs={
                'ContentType': 'text/csv'
            }
        )

    return {
        'statusCode': 200,
        'body': json.dumps('Completed!')
    }
