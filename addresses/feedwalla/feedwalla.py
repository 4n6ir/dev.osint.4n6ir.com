import boto3
import datetime
import ipaddress
import json
import os
import requests
import tempfile


def parse_ip(value):
    try:
        addr = ipaddress.ip_address(value.strip())
        return str(addr), 'IPv4' if addr.version == 4 else 'IPv6'
    except ValueError:
        return None, None


def handler(event, context):
    count = 0

    year = datetime.datetime.now().strftime('%Y')
    month = datetime.datetime.now().strftime('%m')
    day = datetime.datetime.now().strftime('%d')
    hour = datetime.datetime.now().strftime('%H')
    minute = datetime.datetime.now().strftime('%M')

    github_url = os.environ['GITHUB_URL']
    headers = {'User-Agent': f'OSINT ({github_url})'}

    release_response = requests.get('https://api.github.com/repos/jblukach/feedwalla/releases/latest', headers=headers, timeout=60)
    print(f'HTTP Status Code: {release_response.status_code}')
    release_json = release_response.json()
    link = release_json['assets'][0]['browser_download_url']

    response = requests.get(link, headers=headers, timeout=60)
    print(f'HTTP Status Code: {response.status_code}')

    fname = f'{year}-{month}-{day}-{hour}-{minute}-feedwalla.csv'

    with tempfile.TemporaryDirectory(dir='/tmp') as tmpdir:
        fpath = os.path.join(tmpdir, fname)

        with open(fpath, 'w', encoding='utf-8') as f:
            for line in response.text.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                out = line.split('\t')
                if not out:
                    continue

                address, addr_type = parse_ip(out[0])
                if address is None:
                    continue

                f.write(f"{address},{addr_type},26\n")
                count += 1

        print(f'{count} Addresses')

        s3 = boto3.resource('s3')
        s3.meta.client.upload_file(
            fpath,
            os.environ['S3_ADDRESSES_BUCKET'],
            f'feedwalla/{fname}',
            ExtraArgs={'ContentType': 'text/csv'}
        )

    return {'statusCode': 200, 'body': json.dumps('Completed!')}
