import boto3
import datetime
import ipaddress
import json
import os
import requests
import tempfile


def parse_network(value):
    value = value.strip()
    try:
        net = ipaddress.ip_network(value, strict=False)
        addr_type = 'IPv4' if net.version == 4 else 'IPv6'
        return str(net), addr_type
    except ValueError:
        return None, None


def handler(event, context):
    year = datetime.datetime.now().strftime('%Y')
    month = datetime.datetime.now().strftime('%m')
    day = datetime.datetime.now().strftime('%d')
    hour = datetime.datetime.now().strftime('%H')
    minute = datetime.datetime.now().strftime('%M')

    feeds = [
        'https://iplists.firehol.org/files/firehol_abusers_1d.netset',
        'https://iplists.firehol.org/files/firehol_anonymous.netset',
        'https://iplists.firehol.org/files/firehol_level1.netset',
        'https://iplists.firehol.org/files/firehol_level2.netset',
        'https://iplists.firehol.org/files/firehol_level3.netset',
        'https://iplists.firehol.org/files/firehol_level4.netset',
        'https://iplists.firehol.org/files/firehol_proxies.netset',
        'https://iplists.firehol.org/files/firehol_webserver.netset',
    ]

    github_url = os.environ['GITHUB_URL']
    headers = {'User-Agent': f'OSINT ({github_url})'}

    fname = f'{year}-{month}-{day}-{hour}-{minute}-firehol.csv'

    seen = set()
    count = 0

    with tempfile.TemporaryDirectory(dir='/tmp') as tmpdir:
        fpath = os.path.join(tmpdir, fname)

        with open(fpath, 'w', encoding='utf-8') as f:
            for feed in feeds:
                response = requests.get(feed, headers=headers, timeout=60, stream=True)
                print(f'{feed} HTTP Status Code: {response.status_code}')
                feed_count = 0
                for raw in response.iter_lines():
                    line = raw.decode('utf-8', errors='replace').strip() if isinstance(raw, bytes) else raw.strip()
                    if not line or line.startswith('#'):
                        continue

                    address, addr_type = parse_network(line)
                    if address is None:
                        continue

                    if address not in seen:
                        seen.add(address)
                        f.write(f"{address},{addr_type},10\n")
                        count += 1
                        feed_count += 1

                print(f'{feed} -> {feed_count} entries')

        print(f'{count} Unique Addresses')

        s3 = boto3.resource('s3')
        s3.meta.client.upload_file(
            fpath,
            os.environ['S3_ADDRESSES_BUCKET'],
            f'firehol/{fname}',
            ExtraArgs={'ContentType': 'text/csv'}
        )

    return {'statusCode': 200, 'body': json.dumps('Completed!')}
