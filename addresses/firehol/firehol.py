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
    addresses = set()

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

    with tempfile.TemporaryDirectory(dir='/tmp') as tmpdir:
        fpath = os.path.join(tmpdir, fname)

        for feed in feeds:
            response = requests.get(feed, headers=headers, timeout=60)
            print(f'HTTP Status Code: {response.status_code}')
            for line in response.text.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                address, addr_type = parse_ip(line)
                if address is None:
                    continue

                addresses.add((address, addr_type))
                count += 1

        with open(fpath, 'w', encoding='utf-8') as f:
            for address, addr_type in sorted(addresses):
                f.write(f"{address},{addr_type},10\n")

        print(f'{count} Addresses')
        print(f'{len(addresses)} Unique')

        s3 = boto3.resource('s3')
        s3.meta.client.upload_file(
            fpath,
            os.environ['S3_ADDRESSES_BUCKET'],
            f'firehol/{fname}',
            ExtraArgs={'ContentType': 'text/csv'}
        )

    return {'statusCode': 200, 'body': json.dumps('Completed!')}
