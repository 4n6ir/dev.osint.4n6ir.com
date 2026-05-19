import boto3
import json
import os
import time
from datetime import datetime
from botocore.exceptions import BotoCoreError, ClientError

dynamodb = boto3.client('dynamodb')
sqs = boto3.client('sqs')

STATE_TABLE = os.environ['STATE_TABLE']
SEARCH_SQS_URL = os.environ['SEARCH_SQS_URL']


def _has_active_subscription(subscription_item):
    if not subscription_item:
        return False

    now = int(time.time())
    ttl_attr = subscription_item.get('ttl', {}).get('N', '')
    if ttl_attr:
        try:
            if int(ttl_attr) <= now:
                return False
        except ValueError:
            return False

    status_attr = (subscription_item.get('status', {}).get('S', '') or '').strip().lower()
    if status_attr and status_attr != 'active':
        return False

    return True

def handler(event, context):
    del context

    print(event)

    insert_records = []
    for record in event.get('Records', []):
        if record.get('eventName') == 'INSERT':
            insert_records.append(record)

    for record in insert_records:
        domain = record['dynamodb']['NewImage']['domain']['S']
        email = record['dynamodb']['NewImage']['email']['S']

        # Query state table for lastday
        pk = 'OSINT#'
        sk = f'OSINT#{email}#{domain}#'
        state_response = dynamodb.get_item(
            TableName=STATE_TABLE,
            Key={
                'pk': {'S': pk},
                'sk': {'S': sk}
            }
        )

        current_date = datetime.utcnow().strftime('%Y-%m-%d')
        lastday = state_response.get('Item', {}).get('lastday', {}).get('S')

        if lastday != current_date:
            # Check active subscription
            subscription_sk = f'OSINT#DM#{email}#'
            subscription_response = dynamodb.get_item(
                TableName=STATE_TABLE,
                Key={
                    'pk': {'S': pk},
                    'sk': {'S': subscription_sk}
                }
            )

            is_active = _has_active_subscription(subscription_response.get('Item'))
            if not is_active:
                continue

            # Send event to Search SQS
            message = {
                'domain': domain,
                'email': email,
                'osint_search': 'YES',
                'active_subscription': 'YES'
            }

            try:
                sqs.send_message(
                    QueueUrl=SEARCH_SQS_URL,
                    MessageBody=json.dumps(message)
                )
                print(f"Message sent to Search SQS: {message}")
            except (BotoCoreError, ClientError) as e:
                print(f"Failed to send message to SQS: {e}")
                continue

            # Update state table
            dynamodb.put_item(
                TableName=STATE_TABLE,
                Item={
                    'pk': {'S': pk},
                    'sk': {'S': sk},
                    'lastday': {'S': current_date}
                }
            )

    return {
        'insert_records': len(insert_records),
    }
