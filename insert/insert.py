import json


def handler(event, context):
    del context

    print(event)

    insert_records = []
    for record in event.get('Records', []):
        if record.get('eventName') == 'INSERT':
            insert_records.append(record)

    if insert_records:
        print(json.dumps(insert_records, default=str))

    return {
        'insert_records': len(insert_records),
    }
