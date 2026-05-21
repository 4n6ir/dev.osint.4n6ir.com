import json
import logging
import os
import sqlite3
import time

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError


LOGGER = logging.getLogger(__name__)
LOGGER.setLevel(logging.INFO)


_DYNAMODB_CONFIG = Config(
    retries={
        'mode': 'adaptive',
        'max_attempts': 10,
    },
    max_pool_connections=64,
)

DYNAMODB = boto3.resource('dynamodb', config=_DYNAMODB_CONFIG)
DYNAMODB_CLIENT = boto3.client('dynamodb', config=_DYNAMODB_CONFIG)
S3_CLIENT = boto3.client('s3')
TABLE_CACHE = {}
TTL_SECONDS = 7 * 24 * 60 * 60

WATCHLIST_TABLE = os.environ.get('WATCHLIST_TABLE', 'watchlist')
OSINT_TABLE = os.environ.get('OSINT_TABLE', 'osint')
USERS_TABLE = os.environ.get('USERS_TABLE', 'users')
SQLITE_BUCKET_NAME = os.environ.get('S3_SQLITE_BUCKET_NAME', '')
TARGET_SQLITE_KEY = os.environ.get('TARGET_SQLITE_KEY', 'osint.sqlite3')
SQLITE_PATH = '/tmp/osint.sqlite3'
SQLITE_META_PATH = '/tmp/osint.sqlite3.meta.json'


def _get_table(name):
    table = TABLE_CACHE.get(name)
    if table is None:
        table = DYNAMODB.Table(name)
        TABLE_CACHE[name] = table
    return table


def _ttl_epoch_7_days():
    return int(time.time()) + TTL_SECONDS


def _get_watchlist_item(email, domain):
    """Fetch watchlist record: pk=OSINT# sk=OSINT#<email>#<domain>#"""
    table = _get_table(WATCHLIST_TABLE)
    try:
        response = table.get_item(
            Key={
                'pk': 'OSINT#',
                'sk': f'OSINT#{email}#{domain}#',
            }
        )
        return response.get('Item')
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception('get_watchlist_item failed for email=%s domain=%s error=%s', email, domain, exc)
        return None

def _get_user_threshold(email):
    """Retrieve threshold from users table: pk=OSINT# sk=OSINT#<email>#"""
    table = _get_table(USERS_TABLE)
    try:
        response = table.get_item(
            Key={
                'pk': 'OSINT#',
                'sk': f'OSINT#{email}#',
            },
            ProjectionExpression='#th',
            ExpressionAttributeNames={'#th': 'threshold'},
        )
        item = response.get('Item', {})
        raw = item.get('threshold', 0)
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 0
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception('get_user_threshold failed for email=%s error=%s', email, exc)
        return 0


def _update_watchlist_permutations(email, domain, permutations):
    """Write updated permutations list back to the watchlist item."""
    table = _get_table(WATCHLIST_TABLE)
    try:
        table.update_item(
            Key={
                'pk': 'OSINT#',
                'sk': f'OSINT#{email}#{domain}#',
            },
            UpdateExpression='SET permutations = :p',
            ExpressionAttributeValues={':p': permutations},
        )
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception('update_watchlist_permutations failed for email=%s domain=%s error=%s', email, domain, exc)


def _sqlite_local_metadata():
    if not os.path.exists(SQLITE_META_PATH):
        return None

    try:
        with open(SQLITE_META_PATH, 'r', encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _sqlite_store_local_metadata(etag, size):
    with open(SQLITE_META_PATH, 'w', encoding='utf-8') as handle:
        json.dump({'etag': etag, 'size': size}, handle)


def _sqlite_download_local_copy():
    if not SQLITE_BUCKET_NAME:
        raise FileNotFoundError('S3_SQLITE_BUCKET_NAME is not configured')

    metadata = S3_CLIENT.head_object(Bucket=SQLITE_BUCKET_NAME, Key=TARGET_SQLITE_KEY)
    etag = metadata.get('ETag', '')
    size = int(metadata.get('ContentLength', 0) or 0)
    local_metadata = _sqlite_local_metadata()

    if (
        os.path.exists(SQLITE_PATH)
        and local_metadata is not None
        and local_metadata.get('etag') == etag
        and int(local_metadata.get('size', -1)) == size
    ):
        return SQLITE_PATH

    temp_path = SQLITE_PATH + '.download'
    try:
        if os.path.exists(temp_path):
            os.remove(temp_path)

        LOGGER.info(
            'sqlite_download_start bucket=%s key=%s local_path=%s size=%d',
            SQLITE_BUCKET_NAME,
            TARGET_SQLITE_KEY,
            SQLITE_PATH,
            size,
        )
        S3_CLIENT.download_file(SQLITE_BUCKET_NAME, TARGET_SQLITE_KEY, temp_path)

        downloaded_size = os.path.getsize(temp_path)
        if downloaded_size <= 0:
            raise FileNotFoundError(
                f'Downloaded SQLite file is empty for s3://{SQLITE_BUCKET_NAME}/{TARGET_SQLITE_KEY}'
            )

        os.replace(temp_path, SQLITE_PATH)
        _sqlite_store_local_metadata(etag, downloaded_size)
        LOGGER.info(
            'sqlite_download_done bucket=%s key=%s local_path=%s size=%d',
            SQLITE_BUCKET_NAME,
            TARGET_SQLITE_KEY,
            SQLITE_PATH,
            downloaded_size,
        )
        return SQLITE_PATH
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _sqlite_connect():
    sqlite_path = _sqlite_download_local_copy()

    if not os.path.exists(sqlite_path):
        raise FileNotFoundError(f'SQLite not found at {sqlite_path}')

    conn = sqlite3.connect(f'file:{sqlite_path}?mode=ro', uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA query_only = ON')
    conn.execute('PRAGMA temp_store = MEMORY')
    conn.execute('PRAGMA cache_size = -200000')
    return conn


def _sqlite_cleanup_local_copy():
    for path in (SQLITE_PATH, SQLITE_META_PATH):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError as exc:
            LOGGER.warning('sqlite_cleanup_failed path=%s error=%s', path, exc)


def _sqlite_has_fts(conn):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='domains_fts'"
    ).fetchone()
    return row is not None


def _sqlite_all_terms(sld, enabled_permutations):
    terms = [sld]
    for term in sorted(enabled_permutations):
        if term and term not in terms:
            terms.append(term)
    return terms


def _sqlite_can_use_fts_for_terms(terms, use_fts):
    return use_fts and all(len(term) >= 3 for term in terms)


def _sqlite_build_exact_where(terms):
    placeholders = ', '.join('?' for _ in terms)
    return f'd.sld IN ({placeholders})', tuple(terms)


def _sqlite_build_contains_where(terms, use_fts):
    if _sqlite_can_use_fts_for_terms(terms, use_fts):
        match_expression = ' OR '.join(f'"{term.replace(chr(34), chr(34) + chr(34))}"' for term in terms)
        return 'f.sld MATCH ?', (match_expression,), True

    or_clause = ' OR '.join('d.sld LIKE ?' for _ in terms)
    params = tuple(f'%{term}%' for term in terms)
    return or_clause, params, False


def _sqlite_count_rows_by_term(rows, terms, exact_match):
    counts = {term: 0 for term in terms}
    for row in rows:
        row_sld = str(row['sld']).lower()
        for term in terms:
            if exact_match:
                if row_sld == term:
                    counts[term] += 1
            elif term in row_sld:
                counts[term] += 1
    return counts


def _sqlite_group_rows_by_term(rows, terms, exact_match):
    rows_by_term = {term: [] for term in terms}
    for row in rows:
        item = (row['sld'], row['tld'], row['url'] or '')
        row_sld = str(row['sld']).lower()
        for term in terms:
            if exact_match:
                if row_sld == term:
                    rows_by_term[term].append(item)
            elif term in row_sld:
                rows_by_term[term].append(item)
    return rows_by_term


def _sqlite_count_terms(sld, enabled_permutations):
    match_mode = 'exact' if len(sld) < 5 else 'contains'
    started = time.perf_counter()
    conn = _sqlite_connect()
    try:
        use_fts = _sqlite_has_fts(conn)
        all_terms = _sqlite_all_terms(sld, enabled_permutations)
        LOGGER.info(
            'sqlite_count_start sld=%s mode=%s enabled_permutations=%d use_fts=%s',
            sld,
            match_mode,
            len(enabled_permutations),
            use_fts,
        )
        if len(sld) < 5:
            where_clause, params = _sqlite_build_exact_where(all_terms)
            rows = conn.execute(
                f'SELECT d.sld FROM domains d WHERE {where_clause}',
                params,
            ).fetchall()
            counts = _sqlite_count_rows_by_term(rows, all_terms, True)
        else:
            where_clause, params, using_fts_query = _sqlite_build_contains_where(all_terms, use_fts)
            if using_fts_query:
                rows = conn.execute(
                    'SELECT d.sld FROM domains_fts f '
                    'JOIN domains d ON d.pk = f.rowid '
                    f'WHERE {where_clause}',
                    params,
                ).fetchall()
            else:
                rows = conn.execute(
                    f'SELECT d.sld FROM domains d WHERE {where_clause}',
                    params,
                ).fetchall()
            counts = _sqlite_count_rows_by_term(rows, all_terms, False)
        LOGGER.info(
            'sqlite_count_done sld=%s terms=%d elapsed_ms=%d',
            sld,
            len(all_terms),
            int((time.perf_counter() - started) * 1000),
        )
        return counts
    finally:
        conn.close()


def _sqlite_fetch_rows(sld, enabled_permutations):
    match_mode = 'exact' if len(sld) < 5 else 'contains'
    started = time.perf_counter()
    conn = _sqlite_connect()
    try:
        use_fts = _sqlite_has_fts(conn)
        all_terms = _sqlite_all_terms(sld, enabled_permutations)
        LOGGER.info(
            'sqlite_fetch_start sld=%s mode=%s enabled_permutations=%d use_fts=%s',
            sld,
            match_mode,
            len(enabled_permutations),
            use_fts,
        )
        if len(sld) < 5:
            where_clause, params = _sqlite_build_exact_where(all_terms)
            rows = conn.execute(
                'SELECT d.sld, d.tld, desc.url '
                'FROM domains d '
                'INNER JOIN descriptions desc ON desc.id = d.letter '
                f'WHERE {where_clause}',
                params,
            ).fetchall()
            rows_by_term = _sqlite_group_rows_by_term(rows, all_terms, True)
        else:
            where_clause, params, using_fts_query = _sqlite_build_contains_where(all_terms, use_fts)
            if using_fts_query:
                rows = conn.execute(
                    'SELECT d.sld, d.tld, desc.url '
                    'FROM domains_fts f '
                    'JOIN domains d ON d.pk = f.rowid '
                    'INNER JOIN descriptions desc ON desc.id = d.letter '
                    f'WHERE {where_clause}',
                    params,
                ).fetchall()
            else:
                rows = conn.execute(
                    'SELECT d.sld, d.tld, desc.url '
                    'FROM domains d '
                    'INNER JOIN descriptions desc ON desc.id = d.letter '
                    f'WHERE {where_clause}',
                    params,
                ).fetchall()
            rows_by_term = _sqlite_group_rows_by_term(rows, all_terms, False)
        LOGGER.info(
            'sqlite_fetch_done sld=%s terms=%d elapsed_ms=%d',
            sld,
            len(all_terms),
            int((time.perf_counter() - started) * 1000),
        )
        return rows_by_term
    finally:
        conn.close()


def _list_osint_domains(email, domain):
    """
    Return items already stored in osint table:
      pk=OSINT# sk begins_with OSINT#<email>#<domain>#

    Returns dict: {result_fqdn: sk}
    """
    stored = {}
    try:
        paginator = DYNAMODB_CLIENT.get_paginator('query')
        pages = paginator.paginate(
            TableName=OSINT_TABLE,
            KeyConditionExpression='pk = :pk AND begins_with(sk, :prefix)',
            ExpressionAttributeValues={
                ':pk': {'S': 'OSINT#'},
                ':prefix': {'S': f'OSINT#{email}#{domain}#'},
            },
            ProjectionExpression='sk',
        )
        for page in pages:
            for item in page.get('Items', []):
                sk = item['sk']['S']
                # sk format: OSINT#<email>#<domain>#<result_fqdn>#
                parts = sk.rstrip('#').split('#')
                if len(parts) >= 4:
                    result_value = parts[-1]
                    stored[result_value] = sk
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception('list_osint_domains failed for email=%s domain=%s error=%s', email, domain, exc)
    return stored


def _sync_osint_table(email, domain, sqlite_results, stored_items):
    """
    Batch-sync the osint table to reduce request count over the VPC gateway.

    sqlite_results: {fqdn: (sld, tld, source_url)}
    stored_items: {fqdn: sk}
    """
    table = _get_table(OSINT_TABLE)
    added = 0
    removed = 0

    LOGGER.info(
        'sync_osint_start email=%s domain=%s sqlite_results=%d existing=%d',
        email,
        domain,
        len(sqlite_results),
        len(stored_items),
    )

    try:
        with table.batch_writer() as batch:
            for fqdn, (result_sld, result_tld, source_url) in sqlite_results.items():
                if fqdn in stored_items:
                    continue
                batch.put_item(
                    Item={
                        'pk': 'OSINT#',
                        'sk': f'OSINT#{email}#{domain}#{fqdn}#',
                        'email': email,
                        'domain': domain,
                        'result': f'{result_sld}.{result_tld}',
                        'source': source_url,
                        'ttl': _ttl_epoch_7_days(),
                    }
                )
                added += 1

            for fqdn in stored_items:
                if fqdn in sqlite_results:
                    continue
                batch.delete_item(
                    Key={
                        'pk': 'OSINT#',
                        'sk': f'OSINT#{email}#{domain}#{fqdn}#',
                    }
                )
                removed += 1
    except (BotoCoreError, ClientError) as exc:
        LOGGER.exception('sync_osint_table failed for email=%s domain=%s error=%s', email, domain, exc)

    LOGGER.info('sync_osint_done email=%s domain=%s added=%d removed=%d', email, domain, added, removed)
    return added, removed


def _process_message(domain, email, subscription, osintsearch):
    """Core search logic for one SQS message."""

    subscription_upper = str(subscription or '').strip().upper()
    osintsearch_upper = str(osintsearch or '').strip().upper()

    LOGGER.info(
        'process_message_start email=%s domain=%s subscription=%s osintsearch=%s',
        email,
        domain,
        subscription_upper,
        osintsearch_upper,
    )

    # Only handle: subscription=NO and osintsearch=YES (sqlite-only path)
    if subscription_upper != 'NO' or osintsearch_upper != 'YES':
        LOGGER.info(
            'process_message_skip email=%s domain=%s reason=subscription_or_search_flag subscription=%s osintsearch=%s',
            email,
            domain,
            subscription_upper,
            osintsearch_upper,
        )
        return

    # --- 1. Fetch watchlist item to get SLD and permutations ---
    watchlist_item = _get_watchlist_item(email, domain)
    if not watchlist_item:
        LOGGER.warning('process_message_skip email=%s domain=%s reason=watchlist_item_missing', email, domain)
        return

    sld = str(watchlist_item.get('sld', '')).strip().lower()
    if not sld:
        sld = domain.split('.')[0].lower()

    raw_permutations = watchlist_item.get('permutations', [])

    permutations = []
    for p in raw_permutations:
        if not isinstance(p, dict):
            continue
        permutations.append({
            'permutation': str(p.get('permutation', '')).strip().lower(),
            'enabled': str(p.get('enabled', 'ON')).strip().upper(),
            'count': int(p.get('count', 0) or 0),
        })

    LOGGER.info(
        'watchlist_loaded email=%s domain=%s sld=%s permutations_total=%d permutations_enabled=%d',
        email,
        domain,
        sld,
        len(permutations),
        sum(1 for p in permutations if p['enabled'] == 'ON'),
    )

    # --- 2. Retrieve threshold from users table ---
    threshold = _get_user_threshold(email)
    LOGGER.info('threshold_loaded email=%s domain=%s threshold=%d', email, domain, threshold)

    # --- 3. First SQLite search pass ---
    enabled_terms = {
        p['permutation'] for p in permutations
        if p['enabled'] == 'ON' and p['permutation']
    }
    counts = _sqlite_count_terms(sld, enabled_terms)

    # --- 4. Capture per-permutation counts ---
    for p in permutations:
        term = p['permutation']
        if term in counts:
            p['count'] = counts[term]

    # --- 5. Disable permutations exceeding threshold and re-run if needed ---
    if threshold > 0:
        threshold_exceeded = any(
            p['count'] > threshold and p['enabled'] == 'ON'
            for p in permutations
        )

        if threshold_exceeded:
            LOGGER.info('threshold_exceeded email=%s domain=%s threshold=%d', email, domain, threshold)
            for p in permutations:
                if p['count'] > threshold and p['enabled'] == 'ON':
                    p['enabled'] = 'OFF'

            _update_watchlist_permutations(email, domain, permutations)

            # Re-run with only the still-enabled permutations
            enabled_terms = {
                p['permutation'] for p in permutations
                if p['enabled'] == 'ON' and p['permutation']
            }
            counts = _sqlite_count_terms(sld, enabled_terms)

            # Refresh counts using the post-threshold search run.
            for p in permutations:
                term = p['permutation']
                p['count'] = counts.get(term, 0)

    # Persist final permutation state and counts.
    _update_watchlist_permutations(email, domain, permutations)

    rows_by_term = _sqlite_fetch_rows(sld, enabled_terms)

    # --- 6. Build complete sqlite result set: fqdn -> (sld, tld, url) ---
    sqlite_results = {}

    for (rsld, rtld, url) in rows_by_term.get(sld, []):
        fqdn = f'{rsld}.{rtld}'
        sqlite_results[fqdn] = (rsld, rtld, url)

    for p in permutations:
        if p['enabled'] != 'ON':
            continue
        term = p['permutation']
        for (rsld, rtld, url) in rows_by_term.get(term, []):
            fqdn = f'{rsld}.{rtld}'
            if fqdn not in sqlite_results:
                sqlite_results[fqdn] = (rsld, rtld, url)

    # --- 7. Sync osint DynamoDB table with sqlite results ---
    stored_items = _list_osint_domains(email, domain)  # {result_fqdn: sk}
    added_count, removed_count = _sync_osint_table(email, domain, sqlite_results, stored_items)

    LOGGER.info(
        'process_message_done email=%s domain=%s sqlite_results=%d previous=%d added=%d removed=%d',
        email,
        domain,
        len(sqlite_results),
        len(stored_items),
        added_count,
        removed_count,
    )


def handler(event, context):
    del context

    LOGGER.info('handler_start records=%d', len(event.get('Records', [])))

    failures = []

    try:
        for record in event.get('Records', []):
            message_id = record.get('messageId', '')
            try:
                body = json.loads(record.get('body', '{}'))
                domain = str(body.get('domain', '')).strip().lower()
                email = str(body.get('email', '')).strip().lower()
                subscription = str(body.get('subscription', '')).strip()
                osintsearch = str(body.get('osintsearch', '')).strip()

                if not domain or not email:
                    LOGGER.warning('record_skip message_id=%s reason=missing_domain_or_email body=%s', message_id, body)
                    continue

                _process_message(domain, email, subscription, osintsearch)

            except (ValueError, KeyError, FileNotFoundError, sqlite3.Error, BotoCoreError, ClientError) as exc:
                LOGGER.exception('record_error message_id=%s error=%s', message_id, exc)
                failures.append({'itemIdentifier': message_id})
    finally:
        _sqlite_cleanup_local_copy()

    LOGGER.info('handler_done records=%d failures=%d', len(event.get('Records', [])), len(failures))
    return {'batchItemFailures': failures}
