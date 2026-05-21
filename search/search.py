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
MALWARE_TABLE = os.environ.get('MALWARE_TABLE', 'malware')
DAILYREMOVE_TABLE = os.environ.get('DAILYREMOVE_TABLE', 'dailyremove')
DAILYUPDATE_TABLE = os.environ.get('DAILYUPDATE_TABLE', 'dailyupdate')
WEEKLYREMOVE_TABLE = os.environ.get('WEEKLYREMOVE_TABLE', 'weeklyremove')
WEEKLYUPDATE_TABLE = os.environ.get('WEEKLYUPDATE_TABLE', 'weeklyupdate')
MONTHLYREMOVE_TABLE = os.environ.get('MONTHLYREMOVE_TABLE', 'monthlyremove')
MONTHLYUPDATE_TABLE = os.environ.get('MONTHLYUPDATE_TABLE', 'monthlyupdate')
USERS_TABLE = os.environ.get('USERS_TABLE', 'users')
SQLITE_BUCKET_NAME = os.environ.get('S3_SQLITE_BUCKET_NAME', '')

# Ordered list of SQLite files searched when subscription=YES.
# Index 0 is the base OSINT file; the final entry is the threshold/count
# gate for watchlist writes when both osintsearch and subscription are YES.
SQLITE_FILES_ORDERED = [
    'osint.sqlite3',
    'malware.sqlite3',
    'dailyremove.sqlite3',
    'dailyupdate.sqlite3',
    'weeklyremove.sqlite3',
    'weeklyupdate.sqlite3',
    'monthlyremove.sqlite3',
    'monthlyupdate.sqlite3',
]
SQLITE_FINAL_KEY = SQLITE_FILES_ORDERED[-1]  # monthlyupdate.sqlite3

SQLITE_TARGET_TABLE_BY_KEY = {
    'osint.sqlite3': OSINT_TABLE,
    'malware.sqlite3': MALWARE_TABLE,
    'dailyremove.sqlite3': DAILYREMOVE_TABLE,
    'dailyupdate.sqlite3': DAILYUPDATE_TABLE,
    'weeklyremove.sqlite3': WEEKLYREMOVE_TABLE,
    'weeklyupdate.sqlite3': WEEKLYUPDATE_TABLE,
    'monthlyremove.sqlite3': MONTHLYREMOVE_TABLE,
    'monthlyupdate.sqlite3': MONTHLYUPDATE_TABLE,
}

# Legacy single-file constants kept for backward-compat with env override.
TARGET_SQLITE_KEY = os.environ.get('TARGET_SQLITE_KEY', 'osint.sqlite3')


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


def _sqlite_local_path(s3_key):
    safe = s3_key.replace('/', '_')
    return f'/tmp/{safe}'


def _sqlite_local_metadata_path(s3_key):
    return _sqlite_local_path(s3_key) + '.meta.json'


def _sqlite_local_metadata(s3_key):
    meta_path = _sqlite_local_metadata_path(s3_key)
    if not os.path.exists(meta_path):
        return None

    try:
        with open(meta_path, 'r', encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _sqlite_store_local_metadata(s3_key, etag, size):
    meta_path = _sqlite_local_metadata_path(s3_key)
    with open(meta_path, 'w', encoding='utf-8') as handle:
        json.dump({'etag': etag, 'size': size}, handle)


def _sqlite_download_local_copy(s3_key):
    if not SQLITE_BUCKET_NAME:
        raise FileNotFoundError('S3_SQLITE_BUCKET_NAME is not configured')

    local_path = _sqlite_local_path(s3_key)
    metadata = S3_CLIENT.head_object(Bucket=SQLITE_BUCKET_NAME, Key=s3_key)
    etag = metadata.get('ETag', '')
    size = int(metadata.get('ContentLength', 0) or 0)
    local_metadata = _sqlite_local_metadata(s3_key)

    if (
        os.path.exists(local_path)
        and local_metadata is not None
        and local_metadata.get('etag') == etag
        and int(local_metadata.get('size', -1)) == size
    ):
        return local_path

    temp_path = local_path + '.download'
    try:
        if os.path.exists(temp_path):
            os.remove(temp_path)

        LOGGER.info(
            'sqlite_download_start bucket=%s key=%s local_path=%s size=%d',
            SQLITE_BUCKET_NAME,
            s3_key,
            local_path,
            size,
        )
        S3_CLIENT.download_file(SQLITE_BUCKET_NAME, s3_key, temp_path)

        downloaded_size = os.path.getsize(temp_path)
        if downloaded_size <= 0:
            raise FileNotFoundError(
                f'Downloaded SQLite file is empty for s3://{SQLITE_BUCKET_NAME}/{s3_key}'
            )

        os.replace(temp_path, local_path)
        _sqlite_store_local_metadata(s3_key, etag, downloaded_size)
        LOGGER.info(
            'sqlite_download_done bucket=%s key=%s local_path=%s size=%d',
            SQLITE_BUCKET_NAME,
            s3_key,
            local_path,
            downloaded_size,
        )
        return local_path
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _sqlite_connect(s3_key):
    sqlite_path = _sqlite_download_local_copy(s3_key)

    if not os.path.exists(sqlite_path):
        raise FileNotFoundError(f'SQLite not found at {sqlite_path}')

    conn = sqlite3.connect(f'file:{sqlite_path}?mode=ro', uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA query_only = ON')
    conn.execute('PRAGMA temp_store = MEMORY')
    conn.execute('PRAGMA cache_size = -200000')
    return conn


def _sqlite_cleanup_local_copy():
    all_keys = set(SQLITE_FILES_ORDERED) | {TARGET_SQLITE_KEY}
    for s3_key in all_keys:
        _sqlite_delete_one(s3_key)


def _sqlite_delete_one(s3_key):
    """Remove a single SQLite file and its metadata from /tmp to free disk space."""
    for path in (_sqlite_local_path(s3_key), _sqlite_local_metadata_path(s3_key)):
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


def _sqlite_count_terms(s3_key, sld, enabled_permutations):
    match_mode = 'exact' if len(sld) < 5 else 'contains'
    started = time.perf_counter()
    conn = _sqlite_connect(s3_key)
    try:
        use_fts = _sqlite_has_fts(conn)
        all_terms = _sqlite_all_terms(sld, enabled_permutations)
        LOGGER.info(
            'sqlite_count_start s3_key=%s sld=%s mode=%s enabled_permutations=%d use_fts=%s',
            s3_key,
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
            'sqlite_count_done s3_key=%s sld=%s terms=%d elapsed_ms=%d',
            s3_key,
            sld,
            len(all_terms),
            int((time.perf_counter() - started) * 1000),
        )
        return counts
    finally:
        conn.close()


def _sqlite_fetch_rows(s3_key, sld, enabled_permutations):
    match_mode = 'exact' if len(sld) < 5 else 'contains'
    started = time.perf_counter()
    conn = _sqlite_connect(s3_key)
    try:
        use_fts = _sqlite_has_fts(conn)
        all_terms = _sqlite_all_terms(sld, enabled_permutations)
        LOGGER.info(
            'sqlite_fetch_start s3_key=%s sld=%s mode=%s enabled_permutations=%d use_fts=%s',
            s3_key,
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
            'sqlite_fetch_done s3_key=%s sld=%s terms=%d elapsed_ms=%d',
            s3_key,
            sld,
            len(all_terms),
            int((time.perf_counter() - started) * 1000),
        )
        return rows_by_term
    finally:
        conn.close()


def _list_table_domains(table_name, email, domain):
    """
    Return items already stored in osint table:
      pk=OSINT# sk begins_with OSINT#<email>#<domain>#

    Returns dict: {result_fqdn: sk}
    """
    stored = {}
    try:
        paginator = DYNAMODB_CLIENT.get_paginator('query')
        pages = paginator.paginate(
            TableName=table_name,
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
        LOGGER.exception(
            'list_table_domains failed table=%s email=%s domain=%s error=%s',
            table_name,
            email,
            domain,
            exc,
        )
    return stored


def _sync_table(email, domain, sqlite_results, stored_items, table_name):
    """
    Batch-sync the osint table to reduce request count over the VPC gateway.

    sqlite_results: {fqdn: (sld, tld, source_url)}
    stored_items: {fqdn: sk}
    """
    table = _get_table(table_name)
    added = 0
    removed = 0

    LOGGER.info(
        'sync_table_start table=%s email=%s domain=%s sqlite_results=%d existing=%d',
        table_name,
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
        LOGGER.exception(
            'sync_table failed table=%s email=%s domain=%s error=%s',
            table_name,
            email,
            domain,
            exc,
        )

    LOGGER.info(
        'sync_table_done table=%s email=%s domain=%s added=%d removed=%d',
        table_name,
        email,
        domain,
        added,
        removed,
    )
    return added, removed


def _collect_sqlite_results(s3_key, sld, permutations):
    """
    Search one SQLite file and return accumulated domain results.
    Does NOT modify permutation state and does NOT apply threshold logic.
    Returns dict: {fqdn: (sld, tld, url)}
    """
    enabled_terms = {
        p['permutation'] for p in permutations
        if p['enabled'] == 'ON' and p['permutation']
    }
    rows_by_term = _sqlite_fetch_rows(s3_key, sld, enabled_terms)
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
    return sqlite_results


def _apply_threshold_and_fetch(s3_key, sld, permutations, threshold, email, domain, persist_on_disable):
    """
    Count terms in one SQLite file, apply threshold logic, fetch rows.

    - Updates permutations[*]['count'] with counts from this file.
    - Disables any permutation whose count exceeds threshold (in-place).
    - If persist_on_disable is True, writes the permutation state to watchlist
      immediately when any permutation is disabled (to survive restarts).
    - Returns {fqdn: (sld, tld, url)} for the file.
    """
    enabled_terms = {
        p['permutation'] for p in permutations
        if p['enabled'] == 'ON' and p['permutation']
    }
    counts = _sqlite_count_terms(s3_key, sld, enabled_terms)
    for p in permutations:
        term = p['permutation']
        if term in counts:
            p['count'] = counts[term]

    if threshold > 0:
        threshold_exceeded = any(
            p['count'] > threshold and p['enabled'] == 'ON'
            for p in permutations
        )
        if threshold_exceeded:
            LOGGER.info(
                'threshold_exceeded s3_key=%s email=%s domain=%s threshold=%d',
                s3_key, email, domain, threshold,
            )
            for p in permutations:
                if p['count'] > threshold and p['enabled'] == 'ON':
                    p['enabled'] = 'OFF'

            if persist_on_disable:
                _update_watchlist_permutations(email, domain, permutations)

            # Re-count with reduced enabled set.
            enabled_terms = {
                p['permutation'] for p in permutations
                if p['enabled'] == 'ON' and p['permutation']
            }
            counts = _sqlite_count_terms(s3_key, sld, enabled_terms)
            for p in permutations:
                term = p['permutation']
                p['count'] = counts.get(term, 0)

    rows_by_term = _sqlite_fetch_rows(s3_key, sld, enabled_terms)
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
    return sqlite_results


def _process_message(domain, email, subscription, osintsearch):
    """Core search logic for one SQS message.

    Behaviour matrix
    ----------------
    osintsearch=YES  subscription=NO  → original single-file path (osint.sqlite3).
                                        Threshold applied, watchlist counts updated.
    osintsearch=YES  subscription=YES → all 8 SQLite files searched in order.
                                        Threshold + auto-disable logic applied per file;
                                        permutation state (enabled/disabled) carries
                                        forward across files.  Watchlist counts written
                                        only after the final file (monthlyupdate.sqlite3).
    osintsearch=NO   subscription=YES → files 1-7 searched (osint.sqlite3 skipped).
                                        No threshold checking, no watchlist permutation
                                        updates.  Results accumulated and osint table
                                        synced once at the end.
    anything else                     → skipped.
    """

    subscription_upper = str(subscription or '').strip().upper()
    osintsearch_upper = str(osintsearch or '').strip().upper()

    LOGGER.info(
        'process_message_start email=%s domain=%s subscription=%s osintsearch=%s',
        email,
        domain,
        subscription_upper,
        osintsearch_upper,
    )

    # ---------------------------------------------------------------
    # Case A: subscription=NO, osintsearch=YES  (original behaviour)
    # ---------------------------------------------------------------
    if subscription_upper == 'NO' and osintsearch_upper == 'YES':
        watchlist_item = _get_watchlist_item(email, domain)
        if not watchlist_item:
            LOGGER.warning('process_message_skip email=%s domain=%s reason=watchlist_item_missing', email, domain)
            return

        sld = str(watchlist_item.get('sld', '')).strip().lower() or domain.split('.')[0].lower()
        raw_permutations = watchlist_item.get('permutations', [])
        permutations = [
            {
                'permutation': str(p.get('permutation', '')).strip().lower(),
                'enabled': str(p.get('enabled', 'ON')).strip().upper(),
                'count': int(p.get('count', 0) or 0),
            }
            for p in raw_permutations if isinstance(p, dict)
        ]

        LOGGER.info(
            'watchlist_loaded email=%s domain=%s sld=%s permutations_total=%d permutations_enabled=%d',
            email, domain, sld, len(permutations),
            sum(1 for p in permutations if p['enabled'] == 'ON'),
        )

        threshold = _get_user_threshold(email)
        LOGGER.info('threshold_loaded email=%s domain=%s threshold=%d', email, domain, threshold)

        sqlite_results = _apply_threshold_and_fetch(
            TARGET_SQLITE_KEY, sld, permutations, threshold, email, domain,
            persist_on_disable=True,
        )

        # Always persist final state + counts.
        _update_watchlist_permutations(email, domain, permutations)

        stored_items = _list_table_domains(OSINT_TABLE, email, domain)
        added_count, removed_count = _sync_table(
            email,
            domain,
            sqlite_results,
            stored_items,
            OSINT_TABLE,
        )

        LOGGER.info(
            'process_message_done email=%s domain=%s sqlite_results=%d previous=%d added=%d removed=%d',
            email, domain, len(sqlite_results), len(stored_items), added_count, removed_count,
        )
        return

    # ---------------------------------------------------------------
    # Cases B & C: subscription=YES
    # ---------------------------------------------------------------
    if subscription_upper == 'YES':
        watchlist_item = _get_watchlist_item(email, domain)
        if not watchlist_item:
            LOGGER.warning('process_message_skip email=%s domain=%s reason=watchlist_item_missing', email, domain)
            return

        sld = str(watchlist_item.get('sld', '')).strip().lower() or domain.split('.')[0].lower()
        raw_permutations = watchlist_item.get('permutations', [])
        permutations = [
            {
                'permutation': str(p.get('permutation', '')).strip().lower(),
                'enabled': str(p.get('enabled', 'ON')).strip().upper(),
                'count': int(p.get('count', 0) or 0),
            }
            for p in raw_permutations if isinstance(p, dict)
        ]

        LOGGER.info(
            'watchlist_loaded email=%s domain=%s sld=%s permutations_total=%d permutations_enabled=%d',
            email, domain, sld, len(permutations),
            sum(1 for p in permutations if p['enabled'] == 'ON'),
        )

        total_added = 0
        total_removed = 0
        files_synced = 0

        if osintsearch_upper == 'YES':
            # Case B: threshold + auto-disable across all files; watchlist counts
            # written only after the final file.
            threshold = _get_user_threshold(email)
            LOGGER.info('threshold_loaded email=%s domain=%s threshold=%d', email, domain, threshold)

            for s3_key in SQLITE_FILES_ORDERED:
                is_final = (s3_key == SQLITE_FINAL_KEY)
                LOGGER.info(
                    'subscription_search_file email=%s domain=%s s3_key=%s is_final=%s',
                    email, domain, s3_key, is_final,
                )
                file_results = _apply_threshold_and_fetch(
                    s3_key, sld, permutations, threshold, email, domain,
                    # Persist disables mid-stream so state survives a restart.
                    persist_on_disable=not is_final,
                )

                target_table = SQLITE_TARGET_TABLE_BY_KEY.get(s3_key, OSINT_TABLE)
                stored_items = _list_table_domains(target_table, email, domain)
                added_count, removed_count = _sync_table(
                    email,
                    domain,
                    file_results,
                    stored_items,
                    target_table,
                )
                total_added += added_count
                total_removed += removed_count
                files_synced += 1

                if is_final:
                    # Final file: write complete permutation state + counts.
                    _update_watchlist_permutations(email, domain, permutations)

                # Free disk space before downloading the next file.
                _sqlite_delete_one(s3_key)

        else:
            # Case C: subscription=YES, osintsearch=NO — skip osint.sqlite3,
            # no threshold, no watchlist updates.
            for s3_key in SQLITE_FILES_ORDERED[1:]:
                LOGGER.info(
                    'subscription_search_file email=%s domain=%s s3_key=%s',
                    email, domain, s3_key,
                )
                file_results = _collect_sqlite_results(s3_key, sld, permutations)

                target_table = SQLITE_TARGET_TABLE_BY_KEY.get(s3_key, OSINT_TABLE)
                stored_items = _list_table_domains(target_table, email, domain)
                added_count, removed_count = _sync_table(
                    email,
                    domain,
                    file_results,
                    stored_items,
                    target_table,
                )
                total_added += added_count
                total_removed += removed_count
                files_synced += 1

                # Free disk space before downloading the next file.
                _sqlite_delete_one(s3_key)

        LOGGER.info(
            'process_message_done email=%s domain=%s files_synced=%d added=%d removed=%d',
            email,
            domain,
            files_synced,
            total_added,
            total_removed,
        )
        return

    # ---------------------------------------------------------------
    # All other flag combinations → skip.
    # ---------------------------------------------------------------
    LOGGER.info(
        'process_message_skip email=%s domain=%s reason=flag_combination subscription=%s osintsearch=%s',
        email, domain, subscription_upper, osintsearch_upper,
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
