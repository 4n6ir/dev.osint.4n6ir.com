import json
import logging
import os
import re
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


def _normalize_source_url(value):
    normalized = str(value or '').strip()
    if not normalized:
        return ''

    return normalized


def _is_debug_metrics_enabled():
    return str(os.environ.get('SEARCH_DEBUG_METRICS', '')).strip().lower() in {'1', 'true', 'yes', 'on'}


def _debug_metrics_snapshot(email, domain, s3_key, sqlite_results, permutations):
    if not _is_debug_metrics_enabled():
        return

    domains_with_multi_sources = sum(
        1 for _fqdn, (_rsld, _rtld, source_urls) in sqlite_results.items()
        if len(_coerce_source_urls(source_urls)) > 1
    )
    permutation_snapshot = [
        {
            'term': str(p.get('permutation', '')),
            'enabled': str(p.get('enabled', 'ON')),
            'unique_domains': int(p.get('unique_domains', 0) or 0),
            'unique_sources': int(p.get('unique_sources', 0) or 0),
        }
        for p in permutations
    ]
    LOGGER.info(
        'metrics_snapshot email=%s domain=%s s3_key=%s result_domains=%d domains_with_multi_sources=%d permutations=%s',
        email,
        domain,
        s3_key,
        len(sqlite_results),
        domains_with_multi_sources,
        json.dumps(permutation_snapshot, separators=(',', ':')),
    )


def _coerce_source_urls(value):
    if isinstance(value, list):
        return [_normalize_source_url(item) for item in value if _normalize_source_url(item)]

    if isinstance(value, tuple):
        return [_normalize_source_url(item) for item in value if _normalize_source_url(item)]

    normalized = _normalize_source_url(value)
    return [normalized] if normalized else []


def _merge_source_urls(*values):
    merged = []
    for value in values:
        for source_url in _coerce_source_urls(value):
            if source_url not in merged:
                merged.append(source_url)
    return merged


def _normalize_result_domain_parts(rsld, rtld):
    normalized_sld = str(rsld or '').strip().lower().rstrip('.')
    normalized_tld = str(rtld or '').strip().lower().strip('.')

    # Some feeds store the full domain in sld and leave tld empty.
    if normalized_sld and not normalized_tld and '.' in normalized_sld:
        fqdn = normalized_sld
        parsed_sld, parsed_tld = fqdn.split('.', 1)
        if parsed_sld and parsed_tld:
            return parsed_sld, parsed_tld, fqdn

    if not normalized_sld or not normalized_tld:
        return '', '', ''

    fqdn = f'{normalized_sld}.{normalized_tld}'
    return normalized_sld, normalized_tld, fqdn


def _sld_matches_permutation(sld_value, permutation_value):
    normalized_sld = str(sld_value or '').strip().lower().rstrip('.')
    normalized_permutation = str(permutation_value or '').strip().lower().rstrip('.')
    if not normalized_sld or not normalized_permutation:
        return False

    if normalized_sld == normalized_permutation:
        return True

    sld_tokens = [token for token in re.split(r'[^a-z0-9]+', normalized_sld) if token]
    return normalized_permutation in sld_tokens


def _add_sqlite_result(sqlite_results, rsld, rtld, source_url):
    normalized_sld, normalized_tld, fqdn = _normalize_result_domain_parts(rsld, rtld)
    if not fqdn:
        return

    existing_entry = sqlite_results.get(fqdn)
    if existing_entry is None:
        sqlite_results[fqdn] = (normalized_sld, normalized_tld, _merge_source_urls(source_url))
        return

    _, _, existing_sources = existing_entry
    sqlite_results[fqdn] = (
        normalized_sld,
        normalized_tld,
        _merge_source_urls(existing_sources, source_url),
    )


def _update_permutation_metrics(aggregate_metrics, term, rows):
    metrics = aggregate_metrics.setdefault(term, {'domains': set(), 'sources': set()})
    for rsld, rtld, url in rows:
        _, _, fqdn = _normalize_result_domain_parts(rsld, rtld)
        if not fqdn:
            continue

        metrics['domains'].add(fqdn)
        normalized_url = _normalize_source_url(url)
        if normalized_url:
            metrics['sources'].add(normalized_url)

    return metrics


def _update_permutation_metrics_from_results(aggregate_metrics, term, sqlite_results):
    metrics = aggregate_metrics.setdefault(term, {'domains': set(), 'sources': set()})
    normalized_term = str(term or '').strip().lower()
    if not normalized_term:
        return metrics

    for fqdn, (rsld, _rtld, source_urls) in sqlite_results.items():
        normalized_sld = str(rsld or '').strip().lower()
        if not _sld_matches_permutation(normalized_sld, normalized_term):
            continue

        metrics['domains'].add(fqdn)
        for normalized_url in _coerce_source_urls(source_urls):
            metrics['sources'].add(normalized_url)

    return metrics


def _build_post_sync_table_results(sqlite_results, stored_items):
    """
    Build expected post-sync table state for results retained in this run.

    Output shape: {fqdn: (sld, tld, [source_urls...])}
    """
    post_sync_results = {}
    for fqdn, (result_sld, result_tld, source_urls) in sqlite_results.items():
        existing_sources = []
        existing_item = stored_items.get(fqdn)
        if isinstance(existing_item, dict):
            existing_sources = _coerce_source_urls(existing_item.get('sources'))

        post_sync_results[fqdn] = (
            result_sld,
            result_tld,
            _merge_source_urls(existing_sources, source_urls),
        )

    return post_sync_results


def _collect_term_match_domains(rows_by_term, terms):
    matched = {}
    for term in terms:
        term_matches = set()
        for rsld, rtld, _url in rows_by_term.get(term, []):
            _, _, fqdn = _normalize_result_domain_parts(rsld, rtld)
            if fqdn:
                term_matches.add(fqdn)
        matched[term] = term_matches
    return matched


def _update_permutation_metrics_from_table_results(
    aggregate_metrics,
    permutations,
    table_results,
    term_match_domains=None,
):
    """
    Update cumulative permutation metrics from post-sync table results.

    When term_match_domains is provided, only FQDNs that were matched for each
    permutation term by the current SQLite query are eligible to count.
    """
    for permutation_entry in permutations:
        term = str(permutation_entry.get('permutation', '')).strip().lower()
        metrics = aggregate_metrics.setdefault(term, {'domains': set(), 'sources': set()})
        allowed_fqdns = None
        if isinstance(term_match_domains, dict):
            allowed_fqdns = term_match_domains.get(term, set())

        if term:
            for fqdn, (result_sld, _result_tld, source_urls) in table_results.items():
                if allowed_fqdns is not None and fqdn not in allowed_fqdns:
                    continue

                normalized_sld = str(result_sld or '').strip().lower()
                if not _sld_matches_permutation(normalized_sld, term):
                    continue

                metrics['domains'].add(fqdn)
                for normalized_url in _coerce_source_urls(source_urls):
                    metrics['sources'].add(normalized_url)

        permutation_entry['unique_domains'] = int(len(metrics['domains']))
        permutation_entry['unique_sources'] = int(len(metrics['sources']))


def _extract_dynamodb_source_urls(item):
    source_attr = item.get('source')
    if not isinstance(source_attr, dict):
        return []

    if 'S' in source_attr:
        return _coerce_source_urls(source_attr.get('S'))

    if 'SS' in source_attr and isinstance(source_attr.get('SS'), list):
        return _coerce_source_urls(source_attr.get('SS'))

    if 'L' in source_attr and isinstance(source_attr.get('L'), list):
        values = []
        for element in source_attr.get('L', []):
            if isinstance(element, dict) and 'S' in element:
                values.append(element.get('S'))
        return _coerce_source_urls(values)

    return []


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

    Returns dict: {result_fqdn: {'sk': sk, 'sources': [url, ...]}}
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
            ProjectionExpression='sk, #source',
            ExpressionAttributeNames={
                '#source': 'source',
            },
        )
        for page in pages:
            for item in page.get('Items', []):
                sk = item['sk']['S']
                # sk format: OSINT#<email>#<domain>#<result_fqdn>#
                parts = sk.rstrip('#').split('#')
                if len(parts) >= 4:
                    result_value = parts[-1]
                    source_urls = _extract_dynamodb_source_urls(item)
                    existing = stored.get(result_value)
                    if existing is None:
                        stored[result_value] = {'sk': sk, 'sources': source_urls}
                    else:
                        existing['sources'] = _merge_source_urls(existing.get('sources', []), source_urls)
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

    sqlite_results: {fqdn: (sld, tld, [source_urls...])}
    stored_items: {fqdn: {'sk': sk, 'sources': [url, ...]}}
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
            for fqdn, (result_sld, result_tld, source_urls) in sqlite_results.items():
                existing_item = stored_items.get(fqdn)
                merged_source_urls = _merge_source_urls(source_urls)

                if existing_item is not None:
                    existing_sources = []
                    if isinstance(existing_item, dict):
                        existing_sources = _coerce_source_urls(existing_item.get('sources'))
                    merged_source_urls = _merge_source_urls(existing_sources, merged_source_urls)

                    if merged_source_urls == existing_sources:
                        continue

                batch.put_item(
                    Item={
                        'pk': 'OSINT#',
                        'sk': f'OSINT#{email}#{domain}#{fqdn}#',
                        'email': email,
                        'domain': domain,
                        'result': f'{result_sld}.{result_tld}',
                        'source': merged_source_urls,
                        'ttl': _ttl_epoch_7_days(),
                    }
                )
                if existing_item is None:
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
    Returns dict: {fqdn: (sld, tld, [source_urls...])}
    """
    enabled_terms = {
        p['permutation'] for p in permutations
        if p['enabled'] == 'ON' and p['permutation']
    }
    rows_by_term = _sqlite_fetch_rows(s3_key, sld, enabled_terms)
    sqlite_results = {}
    for (rsld, rtld, url) in rows_by_term.get(sld, []):
        _add_sqlite_result(sqlite_results, rsld, rtld, url)
    for p in permutations:
        if p['enabled'] != 'ON':
            continue
        term = p['permutation']
        for (rsld, rtld, url) in rows_by_term.get(term, []):
            _add_sqlite_result(sqlite_results, rsld, rtld, url)
    return sqlite_results


def _apply_threshold_and_fetch(
    s3_key,
    sld,
    permutations,
    threshold,
    email,
    domain,
    aggregate_metrics,
    term_match_domains=None,
):
    """
        Fetch rows in one SQLite file, apply threshold logic, and compute metrics.

        - Adds per-file unique domain/source metrics into aggregate_metrics.
        - Updates permutations[*]['unique_domains'] and ['unique_sources'] from aggregate_metrics.
        - Disables any enabled permutation whose cumulative unique_domains exceeds threshold.
        - Returns {fqdn: (sld, tld, [source_urls...])} for the file.
    """
    enabled_terms = {
        p['permutation'] for p in permutations
        if p['enabled'] == 'ON' and p['permutation']
    }
    # Snapshot terms used for this file query. If threshold turns a permutation
    # OFF, it should only affect subsequent files/runs, not visibility of rows
    # that were already fetched for the current file.
    queried_terms = set(enabled_terms)
    rows_by_term = _sqlite_fetch_rows(s3_key, sld, enabled_terms)
    file_term_match_domains = _collect_term_match_domains(rows_by_term, queried_terms)
    if term_match_domains is not None:
        term_match_domains.clear()
        term_match_domains.update(file_term_match_domains)

    sqlite_results = {}
    for (rsld, rtld, url) in rows_by_term.get(sld, []):
        _add_sqlite_result(sqlite_results, rsld, rtld, url)
    for term in queried_terms:
        for (rsld, rtld, url) in rows_by_term.get(term, []):
            _add_sqlite_result(sqlite_results, rsld, rtld, url)

    for p in permutations:
        term = p['permutation']
        metrics = aggregate_metrics.setdefault(term, {'domains': set(), 'sources': set()})
        if term in queried_terms:
            metrics = _update_permutation_metrics_from_results(aggregate_metrics, term, sqlite_results)
        p['unique_domains'] = int(len(metrics['domains']))
        p['unique_sources'] = int(len(metrics['sources']))

    if threshold > 0:
        threshold_exceeded = any(
            p['unique_domains'] > threshold and p['enabled'] == 'ON'
            for p in permutations
        )
        if threshold_exceeded:
            LOGGER.info(
                'threshold_exceeded s3_key=%s email=%s domain=%s threshold=%d',
                s3_key, email, domain, threshold,
            )
            for p in permutations:
                if p['unique_domains'] > threshold and p['enabled'] == 'ON':
                    p['enabled'] = 'OFF'

    _debug_metrics_snapshot(email, domain, s3_key, sqlite_results, permutations)

    return sqlite_results


def _process_message(domain, email, subscription, osintsearch):
    """Core search logic for one SQS message.

    Behaviour matrix
    ----------------
    osintsearch=YES  subscription=NO  → original single-file path (osint.sqlite3).
                                        Threshold applied, watchlist counts updated.
    osintsearch=YES  subscription=YES → all 8 SQLite files searched in order.
                                        Threshold + auto-disable logic applied using
                                        cumulative counts across files;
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
                'unique_domains': 0,
                'unique_sources': 0,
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

        aggregate_metrics = {}

        file_term_match_domains = {}
        sqlite_results = _apply_threshold_and_fetch(
            TARGET_SQLITE_KEY, sld, permutations, threshold, email, domain,
            aggregate_metrics,
            term_match_domains=file_term_match_domains,
        )

        stored_items = _list_table_domains(OSINT_TABLE, email, domain)
        added_count, removed_count = _sync_table(
            email,
            domain,
            sqlite_results,
            stored_items,
            OSINT_TABLE,
        )

        # Persist counts from post-sync table state (source of truth).
        aggregate_table_metrics = {}
        post_sync_results = _build_post_sync_table_results(sqlite_results, stored_items)
        _update_permutation_metrics_from_table_results(
            aggregate_table_metrics,
            permutations,
            post_sync_results,
            term_match_domains=file_term_match_domains,
        )
        _update_watchlist_permutations(email, domain, permutations)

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
                'unique_domains': 0,
                'unique_sources': 0,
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

            aggregate_metrics = {}
            aggregate_table_metrics = {}

            for s3_key in SQLITE_FILES_ORDERED:
                is_final = (s3_key == SQLITE_FINAL_KEY)
                LOGGER.info(
                    'subscription_search_file email=%s domain=%s s3_key=%s is_final=%s',
                    email, domain, s3_key, is_final,
                )
                file_term_match_domains = {}
                file_results = _apply_threshold_and_fetch(
                    s3_key,
                    sld,
                    permutations,
                    threshold,
                    email,
                    domain,
                    aggregate_metrics,
                    term_match_domains=file_term_match_domains,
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

                # Recompute persisted permutation counts from post-sync table data.
                post_sync_results = _build_post_sync_table_results(file_results, stored_items)
                _update_permutation_metrics_from_table_results(
                    aggregate_table_metrics,
                    permutations,
                    post_sync_results,
                    term_match_domains=file_term_match_domains,
                )

                if is_final:
                    # Final file: write complete permutation state + counts
                    # derived from table-backed source of truth.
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
