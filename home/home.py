import base64
import binascii
import html
import json
import os
import time

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


API_ENDPOINT = os.getenv('API_ENDPOINT', '')
LOGOUT_ENDPOINT = os.getenv('LOGOUT_ENDPOINT', '')
USER_INFO_ENDPOINT = os.getenv('USER_INFO_ENDPOINT', '')

HTTP_SESSION = requests.Session() if requests else None
DYNAMODB = boto3.resource('dynamodb')
DYNAMODB_CLIENT = boto3.client('dynamodb')

TABLE_CACHE = {}
IDENTITY_CACHE = {}
IDENTITY_CACHE_TTL_SECONDS = 300
IDENTITY_CACHE_MAX_ENTRIES = 256

# Simple keyboard neighborhood map for replacement/insertion strategies.
_QWERTY_NEIGHBORS = {
    'a': 'qwsz', 'b': 'vghn', 'c': 'xdfv', 'd': 'erfcxs', 'e': 'rdsw',
    'f': 'rtgvcd', 'g': 'tyhbvf', 'h': 'yujnbg', 'i': 'uojk', 'j': 'uikmnh',
    'k': 'iolmj', 'l': 'opk', 'm': 'njk', 'n': 'bhjm', 'o': 'pikl',
    'p': 'ol', 'q': 'wa', 'r': 'tfde', 's': 'wedxza', 't': 'ygfr',
    'u': 'yihj', 'v': 'cfgb', 'w': 'qase', 'x': 'zsdc', 'y': 'uhgt',
    'z': 'asx',
    '0': '9', '1': '2', '2': '13', '3': '24', '4': '35',
    '5': '46', '6': '57', '7': '68', '8': '79', '9': '80'
}


def _get_table(table_name):
    if table_name not in TABLE_CACHE:
        TABLE_CACHE[table_name] = DYNAMODB.Table(table_name)
    return TABLE_CACHE[table_name]


def _get_env_table(env_key, default_name):
    return _get_table(os.getenv(env_key, default_name))


def _table_name_from_env(value):
    if not isinstance(value, str):
        return ''

    normalized = value.strip()
    if not normalized:
        return ''

    marker = ':table/'
    if marker in normalized:
        return normalized.split(marker, 1)[1]

    return normalized


def _resolve_table_identifiers(*env_keys):
    identifiers = []
    for key in env_keys:
        raw_value = os.getenv(key, '').strip()
        if not raw_value:
            continue

        parsed_name = _table_name_from_env(raw_value)
        if raw_value not in identifiers:
            identifiers.append(raw_value)
        if parsed_name and parsed_name not in identifiers:
            identifiers.append(parsed_name)

    return identifiers


def _resolve_exact_table_identifier(env_key, default_name=''):
    raw_value = os.getenv(env_key, '').strip()
    if raw_value:
        return [raw_value]

    if default_name:
        return [default_name]

    return []


def _resolve_query_table_targets(env_key, default_name=''):
    targets = []
    identifiers = _resolve_exact_table_identifier(env_key, default_name)

    for identifier in identifiers:
        raw_identifier = (identifier or '').strip()
        if raw_identifier and raw_identifier not in targets:
            targets.append(raw_identifier)

        parsed_name = _table_name_from_env(raw_identifier)
        if parsed_name and parsed_name not in targets:
            targets.append(parsed_name)

    return targets


def _get_method(event):
    request_context = event.get('requestContext') or {}
    http_context = request_context.get('http') or {}
    return (http_context.get('method') or event.get('httpMethod') or 'GET').upper()


def _get_body(event):
    body = event.get('body') or ''
    if event.get('isBase64Encoded') and body:
        try:
            body = base64.b64decode(body, validate=True).decode('utf-8')
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return ''
    return body


def _get_authorization(event):
    authorization = event.get('authorization')
    if isinstance(authorization, str) and authorization:
        return authorization

    headers = event.get('headers') or {}
    return headers.get('authorization') or headers.get('Authorization') or ''


def _sanitize_event_for_logging(event):
    if not isinstance(event, dict):
        return event

    sanitized = dict(event)
    if isinstance(sanitized.get('authorization'), str):
        sanitized['authorization'] = '***'

    headers = sanitized.get('headers')
    if isinstance(headers, dict):
        sanitized_headers = dict(headers)
        if 'Authorization' in sanitized_headers:
            sanitized_headers['Authorization'] = '***'
        if 'authorization' in sanitized_headers:
            sanitized_headers['authorization'] = '***'
        sanitized['headers'] = sanitized_headers

    return sanitized


def _normalize_authorization(authorization_header):
    if not isinstance(authorization_header, str):
        return ''

    normalized = authorization_header.strip()
    if not normalized:
        return ''

    if normalized.lower().startswith('bearer '):
        return normalized

    return f'Bearer {normalized}'


def _decode_jwt_payload(authorization_header):
    normalized = _normalize_authorization(authorization_header)
    if not normalized or ' ' not in normalized:
        return {}

    token = normalized.split(' ', 1)[1].strip()
    parts = token.split('.')
    if len(parts) != 3:
        return {}

    payload = parts[1]
    pad = '=' * (-len(payload) % 4)

    try:
        raw_payload = base64.urlsafe_b64decode(payload + pad)
        parsed = json.loads(raw_payload.decode('utf-8'))
    except (binascii.Error, UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return {}

    if not isinstance(parsed, dict):
        return {}

    return parsed


def _build_identity(payload, default_region):
    email = (
        payload.get('email')
        or payload.get('username')
        or payload.get('cognito:username')
        or 'unknown'
    )
    region = (
        payload.get('region')
        or payload.get('zoneinfo')
        or payload.get('locale')
        or default_region
        or 'unknown'
    )

    return {
        'email': str(email),
        'region': str(region),
    }


def _get_cached_identity(normalized_authorization):
    cached_entry = IDENTITY_CACHE.get(normalized_authorization)
    if not cached_entry:
        return None

    cached_at, identity = cached_entry
    if (time.time() - cached_at) > IDENTITY_CACHE_TTL_SECONDS:
        IDENTITY_CACHE.pop(normalized_authorization, None)
        return None

    return dict(identity)


def _cache_identity(normalized_authorization, identity):
    if not normalized_authorization or not identity or identity.get('email') == 'unknown':
        return

    if len(IDENTITY_CACHE) >= IDENTITY_CACHE_MAX_ENTRIES:
        oldest_key = min(IDENTITY_CACHE, key=lambda key: IDENTITY_CACHE[key][0])
        IDENTITY_CACHE.pop(oldest_key, None)

    IDENTITY_CACHE[normalized_authorization] = (time.time(), dict(identity))


def _fetch_user_identity(authorization_header):
    default_region = os.getenv('AWS_REGION') or os.getenv('AWS_DEFAULT_REGION') or 'us-east-1'
    normalized_authorization = _normalize_authorization(authorization_header)
    if not normalized_authorization:
        return {'email': 'unknown', 'region': default_region}

    cached_identity = _get_cached_identity(normalized_authorization)
    if cached_identity is not None:
        return cached_identity

    if USER_INFO_ENDPOINT and HTTP_SESSION is not None:
        try:
            response = HTTP_SESSION.get(
                USER_INFO_ENDPOINT,
                headers={'Authorization': normalized_authorization},
                timeout=3,
            )
            if response.ok:
                identity = _build_identity(response.json(), default_region)
                _cache_identity(normalized_authorization, identity)
                return identity
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            pass
        except requests.RequestException:  # type: ignore[union-attr]
            pass

    identity = _build_identity(_decode_jwt_payload(normalized_authorization), default_region)
    _cache_identity(normalized_authorization, identity)
    return identity


def _normalize_domain(entry):
    if not isinstance(entry, str):
        return ''
    return entry.strip().lower().rstrip('.')


def _validate_domain(domain):
    if not domain:
        return False, 'Domain is required.'

    labels = domain.split('.')
    if len(labels) < 2 or (len(labels) == 2 and labels[1] == ''):
        return False, 'Domain must include a single dot (e.g. example.com).'
    if len(labels) != 2:
        return False, 'Domain must contain exactly one dot (no subdomains allowed).'

    return True, ''


def _split_domain(domain):
    sld, tld = domain.split('.')
    return sld, tld


def _tld_exists(table, tld):
    response = table.get_item(
        Key={'pk': 'TLD#', 'sk': tld},
        ProjectionExpression='sk',
    )
    return 'Item' in response


def _watchlist_pk(email):
    _ = email
    return 'OSINT#'


def _watchlist_sk(domain):
    return f'OSINT#{domain}#'


def _watchlist_item_sk(email, domain):
    return f'OSINT#{email}#{domain}#'


def _user_pk():
    return 'OSINT#'


def _user_sk(email):
    return f'OSINT#{email}#'


def _homoglyph_permutations(sld):
    swaps = {
        'o': ['0'], '0': ['o'],
        'i': ['1', 'l'], '1': ['i', 'l'], 'l': ['1', 'i'],
        's': ['5'], '5': ['s'],
        'a': ['4'], '4': ['a'],
        'e': ['3'], '3': ['e'],
        'g': ['9'], '9': ['g']
    }
    out = set()
    chars = list(sld)
    for idx, char in enumerate(chars):
        for rep in swaps.get(char, []):
            candidate = chars.copy()
            candidate[idx] = rep
            out.add(''.join(candidate))
    return out


def _omission_permutations(sld):
    return {sld[:idx] + sld[idx + 1:] for idx in range(len(sld)) if len(sld) > 1}


def _repetition_permutations(sld):
    out = set()
    for idx, char in enumerate(sld):
        out.add(sld[:idx] + char + sld[idx:])
    return out


def _transposition_permutations(sld):
    out = set()
    for idx in range(len(sld) - 1):
        if sld[idx] != sld[idx + 1]:
            out.add(sld[:idx] + sld[idx + 1] + sld[idx] + sld[idx + 2:])
    return out


def _hyphenation_permutations(sld):
    out = set()
    for idx in range(1, len(sld)):
        out.add(sld[:idx] + '-' + sld[idx:])
    return out


def _replacement_permutations(sld):
    out = set()
    for idx, char in enumerate(sld):
        for neighbor in _QWERTY_NEIGHBORS.get(char, ''):
            out.add(sld[:idx] + neighbor + sld[idx + 1:])
    return out


def _insertion_permutations(sld):
    out = set()
    for idx, char in enumerate(sld):
        for neighbor in _QWERTY_NEIGHBORS.get(char, ''):
            out.add(sld[:idx] + neighbor + sld[idx:])
            out.add(sld[:idx + 1] + neighbor + sld[idx + 1:])
    return out


def _addition_permutations(sld):
    out = set()
    charset = 'abcdefghijklmnopqrstuvwxyz0123456789'
    for ch in charset:
        out.add(ch + sld)
        out.add(sld + ch)
    return out


def _bitsquatting_permutations(sld):
    out = set()
    bit_masks = (1, 2, 4, 8, 16, 32, 64)
    for idx, ch in enumerate(sld):
        code = ord(ch)
        for mask in bit_masks:
            flipped = chr(code ^ mask)
            if flipped.isalnum() or flipped == '-':
                out.add(sld[:idx] + flipped + sld[idx + 1:])
    return out


def _vowel_swap_permutations(sld):
    out = set()
    vowels = 'aeiou'
    for idx, ch in enumerate(sld):
        if ch in vowels:
            for rep in vowels:
                if rep != ch:
                    out.add(sld[:idx] + rep + sld[idx + 1:])
    return out


def _strategy_candidates(sld):
    if len(sld) < 5:
        return [
            ('homoglyph', _homoglyph_permutations(sld)),
            ('transposition', _transposition_permutations(sld))
        ]

    if len(sld) == 5:
        return [
            ('homoglyph', _homoglyph_permutations(sld)),
            ('transposition', _transposition_permutations(sld)),
            ('replacement', _replacement_permutations(sld))
        ]

    return [
        ('homoglyph', _homoglyph_permutations(sld)),
        ('omission', _omission_permutations(sld)),
        ('repetition', _repetition_permutations(sld)),
        ('transposition', _transposition_permutations(sld)),
        ('hyphenation', _hyphenation_permutations(sld)),
        ('replacement', _replacement_permutations(sld)),
        ('insertion', _insertion_permutations(sld)),
        ('addition', _addition_permutations(sld)),
        ('bitsquatting', _bitsquatting_permutations(sld)),
        ('vowel_swap', _vowel_swap_permutations(sld))
    ]


def _recommended_permutations(sld):
    sld = sld.lower()
    strategy_sets = _strategy_candidates(sld)
    candidates = set()
    for _, values in strategy_sets:
        candidates.update(values)

    normalized = set()
    for candidate in candidates:
        if not candidate or len(candidate) < 2:
            continue

        lowered = candidate.lower()
        if sld in lowered:
            continue

        if all(ch.isalnum() or ch == '-' for ch in lowered):
            normalized.add(lowered)

    return sorted(normalized)


def _build_watchlist_permutations(sld, tld):
    values = _recommended_permutations(sld)
    return [
        {
            'permutation': f'{value}.{tld}',
            'enabled': 'ON',
        }
        for value in values
    ]


def _put_watchlist_domain(table, email, domain):
    sld, tld = _split_domain(domain)
    permutations = _build_watchlist_permutations(sld, tld)
    table.put_item(
        Item={
            'pk': _watchlist_pk(email),
            'sk': _watchlist_item_sk(email, domain),
            'email': email,
            'domain': domain,
            'sld': sld,
            'tld': tld,
            'count': len(permutations),
            'permutations': permutations,
            'updated': int(time.time())
        }
    )


def _delete_watchlist_domain(table, email, domain):
    table.delete_item(Key={'pk': _watchlist_pk(email), 'sk': _watchlist_item_sk(email, domain)})


def _ensure_user_record(table, email):
    query_kwargs = {
        'KeyConditionExpression': Key('pk').eq(_user_pk()) & Key('sk').eq(_user_sk(email)),
        'Limit': 1,
    }
    response = table.query(**query_kwargs)
    if response.get('Items'):
        return

    table.put_item(
        Item={
            'pk': _user_pk(),
            'sk': _user_sk(email),
            'email': email,
            'sponsor': 'Basic User',
            'frequency': 'Daily',
            'available': 1,
            'limit': 100,
        }
    )


def _list_watchlist_domains(table, email):
    if not email or email == 'unknown':
        return []

    domains = []

    def _collect(query_kwargs):
        while True:
            response = table.query(**query_kwargs)
            for item in response.get('Items', []):
                normalized_domain = _normalize_domain(item.get('domain'))
                if normalized_domain:
                    domains.append(normalized_domain)

            last_evaluated_key = response.get('LastEvaluatedKey')
            if not last_evaluated_key:
                break
            query_kwargs['ExclusiveStartKey'] = last_evaluated_key

    for query_kwargs in [
        {
            'KeyConditionExpression': Key('pk').eq('OSINT#') & Key('sk').begins_with(f'OSINT#{email}#'),
            'ProjectionExpression': '#domain',
            'ExpressionAttributeNames': {'#domain': 'domain'},
        },
        {
            'IndexName': 'email-domain-index',
            'KeyConditionExpression': Key('email').eq(email),
            'ProjectionExpression': '#domain',
            'ExpressionAttributeNames': {'#domain': 'domain'},
        },
    ]:
        try:
            _collect(query_kwargs)
            if domains:
                break
        except ClientError as exc:
            error_code = exc.response.get('Error', {}).get('Code', '')
            if error_code not in ('ValidationException', 'ResourceNotFoundException'):
                return []
        except (BotoCoreError, KeyError, TypeError):
            return []

    return sorted(set(domains))


def _process_submission(raw_domain, email, action):
    domain = _normalize_domain(raw_domain)
    is_valid, msg = _validate_domain(domain)
    if not is_valid:
        return domain, False, msg

    if not email or email == 'unknown':
        return domain, False, 'Could not determine user identity.'

    _sld, tld = _split_domain(domain)
    tld_table = _get_env_table('TLD_TABLE', 'tld')
    watchlist_table = _get_env_table('WATCHLIST_TABLE', 'watchlist')
    users_table = _get_env_table('USERS_TABLE', 'users')

    if not _tld_exists(tld_table, tld):
        return domain, False, f'Unknown top-level domain: {tld}'

    normalized_action = (action or '').strip().lower()

    try:
        if normalized_action == 'deleteitem':
            _delete_watchlist_domain(watchlist_table, email, domain)
            return domain, True, 'Deleted'

        _ensure_user_record(users_table, email)
        _put_watchlist_domain(watchlist_table, email, domain)
        return domain, True, 'Saved'
    except (BotoCoreError, ClientError, KeyError, TypeError, ValueError) as exc:
        return domain, False, str(exc)


def _extract_values(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    if isinstance(value, set):
        return [str(item) for item in value if item is not None]
    if isinstance(value, dict):
        if 'S' in value:
            return [str(value['S'])]
        if 'SS' in value and isinstance(value['SS'], list):
            return [str(item) for item in value['SS']]
        if 'L' in value and isinstance(value['L'], list):
            out = []
            for row in value['L']:
                out.extend(_extract_values(row))
            return out
    return []


def _collect_possibilities_from_item(item, sld):
    values = []
    for key in ('possibilities', 'poss', 'domains', 'domain', 'fqdn', 'host', 'name', 'sk'):
        values.extend(_extract_values(item.get(key)))

    output = []
    for value in values:
        for token in str(value).replace('#', ' ').replace(',', ' ').split():
            candidate = _normalize_domain(token)
            if candidate and '.' in candidate and candidate.startswith(f'{sld}.'):
                output.append(candidate)

    return output


def _get_domain_sections(domain):
    normalized_domain = _normalize_domain(domain)
    is_valid, _ = _validate_domain(normalized_domain)
    if not is_valid:
        return {
            'suspect': {'openSourceIntelligence': [], 'domainsMonitorSubscription': []},
            'newRegistrations': {'daily': [], 'weekly': [], 'monthly': []},
            'expiredRegistrations': {'daily': [], 'weekly': [], 'monthly': []},
        }

    return {
        'suspect': {'openSourceIntelligence': [], 'domainsMonitorSubscription': []},
        'newRegistrations': {'daily': [], 'weekly': [], 'monthly': []},
        'expiredRegistrations': {'daily': [], 'weekly': [], 'monthly': []},
    }


def _get_domain_permutations(domain, email=''):
    normalized_domain = _normalize_domain(domain)
    is_valid, _ = _validate_domain(normalized_domain)
    if not is_valid:
        return []

    watchlist_table = _get_env_table('WATCHLIST_TABLE', 'watchlist')
    if not email or email == 'unknown':
        return []

    try:
        response = watchlist_table.get_item(
            Key={'pk': _watchlist_pk(email), 'sk': _watchlist_item_sk(email, normalized_domain)}
        )
    except (BotoCoreError, ClientError, KeyError, TypeError):
        return []

    item = response.get('Item') or {}
    values = []

    for value in item.get('permutations', []):
        if isinstance(value, dict):
            permutation_value = _normalize_domain(value.get('permutation', ''))
            if permutation_value:
                values.append(permutation_value)
        elif isinstance(value, str):
            normalized = _normalize_domain(value)
            if normalized:
                values.append(normalized)

    values.extend(_extract_values(item.get('perm')))
    normalized_values = [_normalize_domain(value) for value in values if value]
    return sorted(set([value for value in normalized_values if value]))


def _get_permutation_count(domain, email=''):
    normalized_domain = _normalize_domain(domain)
    is_valid, _ = _validate_domain(normalized_domain)
    if not is_valid or not email or email == 'unknown':
        return 0

    watchlist_table = _get_env_table('WATCHLIST_TABLE', 'watchlist')
    try:
        response = watchlist_table.get_item(
            Key={'pk': _watchlist_pk(email), 'sk': _watchlist_item_sk(email, normalized_domain)},
            ProjectionExpression='#count',
            ExpressionAttributeNames={'#count': 'count'},
        )
        item = response.get('Item') or {}
        count = item.get('count')
        if isinstance(count, int):
            return count
        if isinstance(count, str) and count.isdigit():
            return int(count)
    except (BotoCoreError, ClientError, KeyError, TypeError, ValueError):
        pass

    return len(_get_domain_permutations(normalized_domain, email=email))


def _get_domain_possibilities(domain):
    normalized_domain = _normalize_domain(domain)
    is_valid, _ = _validate_domain(normalized_domain)
    if not is_valid:
        return []

    sld, _tld = _split_domain(normalized_domain)
    targets = _resolve_exact_table_identifier('POSSIBILITIES_TABLE', os.getenv('DOMAINS_TABLE', 'domains'))
    possibilities = []

    for target in targets:
        for table_identifier in [target, _table_name_from_env(target)]:
            if not table_identifier:
                continue

            exclusive_start_key = None
            while True:
                kwargs = {
                    'TableName': table_identifier,
                    'KeyConditionExpression': 'pk = :pk AND begins_with(sk, :sk)',
                    'ExpressionAttributeValues': {
                        ':pk': {'S': 'LUNKER#'},
                        ':sk': {'S': f'LUNKER#{sld}#'},
                    },
                }
                if exclusive_start_key:
                    kwargs['ExclusiveStartKey'] = exclusive_start_key

                try:
                    response = DYNAMODB_CLIENT.query(**kwargs)
                except (BotoCoreError, ClientError, KeyError, TypeError):
                    break

                for raw_item in response.get('Items', []):
                    possibilities.extend(_collect_possibilities_from_item(raw_item, sld))

                exclusive_start_key = response.get('LastEvaluatedKey')
                if not exclusive_start_key:
                    break

    return sorted(set(possibilities))


def _get_possibility_count(domain):
    return len(_get_domain_possibilities(domain))


def _normalize_domain_list(domains):
    normalized_domains = []
    for domain in domains or []:
        normalized_domain = _normalize_domain(domain)
        if normalized_domain:
            normalized_domains.append(normalized_domain)
    return sorted(set(normalized_domains))


def _get_matched_slds(domains):
    matched = set()
    for domain in _normalize_domain_list(domains):
        is_valid, _ = _validate_domain(domain)
        if not is_valid:
            continue
        sld, _ = _split_domain(domain)
        if sld:
            matched.add(sld)
    return matched


def _render_form(authorization_header, identity, domains=None, matched_slds=None):
    auth_header_json = json.dumps(authorization_header)
    safe_email = html.escape(identity.get('email', 'unknown'))
    safe_region = html.escape(identity.get('region', 'unknown'))
    domains = domains or []
    matched_slds = matched_slds or set()
    domains_json = json.dumps(domains)

    if domains:
        domain_items = []
        for domain in domains:
            css_class = ''
            normalized_domain = _normalize_domain(domain)
            is_valid, _ = _validate_domain(normalized_domain)
            if is_valid:
                sld, _ = _split_domain(normalized_domain)
                if sld in matched_slds:
                    css_class = ' class="matched-domain"'

            safe_domain = html.escape(domain)
            domain_items.append(
                '<li><a data-domain="{d}"{css_class} href="#" onclick="showDomain(\'{d}\'); return false;">{d}</a></li>'.format(
                    d=safe_domain,
                    css_class=css_class,
                )
            )

        domains_section = f'''
            <section class="domains">
                <h2>Domains</h2>
                <ol>
                    {''.join(domain_items)}
                </ol>
            </section>
        '''
    else:
        domains_section = '''
            <section class="domains">
                <h2>Domains</h2>
                <ul>
                    <li>Empty!</li>
                </ul>
            </section>
        '''

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Gone Fishing!</title>
</head>
<body>
    <main>
        <div class="toolbar">
            <button class="help-button" type="button" title="Lunker Help" onclick="toggleHelp()">?</button>
            <button class="refresh-button" type="button" title="Refresh Data" onclick="refreshCurrentView(event)">R</button>
            <button class="logoff-button" type="button" title="Cognito Log Off" onclick="logOff()">X</button>
        </div>

        <h1>Gone Fishing!</h1>
        <div class="identity">
            <strong>Email:</strong> {safe_email}<br>
            <strong>Region:</strong> {safe_region}
        </div>

        <form id="home-form">
            <label for="entry">Domain</label>
            <input id="entry" name="entry" type="text" required>

            <div class="options">
                <label><input type="radio" name="action" value="PutItem" checked> Add</label>
                <label><input type="radio" name="action" value="DeleteItem"> Remove</label>
            </div>

            <p id="entry-print"></p>
            <div class="actions"><button type="button" onclick="submitHomeForm()">Submit</button></div>
            {domains_section}
        </form>

        <section id="dynamic-view"></section>
    </main>

    <script>
        var initialDomains = {domains_json};
        var activeView = {{
            name: 'home',
            domain: ''
        }};
        var refreshInFlight = false;
        var domainSectionsAbortController = null;
        var domainPermutationsAbortController = null;
        var domainPossibilitiesAbortController = null;
        var domainDetailsCache = new Map();
        var domainPermutationsCache = new Map();
        var domainPossibilitiesCache = new Map();

        function containsSldMatch(item, matchSld) {{
            const normalizedItem = String(item || '').trim().toLowerCase();
            const normalizedMatch = String(matchSld || '').trim().toLowerCase();
            return normalizedItem.includes(normalizedMatch);
        }}

        function setRefreshButtonsDisabled(disabled) {{
            document.querySelectorAll('.refresh-button').forEach((button) => {{
                button.disabled = Boolean(disabled);
            }});
        }}

        function showRefreshError(message) {{
            const existing = document.getElementById('refresh-error-banner');
            if (existing) {{
                existing.remove();
            }}

            const banner = document.createElement('div');
            banner.id = 'refresh-error-banner';
            banner.textContent = message || 'Refresh failed. Please try again.';
            const main = document.querySelector('main');
            if (main) {{
                main.prepend(banner);
            }}
        }}

        async function submitHomeForm() {{
            const form = document.getElementById('home-form');
            const formData = new FormData(form);
            const action = formData.get('action');
            const entry = formData.get('entry');
            const authHeader = {auth_header_json};

            const response = await fetch('{API_ENDPOINT}', {{
                method: 'POST',
                credentials: 'include',
                cache: 'no-store',
                headers: {{
                    'Content-Type': 'application/json',
                    ...(authHeader ? {{ 'Authorization': authHeader }} : {{}})
                }},
                body: JSON.stringify({{ action: action, entry: entry }})
            }});
            const htmlBody = await response.text();
            document.open();
            document.write(htmlBody);
            document.close();
        }}

        async function goHome() {{
            activeView = {{
                name: 'home',
                domain: ''
            }};
            const authHeader = {auth_header_json} || '';
            try {{
                const r = await fetch('{API_ENDPOINT}', {{
                    method: 'GET',
                    credentials: 'include',
                    cache: 'no-store',
                    headers: authHeader ? {{ 'Authorization': authHeader }} : {{}}
                }});
                if (!r.ok || r.redirected) {{
                    throw new Error('Home reload was redirected or failed: ' + r.status);
                }}
                const h = await r.text();
                document.open();
                document.write(h);
                document.close();
            }} catch (err) {{
                console.error('Failed to refresh home view.', err);
                showRefreshError('Failed to refresh home view. Please try again.');
            }}
        }}

        async function refreshCurrentView(event) {{
            if (event) {{
                event.preventDefault();
                event.stopPropagation();
            }}

            if (refreshInFlight) {{
                return;
            }}

            refreshInFlight = true;
            setRefreshButtonsDisabled(true);

            try {{
                if (activeView.name === 'domain' && activeView.domain) {{
                    domainDetailsCache.delete(activeView.domain);
                    domainPermutationsCache.delete(activeView.domain);
                    domainPossibilitiesCache.delete(activeView.domain);
                    await showDomain(activeView.domain);
                    return;
                }}

                if (activeView.name === 'permutations' && activeView.domain) {{
                    domainPermutationsCache.delete(activeView.domain);
                    await showPermutations(activeView.domain);
                    return;
                }}

                if (activeView.name === 'possibilities' && activeView.domain) {{
                    domainPossibilitiesCache.delete(activeView.domain);
                    await showPossibilities(activeView.domain);
                    return;
                }}

                await goHome();
            }} catch (err) {{
                showRefreshError('Refresh failed. Please try again.');
            }} finally {{
                refreshInFlight = false;
                setRefreshButtonsDisabled(false);
            }}
        }}

        function renderDomainView(domain, payload) {{
            const container = document.getElementById('dynamic-view');
            const perms = Number.isFinite(payload.permutations) ? payload.permutations : 0;
            const poss = Number.isFinite(payload.possibilities) ? payload.possibilities : 0;
            const domainLiteral = JSON.stringify(String(domain || '')).replace(/"/g, '&quot;');
            container.innerHTML =
                '<button class="refresh-button" type="button" title="Refresh Data" onclick="refreshCurrentView(event)">R</button>' +
                '<p><strong>Domain:</strong> ' + domain + '</p>' +
                '<p><strong>Permutations:</strong> <a class="inline-link" href="#" onclick="showPermutations(' + domainLiteral + '); return false;">' + String(perms) + '</a></p>' +
                '<p><strong>Possibilities:</strong> <a class="inline-link" href="#" onclick="showPossibilities(' + domainLiteral + '); return false;">' + String(poss) + '</a></p>' +
                '<a href="#" onclick="goHome(); return false;">Back</a>' +
                '<h3>Suspect Domains</h3>';
        }}

        function renderPermutationsView(domain, payload) {{
            const container = document.getElementById('dynamic-view');
            const list = Array.isArray(payload) ? payload : [];
            const domainLiteral = JSON.stringify(String(domain || '')).replace(/"/g, '&quot;');
            const rows = list.length ? '<ol>' + list.map(item => '<li>' + item + '</li>').join('') + '</ol>' : '<ul><li>Empty!</li></ul>';
            container.innerHTML =
                '<button class="refresh-button" type="button" title="Refresh Data" onclick="refreshCurrentView(event)">R</button>' +
                '<h3>Permutations</h3>' + rows +
                '<a href="#" onclick="showDomain(' + domainLiteral + '); return false;">Back</a>';
        }}

        function renderPossibilitiesView(domain, payload) {{
            const container = document.getElementById('dynamic-view');
            const list = Array.isArray(payload) ? payload : [];
            const domainLiteral = JSON.stringify(String(domain || '')).replace(/"/g, '&quot;');
            const rows = list.length ? '<ol>' + list.map(item => '<li>' + item + '</li>').join('') + '</ol>' : '<ul><li>Empty!</li></ul>';
            container.innerHTML =
                '<button class="refresh-button" type="button" title="Refresh Data" onclick="refreshCurrentView(event)">R</button>' +
                '<h3>Possibilities</h3>' + rows +
                '<a href="#" onclick="showDomain(' + domainLiteral + '); return false;">Back</a>';
        }}

        async function fetchDomainSections(domain) {{
            if (domainSectionsAbortController) {{
                domainSectionsAbortController.abort();
            }}
            const requestController = new AbortController();
            domainSectionsAbortController = requestController;

            const authHeader = {auth_header_json} || '';
            try {{
                const response = await fetch('{API_ENDPOINT}', {{
                    method: 'POST',
                    credentials: 'include',
                    cache: 'no-store',
                    signal: requestController.signal,
                    headers: {{
                        'Content-Type': 'application/json',
                        ...(authHeader ? {{ 'Authorization': authHeader }} : {{}})
                    }},
                    body: JSON.stringify({{ action: 'GetDomainSections', entry: domain }})
                }});
                if (domainSectionsAbortController !== requestController) {{
                    return null;
                }}
                return await response.json();
            }} catch (err) {{
                if (err && err.name === 'AbortError') {{
                    return null;
                }}
                throw err;
            }}
        }}

        async function fetchDomainPermutations(domain) {{
            if (domainPermutationsAbortController) {{
                domainPermutationsAbortController.abort();
            }}
            const requestController = new AbortController();
            domainPermutationsAbortController = requestController;

            const authHeader = {auth_header_json} || '';
            try {{
                const response = await fetch('{API_ENDPOINT}', {{
                    method: 'POST',
                    credentials: 'include',
                    cache: 'no-store',
                    signal: requestController.signal,
                    headers: {{
                        'Content-Type': 'application/json',
                        ...(authHeader ? {{ 'Authorization': authHeader }} : {{}})
                    }},
                    body: JSON.stringify({{ action: 'GetDomainPermutations', entry: domain }})
                }});
                if (domainPermutationsAbortController !== requestController) {{
                    return [];
                }}
                const payload = await response.json();
                return Array.isArray(payload.permutations) ? payload.permutations : [];
            }} catch (err) {{
                if (err && err.name === 'AbortError') {{
                    return [];
                }}
                throw err;
            }}
        }}

        async function fetchDomainPossibilities(domain) {{
            if (domainPossibilitiesAbortController) {{
                domainPossibilitiesAbortController.abort();
            }}
            const requestController = new AbortController();
            domainPossibilitiesAbortController = requestController;

            const authHeader = {auth_header_json} || '';
            try {{
                const response = await fetch('{API_ENDPOINT}', {{
                    method: 'POST',
                    credentials: 'include',
                    cache: 'no-store',
                    signal: requestController.signal,
                    headers: {{
                        'Content-Type': 'application/json',
                        ...(authHeader ? {{ 'Authorization': authHeader }} : {{}})
                    }},
                    body: JSON.stringify({{ action: 'GetDomainPossibilities', entry: domain }})
                }});
                if (domainPossibilitiesAbortController !== requestController) {{
                    return [];
                }}
                const payload = await response.json();
                return Array.isArray(payload.possibilities) ? payload.possibilities : [];
            }} catch (err) {{
                if (err && err.name === 'AbortError') {{
                    return [];
                }}
                throw err;
            }}
        }}

        async function showDomain(domain) {{
            activeView = {{ name: 'domain', domain }};
            const payload = await fetchDomainSections(domain);
            if (!payload) {{
                return;
            }}
            domainDetailsCache.set(domain, payload);
            renderDomainView(domain, payload);
        }}

        async function showPermutations(domain) {{
            activeView = {{ name: 'permutations', domain }};
            let permutations = domainPermutationsCache.get(domain);
            if (!permutations) {{
                permutations = await fetchDomainPermutations(domain);
                domainPermutationsCache.set(domain, permutations);
            }}
            renderPermutationsView(domain, permutations);
        }}

        async function showPossibilities(domain) {{
            activeView = {{ name: 'possibilities', domain }};
            let possibilities = domainPossibilitiesCache.get(domain);
            if (!possibilities) {{
                possibilities = await fetchDomainPossibilities(domain);
                domainPossibilitiesCache.set(domain, possibilities);
            }}
            renderPossibilitiesView(domain, possibilities);
        }}

        function toggleHelp() {{}}
        function closeHelp() {{}}
        function logOff() {{}}
    </script>
</body>
</html>'''


def _render_result(message, success=True, authorization_header='', operation='submission'):
    safe_message = html.escape(message)
    if operation == 'deletion':
        heading = 'Deletion Successful' if success else 'Deletion Failed'
    else:
        heading = 'Submission Successful' if success else 'Submission Failed'

    message_color = '#166534' if success else '#b42318'
    auth_header_json = json.dumps(authorization_header)
    refresh_button = '' if success else '            <button class="refresh-button" type="button" title="Refresh Data" onclick="refreshCurrentView(event)">R</button>\n'

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Gone Fishing!</title>
</head>
<body>
    <main>
        <div class="toolbar">
            <button class="help-button" type="button" title="Lunker Help" onclick="toggleHelp()">?</button>
{refresh_button}            <button class="logoff-button" type="button" title="Cognito Log Off" onclick="logOff()">X</button>
        </div>
        <h1>{heading}</h1>
        <p style="color:{message_color}; white-space: pre-line;">{safe_message}</p>
        <a href="#" onclick="goHome(); return false;">Back</a>
    </main>
    <script>
        function showRefreshError(message) {{
            const existing = document.getElementById('refresh-error-banner');
            if (existing) {{
                existing.remove();
            }}

            const banner = document.createElement('div');
            banner.id = 'refresh-error-banner';
            banner.textContent = message || 'Failed to load home view. Please try again.';
            const main = document.querySelector('main');
            if (main && main.parentNode) {{
                main.parentNode.insertBefore(banner, main);
            }}
        }}

        async function goHome() {{
            try {{
                const authHeader = {auth_header_json} || '';
                const response = await fetch('{API_ENDPOINT}', {{
                    method: 'GET',
                    credentials: 'include',
                    cache: 'no-store',
                    headers: authHeader ? {{ 'Authorization': authHeader }} : {{}}
                }});
                if (!response.ok || response.redirected) {{
                    throw new Error('Home reload was redirected or failed: ' + response.status);
                }}
                const responseHtml = await response.text();
                document.open();
                document.write(responseHtml);
                document.close();
            }} catch (err) {{
                console.error('Failed to load home view.', err);
                showRefreshError('Failed to load home view. Please try again.');
            }}
        }}

        function refreshCurrentView(event) {{
            if (event) {{
                event.preventDefault();
                event.stopPropagation();
            }}

            goHome();
        }}

        function toggleHelp() {{}}
        function logOff() {{}}
    </script>
</body>
</html>'''


def _handle_request(event, _context):
    print(_sanitize_event_for_logging(event))

    method = _get_method(event)
    authorization_header = _get_authorization(event)

    if method == 'POST':
        try:
            payload = json.loads(_get_body(event) or '{}')
        except json.JSONDecodeError:
            payload = {}

        action = payload.get('action', 'PutItem')
        normalized_action = (action or '').strip().lower()

        if normalized_action == 'getdomainsections':
            try:
                identity = _fetch_user_identity(authorization_header)
                sections = _get_domain_sections(payload.get('entry', ''))
                permutations = _get_permutation_count(payload.get('entry', ''), identity.get('email', 'unknown'))
                possibilities = _get_possibility_count(payload.get('entry', ''))
            except (BotoCoreError, ClientError, KeyError, TypeError, ValueError) as exc:
                print(f'GetDomainSections failed: {exc}')
                sections = {}
                permutations = 0
                possibilities = 0
            return {
                'statusCode': 200,
                'body': json.dumps({
                    'sections': sections,
                    'permutations': permutations,
                    'possibilities': possibilities,
                }),
                'headers': {
                    'Content-Type': 'application/json; charset=utf-8'
                }
            }

        if normalized_action == 'getdomainpermutations':
            try:
                identity = _fetch_user_identity(authorization_header)
                permutations = _get_domain_permutations(payload.get('entry', ''), identity.get('email', 'unknown'))
            except (BotoCoreError, ClientError, KeyError, TypeError, ValueError) as exc:
                print(f'GetDomainPermutations failed: {exc}')
                permutations = []
            return {
                'statusCode': 200,
                'body': json.dumps({'permutations': permutations}),
                'headers': {
                    'Content-Type': 'application/json; charset=utf-8'
                }
            }

        if normalized_action == 'getdomainpossibilities':
            try:
                possibilities = _get_domain_possibilities(payload.get('entry', ''))
            except (BotoCoreError, ClientError, KeyError, TypeError, ValueError) as exc:
                print(f'GetDomainPossibilities failed: {exc}')
                possibilities = []
            return {
                'statusCode': 200,
                'body': json.dumps({'possibilities': possibilities}),
                'headers': {
                    'Content-Type': 'application/json; charset=utf-8'
                }
            }

        identity = _fetch_user_identity(authorization_header)
        domain, success, message = _process_submission(
            payload.get('entry', ''),
            identity.get('email', 'unknown'),
            action,
        )

        operation = 'deletion' if normalized_action == 'deleteitem' else 'submission'
        if normalized_action == 'putitem':
            if success:
                message = domain
            else:
                message = f'{domain}\n\n{message}'
        elif normalized_action == 'deleteitem' and success:
            message = domain

        response_html = _render_result(message, success, authorization_header, operation)
    else:
        identity = _fetch_user_identity(authorization_header)
        watchlist_table = _get_env_table('WATCHLIST_TABLE', 'watchlist')
        domains = _list_watchlist_domains(watchlist_table, identity.get('email', 'unknown'))
        matched_slds = _get_matched_slds(domains)
        response_html = _render_form(authorization_header, identity, domains, matched_slds)

    return {
        'statusCode': 200,
        'body': response_html,
        'headers': {
            'Content-Type': 'text/html; charset=utf-8'
        }
    }


def create_handler(api_endpoint, logout_endpoint, user_info_endpoint):
    def configured_handler(event, context):
        old_api = API_ENDPOINT
        old_logout = LOGOUT_ENDPOINT
        old_user_info = USER_INFO_ENDPOINT

        globals()['API_ENDPOINT'] = api_endpoint
        globals()['LOGOUT_ENDPOINT'] = logout_endpoint
        globals()['USER_INFO_ENDPOINT'] = user_info_endpoint

        try:
            return _handle_request(event, context)
        finally:
            globals()['API_ENDPOINT'] = old_api
            globals()['LOGOUT_ENDPOINT'] = old_logout
            globals()['USER_INFO_ENDPOINT'] = old_user_info

    return configured_handler


def handler(event, context):
    return _handle_request(event, context)


# Public aliases used by test modules.
handle_request = _handle_request
render_form = _render_form
render_result = _render_result
process_submission = _process_submission
list_watchlist_domains = _list_watchlist_domains
ensure_user_record = _ensure_user_record
put_watchlist_domain = _put_watchlist_domain
