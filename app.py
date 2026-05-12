#!/usr/bin/env python3
import os

import aws_cdk as cdk

from config import Config
from osint.domains.osint_c2intelfeeds import OsintC2IntelFeeds
from osint.domains.osint_certpl import OsintCertPl
from osint.osint_db import OsintDb
from osint.osint_dns import OsintDns
from osint.domains.osint_disposableemails import OsintDisposableEmails
from osint.osint_download import OsintDownload
from osint.osint_idp import OsintIdp
from osint.domains.osint_inversiondnsbl import OsintInversionDnsbl
from osint.osint_layers import OsintLayers
from osint.domains.osint_oisd import OsintOisd
from osint.domains.osint_openphish import OsintOpenPhish
from osint.osint_oidc import OsintOidc
from osint.domains.osint_phishingarmy import OsintPhishingArmy
from osint.domains.osint_phishtank import OsintPhishTank
from osint.osint_s3 import OsintS3
from osint.osint_sqlite import OsintSqlite
from osint.domains.osint_threatfox import OsintThreatFox
from osint.domains.osint_threatview import OsintThreatView
from osint.domains.osint_ultimatehosts import OsintUltimateHosts
from osint.domains.osint_urlhaus import OsintUrlHaus
from osint.osint_vpc import OsintVpc

app = cdk.App()

dns_stack = OsintDns(
    app, 'OsintDns',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.DNS_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

layers_stack = OsintLayers(
    app, 'OsintLayers',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

idp_stack = OsintIdp(
    app, 'OsintIdp',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

idp_stack.add_dependency(dns_stack)

OsintDb(
    app, 'OsintDb',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

vpc_stack = OsintVpc(
    app, 'OsintVpc',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

s3_stack = OsintS3(
    app, 'OsintS3',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

sqlite_stack = OsintSqlite(
    app, 'OsintSqlite',
    vpc = vpc_stack.vpc,
    download_queue = s3_stack.download_queue,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

sqlite_stack.add_dependency(vpc_stack)

download_stack = OsintDownload(
    app, 'OsintDownload',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

download_stack.add_dependency(s3_stack)

c2intelfeeds_stack = OsintC2IntelFeeds(
    app, 'OsintC2IntelFeeds',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

c2intelfeeds_stack.add_dependency(s3_stack)

certpl_stack = OsintCertPl(
    app, 'OsintCertPl',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

certpl_stack.add_dependency(s3_stack)

disposableemails_stack = OsintDisposableEmails(
    app, 'OsintDisposableEmails',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

disposableemails_stack.add_dependency(s3_stack)

inversiondnsbl_stack = OsintInversionDnsbl(
    app, 'OsintInversionDnsbl',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

inversiondnsbl_stack.add_dependency(s3_stack)

oisd_stack = OsintOisd(
    app, 'OsintOisd',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

oisd_stack.add_dependency(s3_stack)

openphish_stack = OsintOpenPhish(
    app, 'OsintOpenPhish',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

openphish_stack.add_dependency(s3_stack)

phishingarmy_stack = OsintPhishingArmy(
    app, 'OsintPhishingArmy',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

phishingarmy_stack.add_dependency(s3_stack)

phishtank_stack = OsintPhishTank(
    app, 'OsintPhishTank',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

phishtank_stack.add_dependency(s3_stack)

threatfox_stack = OsintThreatFox(
    app, 'OsintThreatFox',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

threatfox_stack.add_dependency(s3_stack)

threatview_stack = OsintThreatView(
    app, 'OsintThreatView',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

threatview_stack.add_dependency(s3_stack)

ultimatehosts_stack = OsintUltimateHosts(
    app, 'OsintUltimateHosts',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

ultimatehosts_stack.add_dependency(s3_stack)

urlhaus_stack = OsintUrlHaus(
    app, 'OsintUrlHaus',
    requests_layer = layers_stack.requests,
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.IDP_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

urlhaus_stack.add_dependency(s3_stack)

OsintOidc(
    app, 'OsintOidc',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = Config.OIDC_REGION
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = Config.CDK_QUALIFIER
    )
)

cdk.Tags.of(app).add('Alias', Config.ALIAS)
cdk.Tags.of(app).add('GitHub', Config.GITHUB_URL)
cdk.Tags.of(app).add('Org', Config.ORGANIZATION)

app.synth()