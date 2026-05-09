#!/usr/bin/env python3
import os

import aws_cdk as cdk

from config import Config
from osint.osint_dns import OsintDns
from osint.osint_idp import OsintIdp
from osint.osint_oidc import OsintOidc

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