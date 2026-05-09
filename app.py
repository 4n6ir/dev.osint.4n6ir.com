#!/usr/bin/env python3
import os

import aws_cdk as cdk

from osint.osint_dns import OsintDns
from osint.osint_idp import OsintIdp
from osint.osint_oidc import OsintOidc

app = cdk.App()

dns_stack = OsintDns(
    app, 'OsintDns',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = 'us-east-1'
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = 'lukach'
    )
)

idp_stack = OsintIdp(
    app, 'OsintIdp',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = 'us-east-2'
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = 'lukach'
    )
)

idp_stack.add_dependency(dns_stack)

OsintOidc(
    app, 'OsintOidc',
    env = cdk.Environment(
        account = os.getenv('CDK_DEFAULT_ACCOUNT'),
        region = 'us-east-2'
    ),
    synthesizer = cdk.DefaultStackSynthesizer(
        qualifier = 'lukach'
    )
)

cdk.Tags.of(app).add('Alias','osint')
cdk.Tags.of(app).add('GitHub','https://github.com/4n6ir/dev.osint.4n6ir.com')
cdk.Tags.of(app).add('Org','4n6ir.com')

app.synth()