from aws_cdk import (
    Duration,
    RemovalPolicy,
    Size,
    Stack,
    aws_events as _events,
    aws_events_targets as _targets,
    aws_iam as _iam,
    aws_lambda as _lambda,
    aws_logs as _logs,
    aws_s3 as _s3,
)

from constructs import Construct
from config import Config


class OsintDisposableEmails(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account
        region = Stack.of(self).region

        packages_bucket = _s3.Bucket.from_bucket_name(
            self, 'packagesbucket',
            bucket_name=Config.PACKAGES_BUCKET
        )

        requests_layer = _lambda.LayerVersion(
            self, 'requestslayer',
            layer_version_name='requests',
            description=Config.requests_layer_description(),
            code=_lambda.Code.from_bucket(bucket=packages_bucket, key='requests.zip'),
            compatible_architectures=[_lambda.Architecture.ARM_64],
            compatible_runtimes=[_lambda.Runtime.PYTHON_3_13],
            removal_policy=RemovalPolicy.DESTROY
        )

        domains_bucket_name = f'osint-domains-{region}-{account}'

        domains_bucket = _s3.Bucket.from_bucket_name(
            self,
            'domainsbucket',
            bucket_name=domains_bucket_name,
        )

        role = _iam.Role(
            self,
            'role',
            assumed_by=_iam.ServicePrincipal('lambda.amazonaws.com'),
        )

        role.add_managed_policy(
            _iam.ManagedPolicy.from_aws_managed_policy_name(
                'service-role/AWSLambdaBasicExecutionRole',
            )
        )

        domains_bucket.grant_put(role)

        disposableemails = _lambda.Function(
            self,
            'disposableemails',
            runtime=_lambda.Runtime.PYTHON_3_13,
            architecture=_lambda.Architecture.ARM_64,
            code=_lambda.Code.from_asset('domains/disposableemails'),
            handler='disposableemails.handler',
            environment=dict(
                S3_DOMAINS_BUCKET=domains_bucket_name,
                GITHUB_URL=Config.GITHUB_URL,
            ),
            ephemeral_storage_size=Size.gibibytes(1),
            timeout=Duration.seconds(900),
            memory_size=1024,
            role=role,
            layers=[
                requests_layer,
            ],
        )

        _logs.LogGroup(
            self,
            'logs',
            log_group_name='/aws/lambda/' + disposableemails.function_name,
            retention=_logs.RetentionDays.ONE_WEEK,
        )

        event = _events.Rule(
            self,
            'event',
            schedule=_events.Schedule.cron(
                minute='0',
                hour='*',
                month='*',
                week_day='*',
                year='*',
            ),
        )

        event.add_target(_targets.LambdaFunction(disposableemails))
