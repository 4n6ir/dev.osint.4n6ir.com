from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    aws_events as _events,
    aws_events_targets as _targets,
    aws_iam as _iam,
    aws_lambda as _lambda,
    aws_logs as _logs,
    aws_s3 as _s3,
)

from constructs import Construct


class OsintDaily(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account
        region = Stack.of(self).region

        sqlite_bucket_name = f'osint-sqlite-{region}-{account}'

        sqlite_bucket = _s3.Bucket.from_bucket_name(
            self,
            'sqlitebucket',
            bucket_name=sqlite_bucket_name,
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

        sqlite_bucket.grant_read_write(role)

        daily = _lambda.Function(
            self,
            'daily',
            runtime=_lambda.Runtime.PYTHON_3_13,
            architecture=_lambda.Architecture.ARM_64,
            code=_lambda.Code.from_asset('daily'),
            handler='daily.handler',
            environment=dict(
                S3_SQLITE_BUCKET_NAME=sqlite_bucket_name,
                TARGET_SQLITE_KEY='osint.sqlite3',
            ),
            timeout=Duration.seconds(900),
            memory_size=256,
            role=role,
        )

        _logs.LogGroup(
            self,
            'logs',
            log_group_name='/aws/lambda/' + daily.function_name,
            retention=_logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        event = _events.Rule(
            self,
            'event',
            schedule=_events.Schedule.cron(
                minute='20',
                hour='1',
                month='*',
                week_day='*',
                year='*',
            ),
        )

        event.add_target(_targets.LambdaFunction(daily))
