from __future__ import annotations

from aws_cdk import (
    Duration,
    RemovalPolicy,
    Size,
    Stack,
    aws_iam as _iam,
    aws_lambda as _lambda,
    aws_lambda_event_sources as _event_sources,
    aws_logs as _logs,
    aws_sqs as _sqs,
)

from constructs import Construct


class OsintUnzip(Stack):

    def __init__(self, scope: Construct, construct_id: str, zipped_queue: _sqs.IQueue, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account
        region = Stack.of(self).region

        zipped_bucket_name = f'osint-zipped-{region}-{account}'
        unzipped_bucket_name = f'osint-unzipped-{region}-{account}'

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

        role.add_to_policy(
            _iam.PolicyStatement(
                actions=['s3:GetObject'],
                resources=[f'arn:aws:s3:::{zipped_bucket_name}/*'],
            )
        )

        role.add_to_policy(
            _iam.PolicyStatement(
                actions=[
                    's3:AbortMultipartUpload',
                    's3:CreateMultipartUpload',
                    's3:ListMultipartUploadParts',
                    's3:PutObject',
                    's3:UploadPart',
                    's3:CompleteMultipartUpload',
                ],
                resources=[f'arn:aws:s3:::{unzipped_bucket_name}/*'],
            )
        )

        zipped_queue.grant_consume_messages(role)

        unzip = _lambda.Function(
            self,
            'unzip',
            runtime=_lambda.Runtime.PYTHON_3_13,
            architecture=_lambda.Architecture.ARM_64,
            code=_lambda.Code.from_asset('unzip'),
            handler='unzip.handler',
            environment=dict(
                S3_UNZIPPED_BUCKET_NAME=unzipped_bucket_name,
                LINES_PER_FILE='10000000',
            ),
            ephemeral_storage_size = Size.gibibytes(3),
            timeout=Duration.seconds(900),
            memory_size=3008,
            role=role,
        )

        unzip.add_event_source(
            _event_sources.SqsEventSource(
                zipped_queue,
                batch_size=1,
                report_batch_item_failures=True,
            )
        )

        _logs.LogGroup(
            self,
            'logs',
            log_group_name='/aws/lambda/' + unzip.function_name,
            retention=_logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )
