from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as _dynamodb,
    aws_iam as _iam,
    aws_lambda as _lambda,
    aws_lambda_event_sources as _event_sources,
    aws_logs as _logs,
)

from constructs import Construct


class OsintInsert(Stack):

    def __init__(self, scope: Construct, construct_id: str, watchlist_table: _dynamodb.ITableV2, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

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

        watchlist_table.grant_stream_read(role)

        insert = _lambda.Function(
            self,
            'insert',
            runtime=_lambda.Runtime.PYTHON_3_13,
            architecture=_lambda.Architecture.ARM_64,
            code=_lambda.Code.from_asset('insert'),
            handler='insert.handler',
            timeout=Duration.seconds(30),
            memory_size=256,
            role=role,
        )

        insert.add_event_source(
            _event_sources.DynamoEventSource(
                watchlist_table,
                starting_position=_lambda.StartingPosition.LATEST,
                batch_size=1,
                report_batch_item_failures=True,
            )
        )

        _logs.LogGroup(
            self,
            'logs',
            log_group_name='/aws/lambda/' + insert.function_name,
            retention=_logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        self.insert = insert
