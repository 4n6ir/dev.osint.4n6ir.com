from aws_cdk import (
    Aws,
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as _dynamodb,
    aws_ec2 as _ec2,
    aws_iam as _iam,
    aws_lambda as _lambda,
    aws_lambda_event_sources as _event_sources,
    aws_logs as _logs,
    aws_s3files as s3files,
    aws_sqs as _sqs,
)

from constructs import Construct


class OsintSearch(Stack):

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        vpc: _ec2.IVpc,
        search_queue: _sqs.IQueue,
        watchlist_table: _dynamodb.ITableV2,
        osint_table: _dynamodb.ITableV2,
        users_table: _dynamodb.ITableV2,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account
        region = Stack.of(self).region

        sqlite_bucket_name = f'osint-sqlite-{region}-{account}'
        sqlite_bucket_arn = f'arn:{Aws.PARTITION}:s3:::{sqlite_bucket_name}'

        s3files_service_role = _iam.Role(
            self,
            's3files_role',
            assumed_by=_iam.ServicePrincipal('elasticfilesystem.amazonaws.com'),
        )

        s3files_service_role.add_to_policy(
            _iam.PolicyStatement(
                actions=['s3:ListBucket*'],
                resources=[sqlite_bucket_arn],
            )
        )

        s3files_service_role.add_to_policy(
            _iam.PolicyStatement(
                actions=['s3:AbortMultipartUpload', 's3:DeleteObject', 's3:GetObject*', 's3:List*', 's3:PutObject*'],
                resources=[f'{sqlite_bucket_arn}/*'],
            )
        )

        s3files_service_role.add_to_policy(
            _iam.PolicyStatement(
                actions=['events:DeleteRule', 'events:DisableRule', 'events:EnableRule', 'events:PutRule', 'events:PutTargets', 'events:RemoveTargets'],
                resources=[f'arn:{Aws.PARTITION}:events:*:*:rule/DO-NOT-DELETE-S3-Files*'],
                conditions={'StringEquals': {'events:ManagedBy': 'elasticfilesystem.amazonaws.com'}},
            )
        )

        s3files_service_role.add_to_policy(
            _iam.PolicyStatement(
                actions=['events:DescribeRule', 'events:ListRuleNamesByTarget', 'events:ListRules', 'events:ListTargetsByRule'],
                resources=[f'arn:{Aws.PARTITION}:events:*:*:rule/*'],
            )
        )

        file_system = s3files.CfnFileSystem(
            self,
            's3filesystem',
            bucket=sqlite_bucket_arn,
            role_arn=s3files_service_role.role_arn,
        )

        mount_target_sg = _ec2.SecurityGroup(
            self,
            'mounttargetsg',
            vpc=vpc,
            allow_all_outbound=True,
        )

        lambda_sg = _ec2.SecurityGroup(
            self,
            'lambdasg',
            vpc=vpc,
            allow_all_outbound=True,
        )

        mount_target_sg.add_ingress_rule(
            peer=lambda_sg,
            connection=_ec2.Port.tcp(2049),
            description='Allow Lambda NFS to S3 Files mount target',
        )

        isolated_subnets = vpc.select_subnets(subnet_group_name='isolated').subnets
        for index, subnet in enumerate(isolated_subnets):
            s3files.CfnMountTarget(
                self,
                f'mounttarget{index}',
                file_system_id=file_system.attr_file_system_id,
                subnet_id=subnet.subnet_id,
                security_groups=[mount_target_sg.security_group_id],
            )

        access_point = s3files.CfnAccessPoint(
            self,
            'accesspoint',
            file_system_id=file_system.attr_file_system_id,
            root_directory=s3files.CfnAccessPoint.RootDirectoryProperty(
                path='/',
                creation_permissions=s3files.CfnAccessPoint.CreationPermissionsProperty(
                    owner_gid='1001',
                    owner_uid='1001',
                    permissions='750',
                ),
            ),
            posix_user=s3files.CfnAccessPoint.PosixUserProperty(
                gid='1001',
                uid='1001',
            ),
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

        role.add_managed_policy(
            _iam.ManagedPolicy.from_aws_managed_policy_name(
                'service-role/AWSLambdaVPCAccessExecutionRole',
            )
        )

        search = _lambda.Function(
            self,
            'search',
            runtime=_lambda.Runtime.PYTHON_3_13,
            architecture=_lambda.Architecture.ARM_64,
            code=_lambda.Code.from_asset('search'),
            handler='search.handler',
            environment={
                'S3_SQLITE_BUCKET_NAME': sqlite_bucket_name,
                'WATCHLIST_TABLE': watchlist_table.table_name,
                'OSINT_TABLE': osint_table.table_name,
                'USERS_TABLE': users_table.table_name,
            },
            timeout=Duration.seconds(900),
            memory_size=3008,
            role=role,
            vpc=vpc,
            vpc_subnets=_ec2.SubnetSelection(subnet_group_name='isolated'),
            security_groups=[lambda_sg],
            filesystem=_lambda.FileSystem.from_s3_files_access_point(
                access_point,
                '/mnt/s3files',
            ),
            allow_public_subnet=False,
        )

        watchlist_table.grant_read_write_data(role)
        osint_table.grant_read_write_data(role)
        users_table.grant_read_data(role)

        _logs.LogGroup(
            self,
            'logs',
            log_group_name='/aws/lambda/' + search.function_name,
            retention=_logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        search.add_event_source(
            _event_sources.SqsEventSource(
                search_queue,
                batch_size=1,
                report_batch_item_failures=True,
            )
        )

        self.search = search
