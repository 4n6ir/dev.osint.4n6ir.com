import datetime

from aws_cdk import (
    RemovalPolicy,
    Stack,
    aws_lambda as _lambda,
    aws_s3 as _s3
)

from constructs import Construct
from config import Config


class OsintLayers(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        year = datetime.datetime.now().strftime('%Y')
        month = datetime.datetime.now().strftime('%m')
        day = datetime.datetime.now().strftime('%d')

        bucket = _s3.Bucket.from_bucket_name(
            self, 'packages',
            bucket_name=Config.PACKAGES_BUCKET
        )

        self.requests = _lambda.LayerVersion(
            self, 'requests',
            layer_version_name='requests',
            description=str(year) + '-' + str(month) + '-' + str(day) + ' deployment',
            code=_lambda.Code.from_bucket(
                bucket=bucket,
                key='requests.zip'
            ),
            compatible_architectures=[
                _lambda.Architecture.ARM_64
            ],
            compatible_runtimes=[
                _lambda.Runtime.PYTHON_3_13
            ],
            removal_policy=RemovalPolicy.DESTROY
        )

        self.s3fs = _lambda.LayerVersion(
            self, 's3fs',
            layer_version_name='s3fs',
            description=str(year) + '-' + str(month) + '-' + str(day) + ' deployment',
            code=_lambda.Code.from_bucket(
                bucket=bucket,
                key='s3fs.zip'
            ),
            compatible_architectures=[
                _lambda.Architecture.ARM_64
            ],
            compatible_runtimes=[
                _lambda.Runtime.PYTHON_3_13
            ],
            removal_policy=RemovalPolicy.DESTROY
        )