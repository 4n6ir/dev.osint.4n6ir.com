from aws_cdk import (
    RemovalPolicy,
    Stack,
    aws_s3 as _s3,
)

from constructs import Construct


class OsintS3(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account
        region = Stack.of(self).region

        for namespace in ['download', 'sqlite', 'zipped']:
            _s3.Bucket(
                self,
                namespace,
                bucket_name=f'osint-{namespace}-{region}-{account}',
                encryption=_s3.BucketEncryption.S3_MANAGED,
                block_public_access=_s3.BlockPublicAccess.BLOCK_ALL,
                removal_policy=RemovalPolicy.DESTROY,
                auto_delete_objects=True,
                enforce_ssl=True,
                versioned=True,
            )
