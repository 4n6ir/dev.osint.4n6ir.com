from aws_cdk import (
	CfnOutput,
	Stack,
	aws_ec2 as _ec2,
)

from constructs import Construct


class OsintVpc(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        vpc = _ec2.Vpc(
            self,
            'vpc',
            ip_addresses=_ec2.IpAddresses.cidr('10.255.255.0/24'),
            nat_gateways=0,
            max_azs=1,
            subnet_configuration=[
                _ec2.SubnetConfiguration(
                    name='isolated',
                    subnet_type=_ec2.SubnetType.PRIVATE_ISOLATED,
                    cidr_mask=24,
                ),
            ],
        )

        self.vpc = vpc

        vpc.add_gateway_endpoint(
            's3gateway',
            service=_ec2.GatewayVpcEndpointAwsService.S3,
            subnets=[
                _ec2.SubnetSelection(
                    subnet_type=_ec2.SubnetType.PRIVATE_ISOLATED,
                ),
            ],
        )

        vpc.add_gateway_endpoint(
            'dynamodbgateway',
            service=_ec2.GatewayVpcEndpointAwsService.DYNAMODB,
            subnets=[
                _ec2.SubnetSelection(
                    subnet_type=_ec2.SubnetType.PRIVATE_ISOLATED,
                ),
            ],
        )

        CfnOutput(
            self,
            'vpcid',
            value=vpc.vpc_id,
        )
