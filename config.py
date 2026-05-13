from datetime import datetime, timezone


"""
Central configuration for all OSINT stacks.
Customize these values for different deployments.
"""

class Config:
    # Organization and naming
    ORGANIZATION = "4n6ir.com"
    ALIAS = "osint"
    GITHUB_OWNER = "4n6ir"
    GITHUB_REPO = "dev.osint.4n6ir.com"
    GITHUB_URL = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}"
    
    # CDK Settings
    CDK_QUALIFIER = "lukach"
    
    # Regions
    DNS_REGION = "us-east-1"
    IDP_REGION = "us-east-2"
    OIDC_REGION = "us-east-2"
    
    # Domain
    DOMAIN = "dev.osint.4n6ir.com"
    SUBDOMAIN = f"hello.{DOMAIN}"
    
    # S3 Buckets
    PACKAGES_BUCKET = "packages-use2-lukach-io"
    REQUESTS_LAYER_PARAM = "/layer/requests"
    REQUESTS_LAYER_DESCRIPTION = "Requests Layer"

    @staticmethod
    def requests_layer_description() -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"{Config.REQUESTS_LAYER_DESCRIPTION} {timestamp}"
    
    # Parameter Store paths
    ROUTE53_PARAM = "/route53/osint"
    ACM_PARAM = "/acm/osint"
    
    # CloudWatch Logs
    ROUTE53_LOGS_GROUP = "/aws/route53/osint"
    
    # Route53 DNS
    ROUTE53_APEX_IP = "8.8.8.8"  # Google DNS for apex record
    
    # Cognito Settings
    COGNITO_USER_POOL_NAME = "osint"
    COGNITO_APP_CLIENT_NAME = "osint"
    COGNITO_FROM_EMAIL = "hello@4n6ir.com"
    COGNITO_REDIRECT_URI = f"https://{DOMAIN}/auth"
