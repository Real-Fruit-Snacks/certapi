using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The region and service an AWS host name says, and null for one that does not say both.</summary>
public class AwsHostScopeTests
{
    [Theory]
    [InlineData("search-logs-x1.eu-west-1.es.amazonaws.com", "eu-west-1", "es")]
    [InlineData("x1.us-east-2.aoss.amazonaws.com", "us-east-2", "aoss")]
    [InlineData("doc-x1.eu-west-1.cloudsearch.amazonaws.com", "eu-west-1", "cloudsearch")]
    [InlineData("s3.amazonaws.com", "us-east-1", "s3")]
    [InlineData("bucket.s3.amazonaws.com", "us-east-1", "s3")]
    [InlineData("eu-west-1.s3.amazonaws.com", "us-east-1", "s3")]
    [InlineData("s3.eu-west-1.amazonaws.com", "eu-west-1", "s3")]
    [InlineData("my.bucket.s3.eu-west-1.amazonaws.com", "eu-west-1", "s3")]
    [InlineData("s3.dualstack.eu-west-1.amazonaws.com", "eu-west-1", "s3")]
    [InlineData("bucket.s3.dualstack.eu-west-1.amazonaws.com", "eu-west-1", "s3")]
    [InlineData("s3-eu-west-1.amazonaws.com", "eu-west-1", "s3")]
    [InlineData("bucket.s3-us-west-2.amazonaws.com", "us-west-2", "s3")]
    [InlineData("s3-fips.us-gov-west-1.amazonaws.com", "us-gov-west-1", "s3")]
    [InlineData("s3-fips.dualstack.us-east-1.amazonaws.com", "us-east-1", "s3")]
    [InlineData("s3-fips-us-gov-west-1.amazonaws.com", "us-gov-west-1", "s3")]
    [InlineData("point-123.s3-accesspoint.eu-west-1.amazonaws.com", "eu-west-1", "s3")]
    [InlineData("bucket.vpce-1a.s3.us-east-1.vpce.amazonaws.com", "us-east-1", "s3")]
    [InlineData("vpce-1a.execute-api.eu-west-1.vpce.amazonaws.com", "eu-west-1", "execute-api")]
    [InlineData("dynamodb-fips.us-east-1.amazonaws.com", "us-east-1", "dynamodb")]
    [InlineData("email.eu-west-1.amazonaws.com", "eu-west-1", "ses")]
    [InlineData("bedrock-runtime.us-east-1.amazonaws.com", "us-east-1", "bedrock")]
    [InlineData("sts.amazonaws.com", "us-east-1", "sts")]
    [InlineData("SQS.CN-North-1.amazonaws.com.cn.", "cn-north-1", "sqs")]
    public void The_scope_is_read_from_the_host(string host, string region, string service) =>
        Assert.Equal((region, service), AwsSigV4Options.ScopeFromHost(host));

    [Theory]
    [InlineData("bucket.s3-accelerate.amazonaws.com")]
    [InlineData("bucket.s3-accelerate.dualstack.amazonaws.com")]
    [InlineData("s3-accelerate.amazonaws.com")]
    [InlineData("app-1.eu-west-1.elb.amazonaws.com")]
    [InlineData("ec2-1-2-3-4.compute-1.amazonaws.com")]
    [InlineData("db.x1.eu-west-1.rds.amazonaws.com")]
    [InlineData("eu-west-1.amazonaws.com")]
    [InlineData("iam.us-gov.amazonaws.com")]
    [InlineData("sts.amazonaws.com.cn")]
    [InlineData("amazonaws.com")]
    [InlineData("dualstack.amazonaws.com")]
    public void One_that_does_not_say_both_gives_none(string host) => Assert.Null(AwsSigV4Options.ScopeFromHost(host));
}
