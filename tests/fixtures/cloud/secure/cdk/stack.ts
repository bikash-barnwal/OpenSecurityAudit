import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';

export function build(fn: lambda.Function, group: ec2.SecurityGroup, role: iam.Role) {
  fn.addFunctionUrl({ authType: lambda.FunctionUrlAuthType.AWS_IAM });
  group.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443));
  role.addToPolicy(new iam.PolicyStatement({
    actions: ['s3:GetObject'],
    resources: [bucket.arnForObjects('*')],
  }));
}
