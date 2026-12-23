import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';

export function build(fn: lambda.Function, group: ec2.SecurityGroup, role: iam.Role) {
  fn.addFunctionUrl({ authType: lambda.FunctionUrlAuthType.NONE }); // expect: infra.open-function
  group.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(22)); // expect: infra.open-port
  role.addToPolicy(new iam.PolicyStatement({ // expect: infra.wide-iam
    actions: ['*'],
    resources: ['*'],
  }));
}
