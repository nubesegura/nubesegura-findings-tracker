/// The controls of the hooks, a copy of `config/hook-controls.json` of this
/// repository (design-hooks 5.4). A test compares both, so change them together.
library;

class HookControl {
  const HookControl(
    this.id,
    this.title, {
    this.regions = const <String>['us-east-1', 'us-east-2', 'us-west-2'],
    this.wholeStack = false,
  });

  final String id;
  final String title;
  final List<String> regions;

  /// It is asked for the complete stack, not for one resource.
  final bool wholeStack;
}

const List<HookControl> hookControls = <HookControl>[
  HookControl(
    'SC-AWS-CLOUDFRONT-002',
    'CloudFront distributions should not point to non-existent S3 origins',
  ),
  HookControl(
    'SC-AWS-CLOUDFRONT-003',
    'CloudFront distributions should have the web ACL of the organization',
  ),
  HookControl(
    'SC-AWS-EKS-002',
    'EKS clusters should run a Kubernetes version in standard support',
  ),
  HookControl(
    'SC-AWS-EKS-003',
    'EKS node groups should run a Kubernetes version in standard support',
  ),
  HookControl(
    'SC-AWS-LAMBDA-002',
    'Lambda functions in a VPC should use at least two availability zones',
  ),
  HookControl(
    'SC-AWS-RDS-003',
    'RDS instances should not be deployed in public subnets',
  ),
  HookControl(
    'SC-AWS-S3-005',
    'S3 bucket policies should restrict access to other AWS accounts',
  ),
  HookControl(
    'SC-AWS-TAG-001',
    'Stacks should carry the repo-name tag',
    wholeStack: true,
  ),
  HookControl(
    'SC-AWS-TAG-002',
    'Stacks should carry the project-name tag',
    wholeStack: true,
  ),
];
