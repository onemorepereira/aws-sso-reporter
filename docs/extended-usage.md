# Extended Usage Guide for AWS SSO Reporter

This guide describes how to configure the environment and IAM permissions to run the SSO reporting scripts in an automated pipeline using GitLab CI/CD.

---

##  IAM Configuration

### 1. IAM Policy for the Execution Role or User

Create and attach a policy that allows read access to Identity Center resources and S3 access to store reports:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject", "s3:PutObject", "s3:CreateBucket", "s3:DeleteBucket",
        "s3:DeleteObject", "s3:ListAllMyBuckets", "s3:ListBucket",
        "s3:ListBucketVersions", "s3:GetBucketLocation"
      ],
      "Resource": "arn:aws:s3:::<YOUR_BUCKET_NAME>/*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "organizations:DescribeAccount", "organizations:ListAccounts",
        "organizations:DescribeOrganization", "sso:List*",
        "sso:DescribePermissionSet", "sso:GetInlinePolicyForPermissionSet",
        "sso-directory:DescribeGroups", "sso-directory:DescribeUsers",
        "sso-directory:DescribeDirectory"
      ],
      "Resource": "*"
    }
  ]
}
```

> Replace `<YOUR_BUCKET_NAME>` with the name of the S3 bucket where you store your reports.

---

### 2. IAM Role: `AssumeRoleAudit-ReportIndentityCenter`

The script assumes a role to access Identity Center APIs. You need to create a role with this **trust relationship**:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::<ACCOUNT_ID>:user/<USERNAME>"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

Attach the AWS managed policy (or custom equivalent):

```
arn:aws:iam::aws:policy/AWSSSOReadOnly
```

> **Important**: Set the **maximum session duration** for the role to **12 hours (43200 seconds)** to match what the script requests when calling `sts:AssumeRole`.

---

## GitLab CI/CD Configuration

Set the following environment variables in GitLab CI/CD (Settings → CI/CD → Variables):

### Sensitive
- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `INSTANCE_ARN` → from IAM Identity Center
- `ROLE_ARN` → full ARN of the role to assume

### Non-sensitive
- `AWS_REGION`
- `ROLE_SESSION_NAME`
- `PROFILE_NAME`

---

## Report Output Structure

Each script creates a timestamped folder with CSV or JSON files:

| Script | Output Folder | Files Generated |
|--------|----------------|-----------------|
| `sso-policies-inline-sts.py` | `SSO_Inline_Policies_<YYYY-MM-DD>` | `SSO_Inline_Policies_<YYYY-MM-DD>.csv` |
| `sso-permission-set-report.py` | `InlinePolicy_<YYYY-MM-DD>` | `InlinePolicy_for_<PermissionSetName>_<YYYY-MM-DD>.json` |
| `sso-permission-set-report.py` | `Managed_Policies_per_Permission_Set_<YYYY-MM-DD>` | `Managed_Policies_per_Permission_Set_<YYYY-MM-DD>.csv` |
| `sso-account-permission-assignment-report.py` | `Account_Assignments_<YYYY-MM-DD>` | `Account_Assignments_<YYYY-MM-DD>.csv` |

### Examples:
- `SSO_Inline_Policies_2023-09-13.csv`
- `InlinePolicy_for_INFRA_ADMIN_2023-09-13.json`
- `Managed_Policies_per_Permission_Set_2023-09-13.csv`
- `Account_Assignments_2023-09-13.csv`

---

## Notes

- All reports are saved to the specified S3 bucket.
- JSON files contain inline policy definitions per permission set.
- CSV reports are suitable for Excel, auditing, or compliance workflows.

---

## Credits

Thanks to the original project maintainers.  
This guide was contributed to enhance automation and clarity for users integrating the scripts with GitLab CI/CD and AWS Identity Center.