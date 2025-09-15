import os
import boto3
from datetime import datetime

ROLE_SESSION_NAME= os.environ['ROLE_SESSION_NAME']
INSTANCE_ARN= os.environ['INSTANCE_ARN']
AWS_REGION = os.environ['AWS_REGION']
ROLE_ARN = os.environ['ROLE_ARN']

# Specify the ARN of the IAM role you want to assume
sts_client = boto3.client('sts')
response = sts_client.assume_role(RoleArn=ROLE_ARN,RoleSessionName=ROLE_SESSION_NAME,DurationSeconds=43200)

# Extract the temporary credentials
credentials = response['Credentials']
access_key = credentials['AccessKeyId']
secret_key = credentials['SecretAccessKey']
session_token = credentials['SessionToken']

# Create an SSO Admin client using the temporary credentials
sso_admin_client = boto3.client('sso-admin', region_name=AWS_REGION, aws_access_key_id=access_key, aws_secret_access_key=secret_key, aws_session_token=session_token)
# Assume the IAM role and get temporary credentials
response_org = sts_client.assume_role(RoleArn=ROLE_ARN,RoleSessionName=ROLE_SESSION_NAME,DurationSeconds=43200)

# Extract the temporary credentials
credentials_org = response_org['Credentials']
access_key_org = credentials_org['AccessKeyId']
secret_key_org = credentials_org['SecretAccessKey']
session_token_org = credentials_org['SessionToken']

perm_set_dict = {}
response = sso_admin_client.list_permission_sets(InstanceArn=INSTANCE_ARN)
results = response["PermissionSets"]

while "NextToken" in response:
    response = sso_admin_client.list_permission_sets(InstanceArn=INSTANCE_ARN, NextToken=response["NextToken"])
    results.extend(response["PermissionSets"])

sso_instance_list = []
response = sso_admin_client.list_instances()

for sso_instance in response['Instances']:
    # add only relevant keys to return
    sso_instance_list.append({'instanceArn': sso_instance["InstanceArn"], 'identityStore': sso_instance["IdentityStoreId"]})

# Almacena en un dic el nombre y arn del PS
for permission_set in results:
  # get the name of the permission set from the arn
  perm_description = sso_admin_client.describe_permission_set(InstanceArn=sso_instance_list[0]['instanceArn'],PermissionSetArn=permission_set)
  # key: permission set name, value: permission set arn
  perm_set_dict[perm_description["PermissionSet"]["Name"]] = permission_set
# Mostramos si cada permission set tiene o no inline policies
report_csv = 'SSO_Inline_Policies_' + datetime.now().strftime("%Y-%m-%d") + '.csv'
with open(report_csv, 'w', newline='') as output_file:
  output_file.write("PermissionSet, Inline Policies\n")
  for permission_set in perm_set_dict.keys():
    inline_policy = sso_admin_client.get_inline_policy_for_permission_set(InstanceArn=sso_instance_list[0]['instanceArn'],PermissionSetArn=perm_set_dict[permission_set])
    # create inline policy csv file if there are any inline policies attached to the permission set
    if(inline_policy["InlinePolicy"] != ''):
      output_file.write(permission_set + "," + "Tiene Inline Policy" + "\n")
    else:
      output_file.write(permission_set + "," + "Sin Inline Policy" + "\n")
