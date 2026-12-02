# aws-login

aws-login is a golang CLI script helps configure aws cli users who are required using MFA.

## Todo
### Platform Support
- [x] unix (include MacOS)
- [ ] Windows

### Functions
- [x] mfa
    - [x] profile generate
    - [x] bash completion
- [x] role
    - [x] profile generate
    - [x] bash completion
- [x] login

### Other
- [ ] Support aws configure profile  
`aws configure` generates static profile in `.config`

- [ ] prompt CUI while some key parameter is missing
  - [ ] add a flag to not prompt
 
- [ ] Hardware MFA device test?
 

## Background
For security reason, some developers are required using MFA to access to AWS account.

This script is aiming for these people to configure and login cli with mfa, and assume role with mfa.

##  How To Install
If you have `Golang` installed, you can simply do
```bash
go install github.com/sixleaveakkm/aws-login@latest
```


### zsh completion (Optional)
1. with [zsh-completions](https://github.com/zsh-users/zsh-completions)  
If you are using `zsh-completions`, 

### bash completion (Optional)
> todo

## How to use it
1. Set mfa config  
use `aws-login config mfa` or `aws-login config role` to config profile  

2. Login
`aws-login --profile <your-profile-name>`, then enter the 6 digit mfa code at the prompt
 
3. Done

### Role session options
For a role profile, the assumed role session can be adjusted per login:

- `--policy <file>`: attach a session policy (json) to restrict the session. Use `--policy -` to pipe the policy in; the mfa code is then read from the terminal.
  With `--policy`, nothing is written to the aws `credentials` or `config` file. The session is printed to stdout in the same shape as `aws sts assume-role`, so it can be piped to tools that read that output. The mfa code prompt is written to the terminal, so it stays visible when the output is piped.
  `--policy` cannot be used together with `--default`.
- `--policy-arns <arn>[,<arn>...]`: attach managed policies as session policies, up to 10. Give one arn, a comma separated list, or repeat the flag.
  The session is printed to stdout and nothing is saved, the same as `--policy`. `--policy-arns` cannot be used together with `--policy` or `--default`.
- `--name <session-name>`: role session name, default is `cli`.

```bash
aws-login -p my-role --policy ./read-only.json --name audit | jq -r .Credentials.AccessKeyId
cat ./read-only.json | aws-login -p my-role --policy -
aws-login -p my-role --policy-arns arn:aws:iam::aws:policy/ReadOnlyAccess,arn:aws:iam::123456789012:policy/my-policy
```

4. Extra (`aws-export`)
### zsh
Add following code into your `.zshrc` file  
After execute `aws-login -p test`,  
use `aws-export test` to export the profile.
  
```zsh
function zsh-export(){
    export AWS_PROFILE="$1" && export AWS_REGION=ap-northeast-1
}
```
