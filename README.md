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

### Print the session as JSON
`aws-login --profile <your-profile-name> --json`

With `--json`, nothing is written to the aws `credentials` or `config` file. The session is printed to stdout in the same shape as `aws sts assume-role` (role profile) or `aws sts get-session-token` (mfa profile), so it can be piped to tools that read that output. The mfa code prompt goes to stderr.

```bash
aws-login -p my-role --json | jq -r .Credentials.AccessKeyId
```

`--json` cannot be used together with `--default`.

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
