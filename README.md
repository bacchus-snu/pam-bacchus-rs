# pam-bacchus-rs
Linux-PAM module for Bacchus ID

The module sends the name and password to the login endpoint and succeeds when the endpoint
answers 200. The request is signed through the signing socket when there is one; without it the
endpoint knows the host by its address.

## Arguments

| Argument | Meaning |
| --- | --- |
| `url=` | Login endpoint. Required. |
| `sock=` | Signing socket. Default `/run/bacchus-sign.sock`. |
| `publickey_only` | Fail when the signing socket cannot be reached. |
| `conf=` | The host's policy file. Default `/etc/security/pam_bacchus.conf`. |

## The host's policy

Without a policy file the endpoint decides who may sign in on the host.

A host that has the file decides for itself. It asks the endpoint only to check the password
and to tell the account's groups, and then admits

- an account that has a home directory on the host, whatever its groups, and
- an account that has none only as a member of one of the groups named for new accounts.

```
# /etc/security/pam_bacchus.conf
new_account_groups = students staff
```

Groups are separated by blanks or commas. An empty list admits no new account. A file that
cannot be read, a line that is not `key = value` and an unknown key fail every sign-in, so a
mistake never leaves the host open. When the endpoint does not tell the groups, no new account
is admitted.

Sign-ins that skip the password, such as SSH keys, do not run the module.
