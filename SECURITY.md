# Security policy

Shinkai is a login service, so a mistake here can open other people's accounts. If you find one, please tell us in private first.

## How to report

Use GitHub's private form: **[Report a vulnerability](https://github.com/moeghifar/shinkai/security/advisories/new)** (tab "Security" of the repository, then "Report a vulnerability"). Only the maintainer can read it.

Please **don't** open a public issue or pull request for a security problem, and don't post details elsewhere before a fix is out.

A good report has:

- what an attacker can do, and what they need for it (an address, a password, a place on the network)
- the steps or a small script that shows it, with the commit or version you tested
- your config file, without secrets

If you can't use the form, open a public issue that only says "I'd like to report a security problem", with no details, and the maintainer will get in touch.

## What happens next

1. The maintainer confirms that the report arrived.
2. The problem is checked and you are told the result, also when it isn't seen as a security problem.
3. A fix is written and released, and a GitHub security advisory describes the problem. You are named in it if you want.

This is a small project without a team on call. Please give a reasonable time for a fix before you publish.

## Which versions get fixes

There is no release yet. Fixes go to the newest code on the default branch. After the first release, the newest release gets them.

## What counts

Yes:

- signing in without the needed steps, or as somebody else
- reading or changing sessions, tokens, codes, keys or stored secrets
- getting around limits on wrong tries, messages or requests
- a way to find out who has an account while that is hidden by the config
- secrets in logs, answers or errors

Not a security problem here, but still welcome as a normal issue:

- risks that are already written down in the [review](.docs/review.md#what-stays-a-risk)
- a weaker setup that the service warns about at start
- problems that need a config the docs tell you not to use
- problems in the example apps under `examples/`, which are for learning

## Testing

Test only on your own installation, with made-up data. Never test against a service that somebody else runs, and never with real people's addresses or passwords. Good-faith research within these rules is welcome.

## For people who run Shinkai

The rules the code follows, and what it deliberately doesn't do, are in [Security](.docs/architecture/security.md).
