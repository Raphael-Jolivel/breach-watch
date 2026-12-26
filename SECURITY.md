# Security policy

## Report a problem

Please do not open a public issue for a security problem. Use **Report a vulnerability**
in the **Security** tab of this repository, which sends a private message.

Include the page or file concerned, the steps to reproduce the problem and what an
attacker could do with it. Only the latest version on the `main` branch is supported.

Do not send stolen data, even as proof of a breach.

## In scope

- Running code in a visitor's browser through the breach data
- Leaking the services saved by a visitor
- Taking control of the build or the deployment

The design choices are explained in the [threat model](docs/threat-model.md).
