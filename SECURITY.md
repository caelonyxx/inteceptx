# Security policy

## Authorized use

InterceptX is intended for security assessments of systems you own or are explicitly authorized to test. Operators are responsible for obtaining and maintaining that authorization.

The initial application foundation does not implement traffic interception or active testing. Future proxy and testing components must default to loopback binding, enforce configured scope at the point of dispatch, expose cancellation, and apply bounded request rates.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in public issues before maintainers have had a reasonable opportunity to investigate. Provide a minimal reproducible description, affected version or commit, impact, and suggested remediation through a private channel made available by the repository maintainers.

Do not include real credentials, session cookies, private keys, or other sensitive captured traffic in reports.
