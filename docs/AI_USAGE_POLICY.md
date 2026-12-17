# AI Tool Usage Policy

## Approved tools

No AI tools are approved for project use. Use of an AI tool in
contributions, development, support, or security operations is prohibited
unless the maintainers have explicitly added that tool to
[the approved-tools allowlist](../.github/approved-ai-tools.yml).

This is a deny-by-default policy. An absent or missing allowlist entry does
not constitute approval.

## Protected project information

Do not enter the following data into an unapproved AI service:

- source code, patches, diffs, or unpublished findings;
- usernames, scan results, credentials, secrets, or personal information;
- vulnerability reports, security disclosures, or private repository data;
- internal prompts, configurations, issue discussions, or communications.

Do not use unapproved AI tools to generate or review project code.

## Requesting approval

To request approval for an AI tool, open an issue in this repository with:

- the tool and vendor;
- the intended use case;
- data that would be processed;
- data retention and deletion settings;
- security, privacy, and administrative controls;
- a copy of the applicable terms and data-use commitments.

Approval requires explicit entry in `approved-ai-tools.yml`. The entry must
identify the approved tool and the maintainers responsible for reviewing it.

## Reporting and violations

If project data may have been disclosed to an unapproved AI tool, report the
incident through the project's [security policy](../.github/SECURITY.md).
Remove generated credentials or secrets and disclose only the minimum
information needed for incident response.
