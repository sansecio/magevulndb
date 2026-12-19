---
name: add-advisory
description: Add or correct a public advisory for a third-party Magento 1 or Magento 2 extension in MageVulnDB. Use for vendor security notices, CVEs, GitHub Security Advisories and submissions that still edit the frozen CSVs. Excludes Magento core patches and malware signatures.
---

# Add an advisory

Read `README.md` under Contributing and `schema/module.schema.json`. For examples, see `m2/MageOS_PageBuilderTemplateImportExport.yaml` for public identifiers and `m2/Yireo_AdminSimpleSearchFields.yaml` for multiple issues in one module.

## Public evidence

1. Confirm public disclosure in a vendor notice or changelog. If the vendor omits the issue, check published research. A fixed release alone does not establish disclosure. If the issue is private or embargoed, stop. Keep private details off GitHub, even in searches and draft branches.
2. Verify the registered module name in `registration.php` for Magento 2 or the module configuration for Magento 1. Check the Composer package separately. A package can contain several modules.
3. Search `m1/`, `m2/` and open PRs for the issue by module and public reference. Check any CVE or GHSA identifiers. Correct a matching advisory in place. Keep distinct vulnerabilities separate even when a single release fixes both.

## YAML entry

Edit `m1/<Module_Name>.yaml` or `m2/<Module_Name>.yaml`. Match the registered name exactly, including case. List only confirmed packages in `composer`. Preserve earlier advisories and leave both CSVs unchanged.

- Append a new issue under `advisories` with a distinct `title`. Omit `id`. The feed generates a UUIDv5 from the platform (`m1` or `m2`), module name and title. Case matters. Extra whitespace in the title does not distinguish issues.
- Keep an existing `id`. Before renaming a published issue or moving it to another module or platform, preserve its feed UUID in `id`. If the feed is unavailable and the entry has no `id`, run `python3 scripts/advisory_id.py m2 Vendor_Module 'Original advisory title'` with the original values.
- Set `published` to the disclosure date. Give a public `reference` or researcher `credit`. Record `cve` and `ghsa` when available. Set `known_exploited: true` only with evidence of exploitation.
- Quote `affected`. Use `,` for AND and `||` for OR, for example `'>=2.0,<2.3.1 || <1.9.4'`. Use `'*'` only when all versions are affected. If the evidence leaves a boundary unclear, report the gap instead of guessing.
- Use the full CVSS 3.1 or 4.0 vector in `cvss` when available. Omit `severity` and derived scores. For `PR:L`, specify `access` as `customer`, `admin` or `integration`. Omit `access` for `PR:N` and `PR:H`. Without a vector, use a supported `severity` or leave it unset.

## Verification

Run `uvx check-jsonschema --schemafile schema/module.schema.json m2/Vendor_Module.yaml` from the repository root with the changed file paths. Check title uniqueness within each module and UUID uniqueness across both platforms. The schema alone cannot detect those conflicts.

For each release branch, check that `affected` includes the last vulnerable version and excludes the first fixed version. A patch suffix sorts after its base release. Report the source and the versions checked. Flag any missing evidence before proposing a merge.
