# Changelog

## [0.2.0]

- Adds local vulnerability advisory matching, including source-aware package matching, OSV ranges, and known-exploited CVE annotations. Coverage can be incomplete when feeds, inventory, or supported version ordering are unavailable.
- Adds types for USB reporting-policy previews and status. Reporting decisions do not enforce device access.
- Expands protection-event data and OCSF projections, including file hashes, execution outcomes, and process-lineage completeness when available.
- Adds Windows baseline types for the report-only client.
- Compatibility: public structs have new fields, and exhaustive enums have new variants. The focused Linux default-feature semver check also reports a changed enum discriminant. Existing consumers may require code changes.
