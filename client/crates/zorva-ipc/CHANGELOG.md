# Changelog

## [0.2.0]

- Adds local vulnerability and package-advisory report types, including freshness and coverage information.
- Adds USB reporting-policy update and preview operations. These operations do not enforce device access.
- Adds Windows status types and local transport code.
- Compatibility: the focused Linux default-feature check reports new fields on constructible public structs. Other targets and features require review.
- Internal crate dependencies are updated to 0.2.0; downstream dependencies may need corresponding updates.
