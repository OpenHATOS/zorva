# zorva

A unified MDM, EPP and VPN suite for groups and organizations of any size.

Zorva gives families, small businesses and nonprofits the device management,
endpoint protection and compliance tools that large enterprises use, as open
source software you can self-host. The client tools also work on their own,
offline and without a server.

- [Mission, vision and purpose](docs/MISSION.md)
- [Guidance for contributors and AI agents](AGENTS.md)

## Repository layout

| Folder | Contents |
|--------|----------|
| `client/` | Rust workspace for the client agent and local tools |
| `server/` | Rust workspace for the management server |
| `web/` | Documentation website for users and administrators (Astro Starlight) |
| `docs/` | Mission document and document templates |

Design documents (PRDs, RFCs, ADRs) and research are in the
[wiki](https://github.com/OpenHATOS/zorva/wiki).

## License

- Client (`client/`): MIT OR Apache-2.0
- Server (`server/`): AGPL-3.0-or-later (see [LICENSE](LICENSE))
- Documentation website (`web/`): content in `web/src/content/` is
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), site code is MIT
