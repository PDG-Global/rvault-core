# rvault.net website

Static pages for rvault.net: home, How it works, Security, Self-host, Roadmap, Docs and Download. No JavaScript and no third-party requests. The fonts (Archivo, IBM Plex Mono) are self-hosted under the SIL Open Font License (`fonts/OFL-*.txt`).

`gen.py` generates the HTML. Edit the pages in `src/pages/` and the styles in `src/site.css`, then run `python3 gen.py` from this folder and commit the generated files with them.

Every security statement on the site follows `THREAT.md` and the code it describes. When the threat model changes, update the Security and How it works pages with it.

The site sends people to the `rvault-core` repository, so publish it only when that repository matches what the pages describe. Publishing needs the maintainer's go.
