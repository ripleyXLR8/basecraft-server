# basecraft-server

A server, written in Rust, that hosts FileMaker `.fmp12` files for several users at once. It is meant to be interoperable with FileMaker Server 26, so that FileMaker Pro clients and [BaseCraft](https://github.com/ripleyXLR8/basecraft) clients can both connect to it.

**Not affiliated with Claris International Inc.** FileMaker is a trademark of Claris International Inc.

> **Early work: not usable yet.** The first goal is for FileMaker Pro 26 to open a hosted file and edit a record. Follow the progress, milestone by milestone, in [docs/STATUS.md](docs/STATUS.md).

## Progress

| Measure | Count |
|---|---|
| Documented | 9 of 35 milestones |
| Implemented | 0 of 35 |
| Verified with FileMaker Pro 26 | 0 of 35 |

The details, area by area, are in [docs/STATUS.md](docs/STATUS.md).

## Which project do I need?

| You want to… | Use |
|---|---|
| Open, design, browse or script a `.fmp12` file on your own computer, or in the browser | [**BaseCraft**](https://github.com/ripleyXLR8/basecraft), the desktop app |
| Work on a file already hosted by FileMaker Server | [BaseCraft](https://github.com/ripleyXLR8/basecraft#remote-files-filemaker-server-data-api), via **File › Open Remote…** (Data API) |
| Share a file with several users over the network | **basecraft-server** (this project), once it is usable |

The two projects are separate. BaseCraft is written clean-room and never uses this repository's code.

## Method

Unlike BaseCraft, this project is **not clean-room**.

**Its behaviour comes from these sources:**
- protocol captures;
- the public Claris documentation;
- analysis of FileMaker Server binaries, done for interoperability (EU Directive 2009/24/EC, art. 6).

**What the repository contains:**
- Rust code written for this project;
- documentation written in our own words, in [docs/protocol/](docs/protocol/).

**What it never contains:**
- Claris binaries;
- decompiled code;
- copied code, assets or texts;
- licence keys.

Nothing here generates, validates or bypasses a licence.

## License

MIT, see [LICENSE](LICENSE).
