# basecraft-server

A server, written in Rust, that hosts FileMaker `.fmp12` files for FileMaker Pro and BaseCraft clients.

It is meant to be interoperable with FileMaker Server 26.

**Not affiliated with Claris International Inc.** FileMaker is a trademark of Claris International Inc.

## Method

Unlike [BaseCraft](https://github.com/ripleyXLR8/basecraft), this project is **not clean-room**. Its behaviour comes from the following sources.

**Sources:**
- protocol captures;
- the public Claris documentation;
- analysis of FileMaker Server binaries, done for interoperability (EU Directive 2009/24/EC, art. 6).

**What the repository contains:**
- Rust code written for this project;
- documentation written in our own words.

**What it never contains:**
- Claris binaries;
- decompiled code;
- copied code, assets or texts;
- licence keys.

Nothing here generates, validates or bypasses a licence.

## Status

Early work. See [docs/STATUS.md](docs/STATUS.md).
