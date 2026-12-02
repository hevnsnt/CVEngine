Recorded tl;drCVE answers, used by tests/test_tldrcve.py and tests/test_intel.py.

- `cves.json`: https://tldrcve.com/api/cves.json as served on 2026-12-02 (index of every page, newest update first).
- `wp-rocket-rce.json`: https://tldrcve.com/wp-rocket-rce.json as served on 2026-12-02 (one page file, CVE-2026-125812).

Both files are unchanged copies. Content from tl;drCVE (https://tldrcve.com), licensed CC BY 4.0
(https://creativecommons.org/licenses/by/4.0/); the site's code is MIT (https://github.com/streichsbaer/tldrcve).
The pages carry check commands (`cmd`); the tests prove cvENGINE never stores, shows or sends them, and nothing runs them.
