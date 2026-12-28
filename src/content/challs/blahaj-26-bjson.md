---
title: blahaj-2026/bjson
flag: 'bctf{"flag": "th15_js0n_i5_quit3_str4nge...", "asdf": [1, 1, 1, 1, 1, 1, 1]}'
files:
    - name: bjson.zip
      url: "https://github.com/samuzora/filedump/releases/download/blahaj-2026/bjson.zip"
---

An early return upon encountering an error in JSON parsing leaves our JSON
object representation in a partially uninitialized state. A well-groomed object
will allow us to get heap and libc leaks, and arb free as well, which we can use
to get overlapping chunks on `tcache_perthread` and win.
