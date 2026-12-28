---
title: blahaj-2026/tree-body-problem
flag: "bctf{y0u_4r3_y0ur_0wn_w4llbre4ker}"
files:
    - name: tree-body-problem.zip
      url: "https://github.com/samuzora/filedump/releases/download/blahaj-2026/tree-body-problem.zip"
---

A tree-based allocator that uses an indexing mechanism to free chunks. This
indexing mechanism has a flaw that only allows it to store up to 4 indexes,
which means that a fifth index would not be stored by this mechanism, so all
indexes 5 and above would default to 0. Using this, we can induce some type
confusion bugs in the allocator, eventually getting our heap leak. To get our
arb alloc, more heap feng shui is necessary, from which we can get our libc leak
and arb write.
