# Contributing

Welcome: corrections to the specification, test vectors, and **independent implementations** (a verifier or a chain writer in another language, a second witness). The most useful thing you can do is implement the format from `SPEC.md` alone and tell us where it was unclear or where your result differs from `vectors/vectors.json`.

- Open an issue for anything unclear before sending a large change.
- A change to a hash rule or to the evidence bundle is a format change: it needs a new version in `SPEC.md`, an entry in `CHANGELOG.md` and new test vectors. Existing records are never recomputed, so a new rule is a new `Format_Version` that can sit in the same chain as the old one.
- Keep verifiers dependency-free (the Python one uses the standard library only, the JavaScript one runs in a browser and in Node without packages) so a reader can check the code before trusting it.
- Security reports: please use GitHub's private vulnerability reporting for this repository.

By contributing you agree your work is licensed under the MIT license of this repository.
