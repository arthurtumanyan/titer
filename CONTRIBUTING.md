# Contributing

Contributions to titer (bug reports, documentation, code) are accepted as issues and pull requests in the project's repository.

## Changes

- One change per pull request, with a short descriptive subject ("Retry on 503 for idempotent requests").
- Code, its tests and its documentation are changed in the same commit: the manual pages under man/, the handbook under docs/handbook/ and the files of docs/ that describe the changed behaviour.
- `make check` passes before a change is submitted; a fixed defect comes with a test that fails without the fix.
- Documentation, comments and commit messages are written in an impersonal style ("The connection is closed when ..."), without first or second person.
- Untrusted input (clients, upstream servers, network sources, configuration fetched from the network) is bounded and validated; a change that widens what titer accepts says so in its description.

## Sign-off (Developer Certificate of Origin)

Every commit carries a `Signed-off-by:` line with the author's real name and e-mail address (`git commit -s`). The line certifies the Developer Certificate of Origin, version 1.1 (https://developercertificate.org/): the contribution was written by its author, or the author has the right to submit it under the licence of the project.

## Licence grant

titer is licensed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only). Its copyright holder also licenses titer under other terms (a commercial licence for products that embed it). So that every contribution can be part of both, the `Signed-off-by:` line of a commit also states the following grant:

> The contribution is licensed under the AGPL-3.0-only. In addition, the author grants Arthur Tumanyan, the copyright holder of titer, a perpetual, worldwide, non-exclusive, royalty-free, irrevocable licence to use, copy, modify, sublicense and distribute the contribution under other licence terms, including proprietary ones. The author keeps the copyright of the contribution.

A pull request whose commits are not signed off is not merged. The pull requests of Dependabot, which only move the pinned versions of the workflows' actions (.github/dependabot.yml), are the exception: their commits carry no sign-off and contain no contribution of a person.

## Security issues

A vulnerability is reported privately, by the security advisory form of the repository or by mail to arthurtumanyan@gmail.com, not in a public issue.
