# Design documents

The three documents were accepted on 2026-12-08 and describe the program
of release 1 as it was built; each says at its top what is not built.
[PLAN.md](../../PLAN.md) has the order of the work and how each part was
verified, and the [operator guide](../operator-guide.md) is the ceremony
from the keyboard.

| Document                     | Content                                                                                                                                                  |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [framework.md](framework.md) | ADR-001: Bubble Tea v2 or tview. The decision, the release and repository facts, and the measurements of the spike behind it                             |
| [DESIGN.md](DESIGN.md)       | Purpose and scope, packages, the runtime model, parity with `hsm-tool` and `xpki-tool`, the UI, configuration and profiles, security, testing, release 2 |
| [ceremony.md](ceremony.md)   | The key ceremony: lifecycle, the plan file, rehearsal, execution, the evidence formats and their verification                                            |

Conventions, as in `xpki`:

- A document says what the code does and why. When a change makes a document
  wrong, the document changes in the same commit.
- Facts about a dependency, a tool or a fixture state the version they were
  checked against and the date.
- An open decision has an ID (`D1`, …) in DESIGN.md, section 15. A request to
  `xpki` has an ID (`U1`, …) in section 14.
