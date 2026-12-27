# SARA by SQRTech

[![tests](https://github.com/SilentQuorum/sara/actions/workflows/test.yml/badge.svg)](https://github.com/SilentQuorum/sara/actions/workflows/test.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/SilentQuorum/sara/badge)](https://securityscorecards.dev/viewer/?uri=github.com/SilentQuorum/sara)
![version](https://img.shields.io/badge/version-0.2.0-blue)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![licence](https://img.shields.io/badge/licence-Apache--2.0-green)

```text
 ____    _    ____      _
/ ___|  / \  |  _ \    / \
\___ \ / _ \ | |_) |  / _ \
 ___) / ___ \|  _ <  / ___ \
|____/_/   \_\_| \_\/_/   \_\
```

**S**coped **A**gentic **R**econnaissance **A**ssistant.

SARA looks over systems you are allowed to test, works out what is running
there, flags known problems and writes it up in plain language. You watch each
command as it happens and can stop it at any point.

It inspects and reports. It does not exploit anything.

![Findings after an assessment](docs/images/overview.png)

## Who it's for

- **Developers** who want to know what their app gives away before someone else
  finds out.
- **Security teams** who need a repeatable first pass, with the evidence kept.
- **Small companies, schools and non-profits** with systems to protect and no
  large security budget.
- **Students** learning reconnaissance, safely, on the bundled practice server.

## Why we're opening it

AI is changing security quickly. People who attack systems are already using it
to look for weak spots faster than before. The people defending those systems
should have good tools too, and not only the ones who can pay for them.

We built SARA to help with that, and we are sharing it because no single team can
secure the systems we all depend on. We want to work on it together: find the
gaps sooner, fix them, and pass on what we learn.

## What you get

- **A boundary you control.** Targets you haven't listed are refused.
- **A choice of model.** It runs locally by default. A cloud model is used only
  if whoever starts the server allows it.
- **Nothing hidden.** Every command and its raw output is there to read.
- **Reports you can hand over,** with findings you can triage and export.

A finding is a lead, not a verdict, so confirm it before acting. SARA is young:
it is built for one operator, with no user accounts or roles yet.

## Try it

```bash
python3 demo/vuln_target.py &        # a local practice target on port 8000
python3 server.py --port 8787        # the dashboard
```

Open <http://127.0.0.1:8787/>, press **New assessment** and use
`http://127.0.0.1:8000` as the target. [The setup guide](docs/SETUP.md) covers
installing a model.

## Contribute

Everyone is welcome: code, a new check, better wording, a bug report or an honest
account of where it got something wrong. [CONTRIBUTING.md](CONTRIBUTING.md) says
how to start. Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## Read more

| | |
|---|---|
| [Tour](docs/TOUR.md) | screenshots of a real assessment |
| [Setup](docs/SETUP.md) | install and first run |
| [Usage](docs/USAGE.md) | command line, dashboard, tools, models, containers |
| [Architecture](docs/ARCHITECTURE.md) | how it works, and what is and isn't proven |
| [Numbers](docs/NUMBERS.md) | test coverage, build and run times |
| [Changelog](CHANGELOG.md) | what changed |

## Security posture

The [OpenSSF Scorecard](https://securityscorecards.dev/viewer/?uri=github.com/SilentQuorum/sara) checks how the repository itself is run. SARA scores **5.2 out of 10** today. The checks we pass, and the ones we are working on:

| Check | Score | What it means |
|---|---|---|
| Vulnerabilities | 10 | No known vulnerable dependencies |
| SAST | 10 | CodeQL runs on every push |
| Token-Permissions | 10 | Workflow tokens use least privilege |
| Dangerous-Workflow | 10 | No risky workflow patterns |
| Binary-Artifacts | 10 | No binaries committed |
| Security-Policy | 10 | [SECURITY.md](SECURITY.md) explains how to report issues |
| License | 10 | Apache-2.0 licence file present |
| Pinned-Dependencies | 4 | Actions pinned to commit SHAs; the Dockerfile and scanner images still need hash pins |
| Code-Review | 0 | Changes are not yet reviewed by a second person before merge |
| Branch-Protection | 0 | Branch protection on `main` is not yet enabled |
| Dependency-Update-Tool | 0 | Dependabot is alerting but not yet opening update pull requests |
| Fuzzing | 0 | No fuzz tests yet |
| CII-Best-Practices | 0 | No OpenSSF best practices badge application yet |
| Maintained | 0 | Repository is under 90 days old; this clears itself over time |
| Contributors | 0 | Work so far comes from one organisation |
| CI-Tests | n/a | Scored on pull requests, which we have not received yet |
| Signed-Releases | n/a | No releases published yet |
| Packaging | n/a | No package publishing workflow yet |

The gaps are known, and the next ones to close are branch protection, a second reviewer on changes, and hash pins for the Dockerfile.

## Use it responsibly

Only test systems you own or have written permission to test. Anything else is
likely to be illegal, whatever your intentions.

## Licence

[Apache 2.0](LICENSE). See [NOTICE](NOTICE). External scanners keep their own
licences.

---

Built with love and Claude at SQRTech.
