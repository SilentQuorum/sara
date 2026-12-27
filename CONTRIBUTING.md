# Contributing

Thank you for helping. SARA gets better when people who defend different kinds of
systems tell us what they need and what went wrong.

## Ways to help

- Report a bug, or a finding that was wrong. False matches are worth reporting.
- Add a check or a tool.
- Improve the documentation, especially where you got stuck.
- Try it on a platform we haven't, such as a native Linux install, and tell us
  what happened.

The known gaps are listed in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#what-works-and-what-doesnt). Any of
them is a good place to start.

## Making a change

1. Open an issue first for anything large, so we can agree on the approach.
2. Fork the repository and make a branch.
3. Run the tests before and after. The core needs only Python 3.10 or newer.

   ```bash
   python3 -m unittest discover -s tests
   ```

4. Add a test for what you changed.
5. Open a pull request that says what it does and how you checked it.

[Changing the code](docs/ARCHITECTURE.md#changing-the-code) explains how to add
a tool, a model provider or a dashboard page.

## What we won't merge

SARA is for finding and reporting problems. We don't accept exploitation, payload
delivery, persistence, command and control, lateral movement, detection evasion
or password cracking. A change must also keep these true:

- every call to a target passes the scope check
- the model cannot change scope, policy or other operator settings
- nothing goes to a cloud model unless the operator allowed it

## Testing safely

Use the practice server in `demo/`, or systems you have written permission to
test. Please don't include real findings about other people's systems in an
issue or pull request.

Security problems in SARA itself go through [SECURITY.md](SECURITY.md), not a
public issue.

Contributions are under the [Apache 2.0](LICENSE) licence.
