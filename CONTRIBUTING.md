# Contributing

## A way around the guard

Do not open an issue or pull request for it: report it privately, as [SECURITY.md](SECURITY.md) says.

## A needless deny or ask, or a bug

Open [an issue](https://github.com/boxdawn/guard/issues). For a needless deny or ask, use [this form](https://github.com/boxdawn/guard/issues/new?template=needless-ask.yml).

## Pull requests

Contributions are taken under the [Apache-2.0](LICENSE) license, with a Developer Certificate of Origin sign-off: each commit carries a line

```
Signed-off-by: Your Name <you@example.com>
```

with your real name and an email you can be reached at, which says you agree to the [Developer Certificate of Origin 1.1](https://developercertificate.org/). `git commit -s` adds it. A check on the pull request looks for it.

Run the tests before you open one:

```
pip install -e ".[dev]"
python -m pytest boxdawn_guard -q
```
