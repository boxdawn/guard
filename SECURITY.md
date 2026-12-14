# Security

## Reporting a way around the guard

If you find a command that gets past the guard (a line that should be denied or asked about but gets no decision), a way to turn it off from inside the agent, a way to spoil or read the undo copies, or any other security problem, report it privately: on this repository's **Security** tab, choose **Report a vulnerability**. Only you and the maintainers see the report.

Please do not open a public issue or pull request for these, and do not post the command anywhere else, until a release with the fix is out.

A report helps most with the exact line, the shell or tool that ran it (Bash, PowerShell, Copilot CLI's `powershell` tool, and so on), the operating system, and the guard's version.

## Supported versions

Fixes go into the next release. Only the latest release is updated; update the plugin to get a fix.

## Not a security problem

A deny or ask that got in the way for nothing is not a security report: tell us in [an issue](https://github.com/boxdawn/guard/issues/new?template=needless-ask.yml).
