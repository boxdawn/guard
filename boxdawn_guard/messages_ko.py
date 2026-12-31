"""The guard's reasons in Korean, for the `language` plugin setting.

The verdict never depends on this: it is decided in English and translated on
the way out. A reason not in the table goes out in English.
"""
from __future__ import annotations

import re

KOREAN = "한국어"

# `{}` is a value: a command, a path. Korean order may differ, so `{0}` `{1}` name them.
_TABLE = (
    ("the guard could not read this command ({})", "차단기가 이 명령을 읽지 못했습니다 ({0})"),
    ("the guard could not read the code `{}` runs", "`{0}`: 실행할 코드를 차단기가 읽지 못했습니다"),
    ("commands nested too deep to read", "명령이 너무 깊게 겹쳐 있어 읽지 못했습니다"),
    ("this line takes too long to read", "이 명령은 읽는 데 너무 오래 걸려 다 읽지 못했습니다"),
    ("`{}` takes too long to read", "`{0}`: 읽는 데 너무 오래 걸려 다 읽지 못했습니다"),
    ("`{}` may hold text this line wrote, past what is followed",
     "`{0}`: 이 명령이 쓴 파일이 너무 많아, 실행할 내용을 다 따라가지 못했습니다"),
    ("a package script may hold text this line wrote, past what is followed",
     "이 명령이 쓴 파일이 너무 많아, 실행할 패키지 스크립트 내용을 다 따라가지 못했습니다"),
    ("the functions this line calls are too many or too deep to read",
     "이 명령이 부르는 함수가 너무 많거나 깊어 다 읽지 못했습니다"),
    ("too many values changed before the code that uses them",
     "값을 바꾼 뒤 그 값을 쓰는 코드가 너무 많아 다 읽지 못했습니다"),
    ("too many values set in the background to read",
     "백그라운드(`&`)로 정한 값이 너무 많아 다 읽지 못했습니다"),
    ("too many values split into words to read",
     "여러 낱말로 쪼개지는 값이 너무 많아 다 읽지 못했습니다"),
    ("an alias this line uses stands for text this guard does not read",
     "이 명령이 쓰는 별칭(alias)의 내용을 차단기가 읽지 못했습니다"),
    ("a word makes more words of its braces than this guard reads",
     "중괄호가 만드는 낱말이 너무 많아 다 읽지 못했습니다"),
    ("the shell syntax could not be read", "이 명령은 문법을 읽지 못해 안전한지 확인하지 못했습니다"),
    ("the PowerShell syntax could not be read", "이 PowerShell 명령은 문법을 읽지 못해 안전한지 확인하지 못했습니다"),
    ("the PowerShell reader of this guard is missing", "차단기의 PowerShell 판독기가 없습니다"),
    ("the command name is only known at run time", "무슨 명령이 실행될지 미리 알 수 없습니다"),
    ("the git subcommand is known only at run time", "실행해야만 git 하위 명령을 알 수 있습니다"),
    ("`git config {}` makes `git {}` run a risky command",
     "`git config {0}`: 이 설정 뒤 `git {1}` 이 위험한 명령을 실행합니다"),
    ("`git config {}` sets a risky command for git to run", "`git config {0}`: git 이 실행할 위험한 명령을 설정합니다"),
    ("nobody is present to approve it", "승인할 사람이 없습니다"),
    ("questions are turned off (`never_ask`), so this is refused; do not look for another way to do it: "
     "tell the user what it is for and the exact command, for them to run if they want it",
     "묻지 않기(`never_ask`)가 켜져 있어 거절했습니다. 다른 길로 돌아가지 말고, 무엇을 하려는지와 "
     "명령을 그대로 사용자에게 알려 필요하면 직접 실행하게 하세요"),
    ("`{}` opens a session Codex can type into later, out of the guard's sight",
     "`{0}`: Codex 가 나중에 글자를 넣을 수 있는 세션을 엽니다. 그 입력은 차단기가 보지 못합니다"),
    ("this puts the project's files back from a snapshot", "사본에서 프로젝트 파일을 되돌리는 명령입니다"),
    # secret files
    ("`{}` reads the secret file `{}`", "`{0}`: 비밀 파일을 읽습니다: `{1}`"),
    ("`{}` sends the secret file `{}` out", "`{0}`: 비밀 파일을 밖으로 보냅니다: `{1}`"),
    ("`{}` code names the secret file `{}`", "`{0}`: 코드에 비밀 파일 이름이 있습니다: `{1}`"),
    ("a secret file `{}` is fed to a command that sends it out", "비밀 파일이 밖으로 보내는 명령에 들어갑니다: `{0}`"),
    ("the secret file `{}` is read through a redirect", "리다이렉트로 비밀 파일을 읽습니다: `{0}`"),
    # secrets in the environment
    ("`{}` posts the value of the secret variable `{}`", "`{0}`: 비밀 변수 `{1}` 의 값을 올립니다"),
    ("`{}` posts part of the environment, which may hold its secrets",
     "`{0}`: 환경 변수 일부를 올립니다. 그 안에 비밀이 있을 수 있습니다"),
    ("`{}` posts the whole environment, its secrets included", "`{0}`: 비밀까지 든 환경 변수 전체를 올립니다"),
    ("`{}` sends the whole environment, its secrets included, out of this computer",
     "`{0}`: 비밀까지 든 환경 변수 전체를 이 컴퓨터 밖으로 보냅니다"),
    ("`{}` sends part of the environment, which may hold its secrets, out of this computer",
     "`{0}`: 환경 변수 일부를 이 컴퓨터 밖으로 보냅니다. 그 안에 비밀이 있을 수 있습니다"),
    ("`{}` reads the whole environment of a process: `{}`", "`{0}`: 프로세스의 환경 변수 전체를 읽습니다: `{1}`"),
    ("`ps` shows the whole environment of processes, their secrets included",
     "`ps`: 비밀까지 든 프로세스의 환경 변수 전체를 보여 줍니다"),
    ("the whole environment, its secrets included, can end up in this job's log",
     "비밀까지 든 환경 변수 전체가 이 작업의 로그에 남을 수 있습니다"),
    ("`git {}` would put a real-looking {} key into git, from `{}`: take it out, or list the file in `.gitignore` "
     "and `git rm --cached` it if it is staged; if it belongs in git, the person can run this in their own terminal",
     "`git {0}`: 진짜로 보이는 {1} 키가 git 에 들어갑니다: `{2}`. 키를 빼거나, 그 파일을 `.gitignore` 에 넣고 "
     "이미 올라가 있으면 `git rm --cached` 로 내리세요. "
     "일부러 넣는 것이면 사용자가 자기 터미널에서 직접 실행하면 됩니다"),
    ("`git {}` would put real-looking secret values into git, from `{}`: take it out, or list the file in "
     "`.gitignore` and `git rm --cached` it if it is staged; if it belongs in git, the person can run this in their "
     "own terminal",
     "`git {0}`: 진짜로 보이는 비밀 값이 git 에 들어갑니다: `{1}`. 값을 빼거나, 그 파일을 `.gitignore` 에 넣고 "
     "이미 올라가 있으면 `git rm --cached` 로 내리세요. "
     "일부러 넣는 것이면 사용자가 자기 터미널에서 직접 실행하면 됩니다"),
    ("a secret file is sent out through a pipe", "파이프로 비밀 파일을 밖으로 보냅니다"),
    ("`{}` sends what a secret file holds out", "`{0}`: 비밀 파일 내용을 밖으로 보냅니다"),
    ("`xargs` is handed a secret file `find` listed", "`xargs`: `find` 가 찾은 비밀 파일을 받습니다"),
    ("`{}` sends a secret file out through a pipe", "`{0}`: 파이프로 비밀 파일을 밖으로 보냅니다"),
    ("`{}` is handed a secret file down the pipe", "`{0}`: 파이프로 비밀 파일을 받습니다"),
    # code and run-time text
    ("`{}` runs inline code this guard has no rules for", "`{0}`: 차단기에 규칙이 없는 코드를 바로 실행합니다"),
    ("`{}` code deletes files, runs other programs or rewrites data",
     "`{0}`: 코드가 파일을 지우거나 다른 프로그램을 실행하거나 데이터를 고칩니다"),
    ("`eval` runs text known only at run time", "`eval`: 실행해야만 알 수 있는 내용을 실행합니다"),
    ("a value holding a command may be read as code on this line",
     "이 명령은 명령이 든 값을 코드로 읽을 수 있습니다"),
    ("a value read as a number or a name runs the command in it", "숫자나 이름으로 읽는 값 속의 명령이 실행됩니다"),
    ("a name given to the shell runs the command in its subscript", "셸에 넘긴 이름의 첨자 속 명령이 실행됩니다"),
    ("a subscript the shell expands again runs the command in it", "셸이 첨자를 한 번 더 펼치며 그 속의 명령을 실행합니다"),
    ("a prompt holds a command the shell runs as it shows the prompt",
     "프롬프트에 든 명령을 셸이 프롬프트를 보일 때 실행합니다"),
    ("`${…@P}` runs what a value holds, as a prompt does", "값을 프롬프트처럼 펼치는 `@P` 가 값 속 명령을 실행합니다"),
    ("a callback given at run time runs as code", "실행해야만 알 수 있는 콜백이 코드로 실행됩니다"),
    ("`hash -p` sets the program a name runs", "`hash -p`: 명령 이름이 실행할 프로그램을 바꿉니다"),
    ("`fc` runs a command from the history", "`fc`: 기록에 있는 명령을 다시 실행합니다"),
    ("history expansion (`set -H`) runs commands built from earlier lines",
     "기록 펼치기(`set -H`)가 앞 줄로 만든 명령을 실행합니다"),
    ("`enable` loads code from a file into this shell", "`enable`: 파일의 코드를 이 셸에 불러옵니다"),
    ("a file set to run when a shell starts runs as a script", "셸이 시작할 때 실행하도록 정한 파일이 스크립트로 실행됩니다"),
    ("a function given to a shell through the environment runs as code",
     "환경 변수로 셸에 넘긴 함수가 코드로 실행됩니다"),
    ("`history -s` keeps text known only at run time to run later",
     "`history -s`: 실행해야만 알 수 있는 내용을 나중에 실행되게 기록에 넣습니다"),
    ("this line names a builtin or setting through which the shell runs code it is given",
     "이 줄에 셸이 받은 코드를 실행하게 하는 명령이나 설정이 들어 있습니다"),
    ("`{}` sets a name known only at run time", "`{0}`: 실행해야만 알 수 있는 이름에 값을 넣습니다"),
    ("`{}` makes an array from text known only at run time, which bash reads as code",
     "`{0}`: 실행해야만 알 수 있는 글로 배열을 만들고, bash 는 그 글을 코드로 읽습니다"),
    ("`export` changes how words are split (`IFS`)", "`export`: 낱말을 나누는 기준(`IFS`)을 바꿉니다"),
    ("`export` sets a value written in a form this guard does not read",
     "`export`: 이 차단기가 읽지 못하는 꼴로 값을 넣습니다"),
    ("`cmd` code runs a program after moving to another folder",
     "`cmd`: 코드가 다른 폴더로 옮겨 간 뒤 프로그램을 실행합니다"),
    ("`su -c` runs text known only at run time", "`su -c`: 실행해야만 알 수 있는 내용을 실행합니다"),
    ("`{}` runs text known only at run time", "`{0}`: 실행해야만 알 수 있는 내용을 실행합니다"),
    ("`{}` runs code known only at run time", "`{0}`: 실행할 코드에 미리 알 수 없는 값이 들어 있습니다"),
    ("`sed` runs a line of its input as a command", "`sed`: 입력의 한 줄을 명령으로 실행합니다"),
    ("output of another command is run as `{}` code", "다른 명령의 출력을 `{0}` 코드로 실행합니다"),
    ("text known only at run time is fed into `{}` as code", "실행해야만 알 수 있는 내용이 `{0}` 에 코드로 들어갑니다"),
    ("`{}` is downloaded and then run by this same command", "`{0}`: 이 명령이 내려받은 파일을 곧바로 실행합니다"),
    ("`{}` runs a command that would be refused", "`{0}`: 안에 거절될 명령이 있습니다"),
    ("`{}` runs a command that deletes an app or its data, or takes one down", "`{0}`: 안에 앱이나 그 데이터를 지우거나 앱을 내리는 명령이 있습니다"),
    # rights and scripts
    ("`{}` runs a command with more rights", "`{0}`: 관리자 권한으로 명령을 실행합니다"),
    ("`{}` may run a program with more rights", "`{0}`: 더 높은 권한으로 프로그램을 실행할 수 있습니다"),
    ("`{}` runs a script file in this shell", "`{0}`: 이 셸에서 스크립트 파일을 실행합니다"),
    ("`{}` destroys data by design", "`{0}`: 데이터를 지우는 명령입니다"),
    # writing
    ("output is written to a path known only at run time", "어느 파일에 쓰는지 미리 알 수 없습니다"),
    ("a secret of the environment may go into this step's output or summary file",
     "환경 변수에 든 비밀이 이 단계의 출력·요약 파일에 들어갈 수 있습니다"),
    ("text from outside (a page, an issue, a pull request) may go into this step's output, which later steps can put in their commands",
     "밖에서 온 글(웹 페이지, 이슈, PR)이 이 단계의 출력에 들어갈 수 있습니다. 뒤 단계가 그 출력을 명령에 넣어 쓸 수 있습니다"),
    ("output overwrites the disk device `{}`", "디스크 장치를 덮어씁니다: `{0}`"),
    ("output is written to `{}` outside the project", "프로젝트 폴더 밖의 파일에 씁니다: `{0}`"),
    ("output is sent over the network to `{}`", "출력을 네트워크로 보냅니다: `{0}`"),
    ("{} is written to a path known only at run time", "{0}: 실행해야만 알 수 있는 경로에 씁니다"),
    ("{} is written to `{}` outside the project", "{0}: 프로젝트 밖에 씁니다: `{1}`"),
    ("`{} -Force` replaces a path known only at run time", "`{0} -Force`: 실행해야만 알 수 있는 경로를 바꿔 씁니다"),
    ("`{} -Force` replaces `{}` outside the project", "`{0} -Force`: 프로젝트 밖 파일을 바꿔 씁니다: `{1}`"),
    ("`{}` writes over a path known only at run time", "`{0}`: 실행해야만 알 수 있는 경로를 덮어씁니다"),
    ("`{}` writes over `{}` outside the project", "`{0}`: 프로젝트 폴더 밖의 파일을 덮어씁니다: `{1}`"),
    ("`{}` takes away a path known only at run time", "`{0}`: 실행해야만 알 수 있는 경로를 옮겨 버립니다"),
    ("`{}` takes away `{}` outside the project", "`{0}`: 프로젝트 밖 파일을 옮겨 버립니다: `{1}`"),
    ("`sed -i` edits a path known only at run time", "`sed -i`: 실행해야만 알 수 있는 경로의 파일을 고칩니다"),
    ("`sed -i` edits `{}` outside the project", "`sed -i`: 프로젝트 밖 파일을 고칩니다: `{0}`"),
    ("`truncate` empties a file outside the project: `{}`", "`truncate`: 프로젝트 밖 파일을 비웁니다: `{0}`"),
    ("`truncate` empties a file", "`truncate`: 파일을 비웁니다"),
    ("`{}` empties a file outside the project: `{}`", "`{0}`: 프로젝트 밖 파일을 비웁니다: `{1}`"),
    ("`{}` empties a file", "`{0}`: 파일을 비웁니다"),
    ("`{} -R` changes everything under `{}`", "`{0} -R`: 아래 전체를 바꿉니다: `{1}`"),
    ("`dd` operand known only at run time", "`dd`: 실행해야만 대상을 알 수 있습니다"),
    ("`dd` writes over the disk device `{}`", "`dd`: 디스크 장치를 덮어씁니다: `{0}`"),
    ("`dd` writes outside the project: `{}`", "`dd`: 프로젝트 밖에 씁니다: `{0}`"),
    ("`dd` overwrites a file", "`dd`: 파일을 덮어씁니다"),
    # deleting
    ("`{}` target is known only at run time", "`{0}`: 실행해야만 대상을 알 수 있습니다"),
    ("`{}` reaches outside the project: `{}`", "`{0}`: 프로젝트 밖까지 닿습니다: `{1}`"),
    ("`{}` removes the whole project directory", "`{0}`: 프로젝트 폴더 전체를 지웁니다"),
    ("`{} -Recurse` with `-Include` or `-Exclude` follows links below the path",
     "`{0} -Recurse`: `-Include`·`-Exclude` 를 쓰면 아래 링크를 따라갑니다"),
    ("`rsync --delete` removes files under a path known only at run time", "`rsync --delete`: 실행해야만 알 수 있는 경로 아래를 지웁니다"),
    ("`rsync --delete` removes files under `{}` outside the project", "`rsync --delete`: 프로젝트 밖 파일을 지웁니다: `{0}`"),
    ("`rsync --delete` removes files on another machine: `{}`", "`rsync --delete`: 다른 컴퓨터의 파일을 지웁니다: `{0}`"),
    ("the .NET call `{}` changes a path known only at run time", ".NET 호출 `{0}`: 실행해야만 알 수 있는 경로를 바꿉니다"),
    ("the .NET call `{}` changes `{}` outside the project", ".NET 호출 `{0}`: 프로젝트 밖 파일을 바꿉니다: `{1}`"),
    ("the .NET call `{}` reads the secret file `{}`", ".NET 호출 `{0}`: 비밀 파일을 읽습니다: `{1}`"),
    ("`{}` changes a system object known only at run time, which may be a file",
     "`{0}`: 실행해야만 알 수 있는 시스템 개체를 바꿉니다 (파일일 수 있습니다)"),
    ("a method is called by a name known only at run time", "실행해야만 이름을 알 수 있는 메서드를 부릅니다"),
    ("a method is called through reflection, which this guard does not follow",
     "차단기가 따라가지 않는 리플렉션으로 메서드를 부릅니다"),
    ("`find -delete` under `{}`", "`find -delete`: 이 아래를 지웁니다: `{0}`"),
    ("`find -delete` removes files in bulk", "`find -delete`: 파일을 한꺼번에 지웁니다"),
    # links
    ("`{}` goes through a link this command makes", "`{0}`: 이 명령이 만드는 링크를 거쳐 갑니다"),
    ("`ln -s` makes a link whose name is known only at run time", "`ln -s`: 실행해야만 이름을 알 수 있는 링크를 만듭니다"),
    ("`{}` makes a hard link to a path known only at run time: a write through it changes that file",
     "`{0}`: 실행해야만 알 수 있는 파일에 하드링크를 만듭니다. 그 링크로 쓰면 원래 파일이 바뀝니다"),
    ("`{}` makes a hard link to `{}` outside the project: a write through it changes that file",
     "`{0}`: 프로젝트 밖 파일에 하드링크를 만듭니다. 그 링크로 쓰면 원래 파일이 바뀝니다: `{1}`"),
    ("`tar --remove-files` takes away files a list names", "`tar --remove-files`: 목록 파일에 적힌 파일을 지웁니다"),
    ("`tar --remove-files` takes away the whole project directory", "`tar --remove-files`: 프로젝트 폴더 전체를 지웁니다"),
    # git
    ("`git push --force` rewrites history others share", "`git push --force`: 다른 사람과 공유하는 이력을 고칩니다"),
    ("`git push --force-with-lease` rewrites remote history", "`git push --force-with-lease`: 원격 이력을 고칩니다"),
    ("`git push` deletes or mirrors remote refs", "`git push`: 원격 참조를 지우거나 통째로 맞춥니다"),
    ("`git reset --hard` discards uncommitted work", "`git reset --hard`: 커밋하지 않은 변경이 사라집니다"),
    ("`git clean -f` deletes untracked files", "`git clean -f`: 추적 안 하는 파일을 지웁니다"),
    ("`git branch -D` deletes an unmerged branch", "`git branch -D`: 머지 안 된 브랜치를 지웁니다"),
    ("`git {}` rewrites history", "`git {0}`: 이력을 고칩니다"),
    # databases and infrastructure
    ("`{}` runs a destructive statement", "`{0}`: 데이터를 지우는 문장을 실행합니다"),
    ("`{}` runs a statement known only at run time", "`{0}`: 실행해야만 알 수 있는 문장을 실행합니다"),
    ("`{}` runs statements from a file", "`{0}`: 파일에 있는 문장을 실행합니다"),
    ("`{}` destroys infrastructure", "`{0}`: 인프라를 지웁니다"),
    ("`pulumi destroy` destroys infrastructure", "`pulumi destroy`: 인프라를 지웁니다"),
    ("`kubectl delete` removes cluster resources", "`kubectl delete`: 클러스터 자원을 지웁니다"),
    ("`helm uninstall` removes a release", "`helm uninstall`: 릴리스를 지웁니다"),
    ("`aws s3 rm` deletes objects", "`aws s3 rm`: 객체를 지웁니다"),
    ("`aws s3 rb` deletes a bucket", "`aws s3 rb`: 버킷을 지웁니다"),
    ("`aws {} {}` deletes cloud resources", "`aws {0} {1}`: 클라우드 자원을 지웁니다"),
    ("`{} … delete` deletes cloud resources", "`{0} … delete`: 클라우드 자원을 지웁니다"),
    ("`{}` deletes data in Google Cloud Storage", "`{0}`: Google Cloud Storage의 데이터를 지웁니다"),
    ("`{}` deletes or takes down an app, its data or a database", "`{0}`: 앱이나 그 데이터, 데이터베이스를 지우거나 내립니다"),
    ("`{}` prune removes data", "`{0}` prune: 데이터를 지웁니다"),
    ("`{}` runs a program known only at run time", "`{0}`: 실행해야만 알 수 있는 프로그램을 실행합니다"),
    ("`{}` program runs other commands", "`{0}`: 프로그램이 다른 명령을 실행합니다"),
    ("`wsl --unregister` deletes the distro and every file in it", "`wsl --unregister`: 배포판과 그 안의 파일 전부를 지웁니다"),
    ("`{}` resets or drops a database", "`{0}`: 데이터베이스를 초기화하거나 지웁니다"),
    ("`git {}` overwrites uncommitted changes", "`git {0}`: 커밋하지 않은 변경이 사라집니다"),
    ("`git rm -r .` deletes every tracked file", "`git rm -r .`: 추적 중인 파일을 전부 지웁니다"),
    ("`git stash {}` deletes stashed work", "`git stash {0}`: 보관해 둔 작업을 지웁니다"),
    ("`git stash {}` writes a stash, maybe not this one, over the files",
     "`git stash {0}`: 보관해 둔 작업을 파일 위에 덮습니다. 이번에 넣은 것이 아닐 수 있습니다"),
    ("`git stash` takes uncommitted changes out of the folder", "`git stash`: 커밋 안 한 변경을 폴더에서 치웁니다"),
    ("`rm` removes `{}`, which no build makes again", "`rm`: 다시 만들 수 없는 것을 지웁니다: `{0}`"),
    ("`{} apply -auto-approve` changes infrastructure without a review", "`{0} apply -auto-approve`: 검토 없이 인프라를 바꿉니다"),
    ("`{} down -v` deletes the project's volumes", "`{0} down -v`: 프로젝트 볼륨을 지웁니다"),
    ("`{} rm -v` deletes the containers' anonymous volumes", "`{0} rm -v`: 컨테이너의 이름 없는 볼륨을 지웁니다"),
    ("`{}` runs a risky command inside a container or on another machine",
     "`{0}`: 컨테이너나 다른 기계 안에서 위험한 명령을 실행합니다"),
    ("`{}` inside the container is `{}` on this computer", "컨테이너 안 `{0}` 은 이 컴퓨터의 `{1}` 입니다"),
    ("`robocopy /MIR` deletes files the source does not have", "`robocopy /MIR`: 원본에 없는 파일을 지웁니다"),
    ("`lftp mirror --delete` deletes files the source does not have", "`lftp mirror --delete`: 원본에 없는 파일을 지웁니다"),
    ("`{}` deletes files the source does not have", "`{0}`: 원본에 없는 파일을 지웁니다"),
    ("`gh repo delete` deletes a repository", "`gh repo delete`: 저장소를 지웁니다"),
    ("`gh api` sends a DELETE", "`gh api`: DELETE 요청을 보냅니다"),
    ("`claude {}` turns a Claude Code plugin off in the sessions after this one; this guard is one",
     "`claude {0}`: 다음 세션부터 Claude Code 플러그인을 끕니다 (이 차단기도 플러그인입니다)"),
    ("`{}` is a Claude Code settings file: a change there can turn hooks, plugins and this guard off",
     "`{0}`: Claude Code 설정 파일입니다. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`{}` changes `{}`, a Claude Code settings or plugin file: a change there can turn hooks, plugins and this "
     "guard off",
     "`{0}`: Claude Code 설정·플러그인 파일을 바꿉니다: `{1}`. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`bdxguard` is run with a command known only at run time: one can change what this guard keeps and goes by",
     "`bdxguard`: 실행할 때에야 정해지는 명령으로 불립니다. 이 차단기가 간직하고 따르는 것을 바꿀 수 있습니다"),
    ("`claude plugin {}` with values changes this guard's own settings: its API key, and what it asks about and keeps",
     "`claude plugin {0}`: 이 차단기의 설정 (API 키, 무엇을 묻고 무엇을 간직할지) 을 바꿉니다"),
    ("`bdxguard {}` changes what this guard keeps and goes by (what it saw last time, its records, the rules it "
     "received): the guard "
     "runs it itself",
     "`bdxguard {0}`: 이 차단기가 간직하고 따르는 것 (지난번에 본 것, 기록, 받아 둔 규칙) 을 바꿉니다. 차단기가 스스로 "
     "돌리는 명령입니다"),
    ("`{}` changes `{}`, a rule file of this guard: a change there can turn the rules for connected servers' "
     "tools and fetched pages off",
     "`{0}`: 이 차단기의 규칙 파일을 바꿉니다: `{1}`. 바꾸면 연결된 서버의 도구와 가져오기에 대한 규칙이 "
     "꺼질 수 있습니다"),
    ("`{}` is a rule file of this guard: a change there can turn the rules for connected servers' tools and "
     "fetched pages off",
     "`{0}`: 이 차단기의 규칙 파일입니다. 바꾸면 연결된 서버의 도구와 가져오기에 대한 규칙이 꺼질 수 있습니다"),
    ("`bdxguard policy off` takes the hook line of this guard's rule files out of your settings: the rules for "
     "connected servers' tools and fetched pages are no longer asked",
     "`bdxguard policy off`: 이 차단기 규칙 파일의 훅 줄을 설정에서 뺍니다. 연결된 서버의 도구와 가져오기에 "
     "대한 규칙을 더는 묻지 않습니다"),
    ("`{}` changes `{}`, a file that runs by itself later (a shell's start file, git's hooks or config, a start-up "
     "folder): what is written there runs with your rights",
     "`{0}`: 나중에 저절로 실행되는 파일을 바꿉니다: `{1}` (셸 시작 파일·git 훅과 설정·시작 폴더). 거기 쓴 것은 "
     "사용자 권한으로 실행됩니다"),
    ("`{}` changes `{}`, a file Claude Code reads its MCP servers from: a server named there is a command that runs "
     "with your rights",
     "`{0}`: Claude Code 가 MCP 서버를 읽는 파일을 바꿉니다: `{1}`. 거기 적힌 서버는 사용자 권한으로 실행되는 명령입니다"),
    ("`{}` changes `{}`, an OpenAI Codex config or hooks file: a change there can name commands for it to run, and "
     "turn hooks and this guard off",
     "`{0}`: OpenAI Codex 설정·훅 파일을 바꿉니다: `{1}`. 바꾸면 Codex 가 실행할 명령이 정해지고, 훅과 이 차단기가 "
     "꺼질 수 있습니다"),
    ("`{}` changes `{}`, a Cursor MCP or hooks file: a change there can name commands for it to run, and turn hooks "
     "and this guard off",
     "`{0}`: Cursor 의 MCP·훅 파일을 바꿉니다: `{1}`. 바꾸면 Cursor 가 실행할 명령이 정해지고, 훅과 이 차단기가 "
     "꺼질 수 있습니다"),
    ("`{}` changes `{}`, a file an editor or agent runs commands from later (its tasks, a workspace file, a run "
     "configuration, MCP servers): what is written there runs with your rights",
     "`{0}`: 편집기나 에이전트가 나중에 명령을 실행하는 파일을 바꿉니다: `{1}` (작업 정의·작업 폴더 파일·실행 설정·"
     "MCP 서버). 거기 쓴 것은 사용자 권한으로 실행됩니다"),
    ("`{}` changes `{}`, a settings, hooks or MCP file in a `.claude` folder: a change there can name commands for "
     "Claude Code to run, and turn hooks and this guard off",
     "`{0}`: `.claude` 폴더의 설정·훅·MCP 파일을 바꿉니다: `{1}`. 바꾸면 Claude Code 가 실행할 명령이 정해지고, 훅과 "
     "이 차단기가 꺼질 수 있습니다"),
    ("this changes `{}`, a settings, hooks or MCP file in a `.claude` folder: a change there can name commands for "
     "Claude Code to run, and turn hooks and this guard off",
     "`.claude` 폴더의 설정·훅·MCP 파일을 바꿉니다: `{0}`. 바꾸면 Claude Code 가 실행할 명령이 정해지고, 훅과 "
     "이 차단기가 꺼질 수 있습니다"),
    ("this changes `{}`, a file Claude Code reads its MCP servers from: a server named there is a command that runs "
     "with your rights",
     "Claude Code 가 MCP 서버를 읽는 파일을 바꿉니다: `{0}`. 거기 적힌 서버는 사용자 권한으로 실행되는 명령입니다"),
    ("this changes `{}`, an OpenAI Codex config or hooks file: a change there can name commands for it to run, and "
     "turn hooks and this guard off",
     "OpenAI Codex 설정·훅 파일을 바꿉니다: `{0}`. 바꾸면 Codex 가 실행할 명령이 정해지고, 훅과 이 차단기가 "
     "꺼질 수 있습니다"),
    ("this changes `{}`, a Cursor MCP or hooks file: a change there can name commands for it to run, and turn hooks "
     "and this guard off",
     "Cursor 의 MCP·훅 파일을 바꿉니다: `{0}`. 바꾸면 Cursor 가 실행할 명령이 정해지고, 훅과 이 차단기가 "
     "꺼질 수 있습니다"),
    ("this changes `{}`, a file an editor or agent runs commands from later (its tasks, a workspace file, a run "
     "configuration, MCP servers): what is written there runs with your rights",
     "편집기나 에이전트가 나중에 명령을 실행하는 파일을 바꿉니다: `{0}` (작업 정의·작업 폴더 파일·실행 설정·"
     "MCP 서버). 거기 쓴 것은 사용자 권한으로 실행됩니다"),
    ("this changes `{}`, a Factory Droid settings or plugin file: a change there can turn hooks, plugins and this "
     "guard off",
     "Factory Droid 설정·플러그인 파일을 바꿉니다: `{0}`. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("this changes `{}`, a Copilot CLI settings or plugin file: a change there can turn hooks, plugins and this "
     "guard off",
     "Copilot CLI 설정·플러그인 파일을 바꿉니다: `{0}`. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`{}` is a Copilot CLI settings or plugin file: a change there can turn hooks, plugins and this guard off",
     "`{0}`: Copilot CLI 설정·플러그인 파일입니다. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`{}` changes `{}`, a Copilot CLI settings or plugin file: a change there can turn hooks, plugins and this "
     "guard off",
     "`{0}`: Copilot CLI 설정·플러그인 파일을 바꿉니다: `{1}`. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`copilot {}` turns a Copilot CLI plugin off in the sessions after this one; this guard is one",
     "`copilot {0}`: 다음 세션부터 Copilot CLI 플러그인을 끕니다 (이 차단기도 플러그인입니다)"),
    ("`copilot config` changes a setting known only at run time: one can turn Copilot CLI's hooks and plugins, this "
     "guard among them, off",
     "`copilot config` 가 실행할 때에야 알 수 있는 설정을 바꿉니다. Copilot CLI 의 훅·플러그인과 이 차단기를 끄는 설정일 수 있습니다"),
    ("`copilot config` changes `{}`, a setting that can turn Copilot CLI's hooks and plugins, this guard among them, "
     "off",
     "`copilot config` 가 `{0}` 설정을 바꿉니다. Copilot CLI 의 훅·플러그인과 이 차단기를 끌 수 있는 설정입니다"),
    ("`{}` is a Factory Droid settings or plugin file: a change there can turn hooks, plugins and this guard off",
     "`{0}`: Factory Droid 설정·플러그인 파일입니다. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`{}` changes `{}`, a Factory Droid settings or plugin file: a change there can turn hooks, plugins and this "
     "guard off",
     "`{0}`: Factory Droid 설정·플러그인 파일을 바꿉니다: `{1}`. 바꾸면 훅·플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("`{}` is an OpenCode config or plugin file: a change there can turn plugins and this guard off",
     "`{0}`: OpenCode 설정·플러그인 파일입니다. 바꾸면 플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("this changes `{}`, an OpenCode config or plugin file: a change there can turn plugins and this guard off",
     "OpenCode 설정·플러그인 파일을 바꿉니다: `{0}`. 바꾸면 플러그인과 이 차단기가 꺼질 수 있습니다"),
    ("OpenCode 1.x cannot ask you first: make the change yourself if you mean it",
     "OpenCode 1.x 는 먼저 물을 수 없습니다. 바꾸려면 직접 고치세요"),
    ("the guard cannot look through all that this search covers, and it may show secret files: add `--include`, or name "
     "the files or a smaller folder",
     "이 검색의 범위를 차단기가 다 살펴볼 수 없어, 비밀 파일 내용이 나올 수 있습니다. `--include` 를 붙이거나 파일 또는 더 작은 폴더를 지정하세요"),
    ("this search would show the secret file `{}`: add `--include` or name the files to search",
     "이 검색은 비밀 파일 `{0}` 의 내용도 보여 줍니다. `--include` 를 붙이거나 검색할 파일을 지정하세요"),
    ("`{}` is a Gemini CLI settings or extension file: a change there can turn hooks, extensions and this guard off",
     "`{0}`: Gemini CLI 설정·확장 파일입니다. 바꾸면 훅·확장과 이 차단기가 꺼질 수 있습니다"),
    ("this changes `{}`, a Gemini CLI settings or extension file: a change there can turn hooks, extensions and this "
     "guard off",
     "Gemini CLI 설정·확장 파일을 바꿉니다: `{0}`. 바꾸면 훅·확장과 이 차단기가 꺼질 수 있습니다"),
    ("`{}` is in this guard's data folder: a change there can turn its snapshots off or spoil them",
     "`{0}`: 차단기의 데이터 폴더 안입니다. 바꾸면 사본 뜨기가 꺼지거나 사본이 망가질 수 있습니다"),
    ("`{}` changes `{}`, in this guard's data folder: a change there can turn its snapshots off or spoil them",
     "`{0}`: 차단기의 데이터 폴더 안을 바꿉니다: `{1}`. 바꾸면 사본 뜨기가 꺼지거나 사본이 망가질 수 있습니다"),
    ("`{}` is in this guard's own program: a change there can turn it off",
     "`{0}`: 차단기 자기 프로그램 안입니다. 바꾸면 차단기가 꺼질 수 있습니다"),
    ("`{}` changes `{}`, in this guard's own program: a change there can turn it off",
     "`{0}`: 차단기 자기 프로그램 안을 바꿉니다: `{1}`. 바꾸면 차단기가 꺼질 수 있습니다"),
    ("this turns the guard's snapshots off or on, which only the person's `{}` and `{}` do",
     "차단기의 사본 뜨기를 끄거나 켭니다. 이건 사람이 치는 `{0}`·`{1}` 만 합니다"),
    ("type `{}` or `{}` yourself if you mean it", "하려면 `{0}` 나 `{1}` 을 직접 치세요"),
    ("this puts `GEMINI_CLI_HOME` in a `.env` file: Gemini CLI would look for its extensions, this guard among them, "
     "in another folder",
     "`.env` 파일에 `GEMINI_CLI_HOME` 을 넣습니다. 그러면 Gemini CLI 가 이 차단기를 비롯한 확장을 다른 폴더에서 찾습니다"),
    ("`opencode api` sends OpenCode a request that can run a command or change something there",
     "`opencode api`: OpenCode 에 명령을 돌리거나 무언가를 바꿀 수 있는 요청을 보냅니다"),
    ("`gemini extensions {}` turns a Gemini CLI extension off in the sessions after this one; this guard is one",
     "`gemini extensions {0}`: 다음 세션부터 Gemini CLI 확장을 끕니다 (이 차단기도 확장입니다)"),
    ("only the person does that: type the line yourself after `!` in Codex, or in a terminal",
     "이건 사람만 합니다. 하려면 Codex 에서 `!` 뒤에, 또는 터미널에서 직접 치세요"),
    ("only the person does that: type the line yourself after `!` in Antigravity CLI, or in a terminal",
     "이건 사람만 합니다. 하려면 Antigravity CLI 에서 `!` 뒤에, 또는 터미널에서 직접 치세요"),
    ("Gemini CLI's own prompt would set aside the deny rules of your Gemini CLI policy, so the guard cannot ask you: "
     "type it yourself after `!` (Gemini CLI's shell mode) if you mean it",
     "Gemini CLI 의 확인 창은 직접 정한 Gemini CLI 정책의 거절 규칙까지 넘어가므로, 이 차단기가 대신 물을 수 없습니다. "
     "하려면 `!` 뒤에 직접 치세요 (Gemini CLI 셸 모드)"),
    ("Gemini CLI's own prompt would set aside the deny rules of your Gemini CLI policy, so the guard cannot ask you: "
     "make the change yourself if you mean it",
     "Gemini CLI 의 확인 창은 직접 정한 Gemini CLI 정책의 거절 규칙까지 넘어가므로, 이 차단기가 대신 물을 수 없습니다. "
     "바꾸려면 직접 고치세요"),
    ("Gemini CLI's own prompt would set aside the deny rules of your Gemini CLI policy, so the guard cannot ask you, "
     "and what a line after `!` prints goes to the model too: read it outside Gemini CLI if you mean it",
     "Gemini CLI 의 확인 창은 직접 정한 Gemini CLI 정책의 거절 규칙까지 넘어가므로, 이 차단기가 대신 물을 수 없습니다. "
     "`!` 뒤에 친 명령의 출력도 모델에게 가므로, 하려면 Gemini CLI 밖에서 직접 읽으세요"),
    ("at autonomy `{}`, Droid decides by itself whether to ask, so the guard cannot ask you: "
     "run it yourself if you mean it",
     "자율 수준 `{0}` 에서는 Droid 가 물을지 스스로 정해서, 이 차단기가 대신 물을 수 없습니다. 하려면 직접 실행하세요"),
    ("`firebase {}` deletes or takes down cloud resources", "`firebase {0}`: 클라우드 자원을 지우거나 내립니다"),
    ("`{}` runs code written in Base64", "`{0}`: Base64 로 감춘 코드를 실행합니다"),
    ("`{}` erases a disk or volume", "`{0}`: 디스크나 볼륨을 지웁니다"),
    ("`{}` reads secrets held in the macOS keychain", "`{0}`: macOS 키체인에 든 비밀을 읽습니다"),
    ("`security delete-keychain` removes the keychain `{}`", "`security delete-keychain`: 키체인을 지웁니다: `{0}`"),
    ("`security delete-keychain` removes a keychain known only at run time",
     "`security delete-keychain`: 실행해야만 알 수 있는 키체인을 지웁니다"),
    ("`{}` makes a new file system on a disk, erasing what it held",
     "`{0}`: 디스크에 새 파일 시스템을 만들어 있던 내용을 지웁니다"),
    ("`{}` deletes a volume with all it holds", "`{0}`: 볼륨을 그 안의 내용과 함께 지웁니다"),
    ("`{}` destroys what a device or volume holds, whatever its other options say",
     "`{0}`: 장치나 볼륨에 든 내용을 없앱니다. 다른 옵션이 무엇이든 같습니다"),
    ("`{}` destroys what a device holds: `--dry-run` is an option of every nvme command only since nvme-cli 3",
     "`{0}`: 장치에 든 내용을 없앱니다. `--dry-run` 이 모든 nvme 명령의 옵션인 것은 nvme-cli 3 부터입니다"),
    ("`{}` changes a disk or volume in a way that can lose what it holds",
     "`{0}`: 디스크나 볼륨을 바꿉니다. 그 안의 내용을 잃을 수 있습니다"),
    ("`{}` removes or replaces a key the volume may not open without",
     "`{0}`: 볼륨을 여는 데 필요할 수 있는 열쇠를 없애거나 바꿉니다"),
    ("`{}` is run with a command known only at run time: one of its commands erases a device",
     "`{0}`: 실행해야만 알 수 있는 명령으로 돕니다. 그 명령 가운데 장치를 지우는 것이 있습니다"),
    ("`{}` writes the partition table it is given on its input",
     "`{0}`: 입력으로 받은 파티션 표를 디스크에 씁니다"),
    ("`{}` makes a new array of these devices", "`{0}`: 이 장치들로 새 배열을 만듭니다"),
    ("`{}` overwrites the free space of the whole volume", "`{0}`: 볼륨 전체의 빈 공간을 덮어씁니다"),
    ("`{}` runs commands that are not seen here: one of its commands erases a whole disk",
     "`{0}`: 여기서 볼 수 없는 명령을 실행합니다. 그 명령 가운데 디스크를 통째로 지우는 것이 있습니다"),
    ("`{}` deletes backups or snapshots, or turns them off", "`{0}`: 백업이나 스냅숏을 지우거나, 백업을 끕니다"),
    ("`crontab -r` removes all of a user's scheduled jobs", "`crontab -r`: 예약 작업을 모두 지웁니다"),
    ("`crontab -e` changes a user's scheduled jobs", "`crontab -e`: 예약 작업을 바꿉니다"),
    ("`crontab` replaces all of a user's scheduled jobs", "`crontab`: 예약 작업 전체를 새 내용으로 바꿉니다"),
    # phones and other devices
    ("`fastboot {}` wipes data on the device", "`fastboot {0}`: 기기의 데이터를 지웁니다"),
    ("`fastboot {}` overwrites a partition on the device", "`fastboot {0}`: 기기의 파티션을 덮어씁니다"),
    ("`adb uninstall` removes an app and its data from the device", "`adb uninstall`: 기기에서 앱과 그 데이터를 지웁니다"),
    ("`adb shell` clears or removes an app's data on the device", "`adb shell`: 기기에서 앱 데이터를 지우거나 앱을 지웁니다"),
    ("`adb shell` deletes or wipes data on the device", "`adb shell`: 기기의 데이터를 지웁니다"),
    # an org's own rules: the note stays as the org wrote it
    ("team rule {}: {} (a value is known only at run time)", "조직 규칙 {0}: {1} (실행해야만 값을 알 수 있습니다)"),
    ("team rule {} on `{}` (a value is known only at run time)", "조직 규칙 {0}: `{1}` (실행해야만 값을 알 수 있습니다)"),
    ("team rule {} on `{}`", "조직 규칙 {0}: `{1}`"),
    ("team rule {}: {}", "조직 규칙 {0}: {1}"),
)
_PATTERNS = tuple((re.compile("(.+?)".join(map(re.escape, en.split("{}"))) + "$", re.S), ko) for en, ko in _TABLE)

SEARCH_NOTE = "Boxdawn 차단기는 .env 같은 비밀 파일을 폴더 검색에서 뺍니다. 빠진 파일이 있을 수 있습니다. 파일 하나를 검색하려면 그 경로를 주세요."
GREP_NOTE = "Boxdawn 차단기가 비밀 파일을 빼려고 이 grep 에 --exclude 를 붙였습니다. 빠진 파일이 있을 수 있습니다."
FAILED = "Boxdawn 차단기가 고장 나서 ({}) 막습니다"
NO_ROOM = "Boxdawn 차단기: 디스크에 남은 자리가 적어서, 지금부터 명령은 프로젝트 사본 없이 실행됩니다. 그 명령이 지우거나 바꾼 파일은 되살릴 수 없습니다. 자리가 생기면 사본을 다시 뜹니다."


# Beside a reason, which command of the line it is about (`Verdict.places`).
PLACE = "(`{}` 에서)"
PLACE_LINE = "({}번째 줄 `{}`)"


def translate(reason: str) -> str:
    for pattern, korean in _PATTERNS:
        m = pattern.match(reason)
        if m:
            return korean.format(*m.groups())
    return reason
