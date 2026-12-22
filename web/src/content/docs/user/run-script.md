---
title: Check an install script
description: Use zorva-cli run-script to check an install script from the internet before it starts on your Linux computer.
sidebar:
  order: 4
---

Some programs tell you to install them with a command such as
`curl https://example.com/install.sh | sh`. That command starts a script that
nobody checked. Use `zorva-cli run-script` as an alternative on Linux:

```bash
zorva-cli run-script https://example.com/install.sh
```

The command downloads the script one time. It checks the script and then starts
the same bytes that it checked. Do not put `sudo` before the command. If the
script needs administrator permission, it asks for it.

## What the command does

1. It downloads the script. The address must start with `https://`. The largest
   script is 5 MiB.
2. It compares the SHA-256 hash of the script with the hash lists on your
   computer. The lists come from local files and from your organization.
3. If your organization permits it, the command sends an unknown script to the
   analysis of your organization and waits for a verdict. The analysis starts
   the script in an isolated virtual machine.
4. If there is no verdict, the command shows what the local rules found, for
   example a line that downloads a file and starts it.
5. It asks you before it starts the script.

This is an example of the output:

```text
Downloaded install.sh (12.4 KiB) sha256 3b7a…
The script is on no list. Your organization analyses it now. Waiting for a verdict (up to 5 minutes)…
Verdict: clean. In the analysis, the script downloaded 1 file:
  https://example.com/releases/tool-2.4.1.tar.gz  sha256 c01d…
Start the script now with sh? [y/N]
```

You can use the command on a computer that is not enrolled, and also without a
Zorva server. The command then uses the local lists and the local rules. The
Zorva agent (`zorvad`) reads the lists. If the agent does not run, the command
tells you this, reads no list and asks you.

## Results

| Result | What happens |
|---|---|
| The script is on an allow list, or the verdict is `clean`. | The command asks you, and then starts the script. |
| The script is on a deny list, or the verdict is `malicious`. | The script does not start. You cannot change this. Ask your administrator. |
| The verdict is `suspicious`. | The command asks you. If your organization blocks unknown scripts, the script does not start. |
| There is no verdict. | Your organization decides: the script starts, the command asks you, or the script does not start. Without a policy, the command asks you. |

:::caution
A check can miss a problem. Start a script only if you trust its source, also
when the verdict is `clean`.
:::

## Options

| Option | Effect |
|---|---|
| `--shell bash` | Starts the script with this interpreter. Without the option, the first line of the script decides. If it has no such line, the command uses `sh`. An allow list entry or the verdict `clean` applies only to the interpreter that the script selects. With a different one, the script has no verdict. |
| `--yes` | Does not ask you when the script is on an allow list or has the verdict `clean`. |
| `-- <arguments>` | Gives the arguments after `--` to the script. |

The exit code is the exit code of the script. It is 126 if the script did not
start, and 1 if the download failed. A script can also give these numbers
itself.

If you use the command without a terminal, for example in a scheduled task,
nobody can answer the question. The script then starts only with `--yes` and a
good result, or if your organization permits unknown scripts.

## What your organization gets

`zorva-cli status` shows `scripts of run-script` in the **Deep scan** line if
your organization gets the scripts that you check. Your organization then gets
the script, its hash and its address. The address has no user name, password or
query. Zorva records each upload in the local event log before it sends the
script. If the line does not show `scripts of run-script`, the script stays on
your computer.

Your administrator can also turn on public hash sources. Then the hash of the
script goes to MalwareBazaar before an upload. If MalwareBazaar knows the script
as malware, the verdict is `malicious` without an analysis. The script, its
address and the name of your device do not go there.

Your administrator can also get an opinion from AI. Then a part of the analysis
report goes to an outside service. The script itself does not go there. The part
has, for example, the programs that started and the servers that they contacted.
Refer to [Get an opinion from AI](/zorva/admin/deep-scan-analyzer/#get-an-opinion-from-ai).
