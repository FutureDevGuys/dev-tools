---
authority: canonical
owner: dev-auth
---

# ADR 0145: A new administrator grant is approved in the requester's terminal unless the caller chooses the session agent

status: proposed
verification: hermetic source tests pass; native acceptance pending

## Context

A new administrator grant needs fresh PolicyKit approval (ADR 0115). The coordinator has always called `CheckAuthorization` with `AllowUserInteraction`, and the client starts a request-owned `pkttyagent` for its own process when its standard input is its foreground controlling terminal (ADR 0119). With that agent registered, the approval prompt appears in the requesting terminal, even when a desktop agent runs.

A requester without a terminal has no such agent. PolicyKit then falls back to the agent of the account's desktop session, so a script, a cron job or a `systemd-run --user --pipe` process that asks for a grant makes a dialog appear on the owner's screen. On a host with no desktop agent the same request has nobody to answer it and waits until the approval times out. The owner asked that Dev Auth work in terminals and in scripts without a setup that depends on a desktop agent: "can we make it so dev auth also works in terminals too (OS-agnostic) so we aren't limited to a bespoke setup for linux that needs popous and fails in scripts?" This record is the Linux part, which the owner chose to do first. The cross-platform approval design is a separate, later record and is not decided here.

## Decision

### The default is the request's own terminal agent

For `privilege grant request` and `privilege grant run` (also `privilege run`), the coordinator asks PolicyKit to use an agent only when one of these holds:

- the requesting process started its own terminal agent, which it does exactly when it has a usable foreground controlling terminal, as before; or
- the caller chose the session agent explicitly.

Otherwise the coordinator calls `CheckAuthorization` without `AllowUserInteraction`. PolicyKit then contacts no agent, and it answers a request that needs authentication with `is_authorized` false and `is_challenge` true. The coordinator ends the request with the retryable result `approval_required`, exit 3, `changed` false. Nothing prompted, and nothing was granted or started.

The same classification applies whenever PolicyKit answers an unauthorized challenge, with interaction or without. PolicyKit documents `is_challenge` as true when authentication could authorize the action but `AllowUserInteraction` was not passed or no suitable agent was available, so a challenge means that nothing could ask, never that someone refused. A `session` request on a host with no desktop agent, or over SSH without a terminal, therefore ends at once with `approval_required` too, and does not wait for the approval to time out. A refusal, a dismissal or a failed authentication is not a challenge and stays `approval_denied` (exit 4). An answer whose details carry `polkit.dismissed` is a denial whatever its challenge flag says.

A usable foreground controlling terminal means that `/dev/tty` opens, its foreground process group is the requester's own, and at least one of the requester's own standard input, output or error is that terminal device. Standard input alone does not decide: a script whose input is a pipe or a file (`curl ... | sh`, a `while read` loop, `cmd < file`) keeps terminal approval because its output or error is the terminal. The stream condition exists because `pkttyagent` reads and writes `/dev/tty`: a child of a full-screen program, with all three streams piped, shares the terminal's foreground group without owning the terminal, and a password prompt there would race that program for keystrokes, so the password could reach the program's input and the program's raw mode could be disturbed. Such a child gets `approval_required`. The requester's controlling terminal is read from `/proc/self/stat` and compared with each stream's device number. A process with no controlling terminal, a terminal it cannot open, or a terminal in the background has none, and gets `approval_required` instead of the former `native_unavailable` for a background terminal. The workload launch keeps its client-side rule, which starts from terminal input, and still fails as before for a background terminal (see below).

The guidance follows the cause. For a request with no terminal, the stable `approval_required` message is printed after `dev-auth: `:

> a new administrator grant requires approval from a terminal; approve from a terminal, or, if your grant policy allows the command scope, run the script under `dev-auth privilege run --duration D -- INTERPRETER SCRIPT` started from a terminal, or pass --approval-agent session to allow the desktop approval agent

`privilege run` needs the `command` scope in the account's grant policy, so the advice is conditional. A request that chose `session` and still got `approval_required` found no agent that could answer, and is told that, without advice to choose `session`. `--non-interactive` returns before anything connects and says what it does: it never asks for approval, and the way forward is to rerun without it from a terminal. The JSON result is the same `approval_required` in all three cases.

### The opt-in is `--approval-agent terminal|session`

`--approval-agent AGENT` takes `terminal`, the default, or `session`. `session` restores the former behavior for a request without a terminal: the coordinator allows PolicyKit to use the session or desktop agent it finds for the caller. With a terminal the request-owned agent is registered for the process and is preferred as before, so `session` changes nothing there. The option exists on `privilege grant request`, `privilege grant run` and `privilege run`, and on no other command. `--non-interactive` wins over it.

The grammar of these commands already uses a named option with a closed set of values for every choice between mechanisms (`--authority administrator|exact-plan|typed`, `--format human|json`, `--scope user|workload`). A value option keeps `terminal` as a named default that help and completions list, and leaves room for another agent or a platform's own approval surface in the later cross-platform record without another flag. A single `--allow-session-approval` flag would name only the exception and could not take a second one. The shell completions and help are generated from the same definition, so they list both values.

### The coordinator decides, from what the request offers

A client states what it offers in an `approval` object beside the request in the control frame: `agent` (`terminal` or `session`) and `terminal_agent`, true when this process started a terminal agent for the request. A default offer, `terminal` without an agent, is omitted from the wire. The client knows the second field only after it has authenticated the coordinator and started the agent, so the transport holds both frames and sends the one that matches. The coordinator alone turns the offer into the PolicyKit flag: interaction is allowed when `terminal_agent` is true or `agent` is `session`. The frame is decoded strictly, an absent field means the narrow value, and only `request` and `run` may carry a non-default offer. A frame for any other operation, including a workload launch, that carries one is an `invalid_request`.

### Authority is unchanged

The approval offer chooses a user interface and never an authority, and the checks that make a grant require fresh approval did not move:

- `issue` and `run` continue only after `approve` returns success, and `approve` succeeds only when PolicyKit answers `is_authorized` true for the `auth_admin` action, with the caller still present. The action, its details and the subject are built by the coordinator from its own observation of the caller, never from the offer.
- Asking for less interaction can only turn an approval that would have needed an agent into `approval_required`. No input turns an unauthorized answer into a success: the outcome function has no path from `is_authorized` false to success, whatever the offer and the challenge.
- A client that falsely claims a terminal agent obtains `AllowUserInteraction`, which `--approval-agent session` gives every caller already. PolicyKit still asks an administrator to authenticate. A client that omits the offer, as an older client does, or sends a default one, gets no interaction.
- A rule in PolicyKit's own configuration that authorizes the action without authentication still does, as before. That is the administrator's decision in PolicyKit, not the client's.
- The policy checks, the pending-approval limit, the post-approval admission checks and the grant lifetime are untouched.

### Entry points

Changed:

- `dev-auth privilege grant request` (a new `user` or `workload` grant);
- `dev-auth privilege grant run` and `dev-auth privilege run` (a new `command` grant).

Not changed:

- `dev-auth workload launch` with `--privilege-scope` and `--privilege-duration`, desktop entries and transparent launchers. They start from the desktop by design, send `LaunchRequest`, which carries no offer and always allows PolicyKit to use an agent, and keep their client-side agent selection, including the failure of a background terminal;
- `dev-auth privilege grant delegate` and `privilege delegate`, which ask for no approval and narrow an existing grant, `exec`, `inspect`, `status`, `revoke` and `leave`;
- the maintenance family, including `privilege request`, which authorizes through `pkexec --authorize polkit`, and `setup apply --authorize polkit`;
- the credential flows and every workload admission.

### Compatibility

The coordinator's greeting changes from `DVPRIV1` to `DVPRIV2`, so each side refuses the other explicitly before any request or agent exists. The reason is that the released 0.5.6 coordinator decodes a frame strictly, always allows PolicyKit interaction, and would treat a new client's frame without an offer exactly like an old one: a terminal-less request would then show the desktop dialog this record removes, and a request with a terminal agent would fail to decode.

- A new client that reads `DVPRIV1`, or any other `DVPRIV` greeting but its own, ends with `incompatible_service`, exit 3, `changed` false, and the message "the administrator service and this dev-auth executable are different releases; rerun product setup, or restart dev-auth-grants.service, so that both match". It sends nothing and starts no terminal agent.
- A 0.5.6 client that reads `DVPRIV2` cannot name the cause. It refuses the greeting as a framing failure, `protocol_violation`, exit 4, and sends nothing. The remedy is the same.

The greeting covers every request on the control socket, so workload launches and launch activation are refused across a skew as well. That is deliberate: a mixed pair has no verified behavior, and fail-closed here costs a rerun of setup or a restart of the coordinator, which happens when the executable is replaced outside setup (ADR 0144) or when a development build talks to an installed coordinator. A signed setup upgrade replaces the executable and restarts the coordinator, which ends the skew. The sudo plugin's own greeting, `DVSUDO1`, is separate and does not change. Managed sudo through the plugin relay (`dev-auth grant-sudo-relay`, which the sudo plugin runs) is a client of the same control socket and is refused across a skew as well. That happens only when the executable is replaced outside setup, because setup replaces the coordinator, the executable and the plugin together.

### Scripts

A script that needs administrator authority starts from a terminal under one approval: `dev-auth privilege run --duration D -- INTERPRETER SCRIPT`. `privilege run` requires the `command` scope in the account's policy and a native program, so the script is named through its interpreter. A script that runs without a terminal and must still obtain a grant opts in with `--approval-agent session` and accepts a desktop prompt, or is started from a terminal.

## Verification

The hermetic tests take their expected values from this record and need no root, PolicyKit, D-Bus or desktop:

- the table of offers: `terminal` without an agent and the absent offer allow no interaction; a terminal agent, `session`, or both allow it; a workload launch always allows it;
- the PolicyKit flag value 0 without interaction and 1 with it, and the outcome for each answer: a challenge is `approval_required`, a non-challenge refusal is `approval_denied`, and no unauthorized answer succeeds for any combination of the challenge and the caller's presence;
- the frames the client builds for each choice, decoded and judged by the coordinator's own functions through to the PolicyKit flag value, a default offer's absence from the wire, a launch frame that does not depend on the agent, and the refusal of an offer on every other operation. The final call to PolicyKit, `approve`, has no seam without the system bus, and `dispatch` needs a root-bound coordinator, so the test stops at the flag value that `approve` passes unchanged;
- the greeting: `DVPRIV2` is accepted, `DVPRIV1` and other `DVPRIV` greetings are `incompatible_service`, anything else is `protocol_violation`;
- in real pseudo-terminal sessions: a process whose standard input is a pipe but whose output is its foreground controlling terminal has a usable terminal; a foreground process with all three streams piped, a background group and a session with no controlling terminal have none; and a launch keeps its rule for each of these;
- `polkit.dismissed` is a denial whatever the challenge flag, and the controlling terminal number is read from `/proc` statistics with a command name that contains parentheses;
- the `approval_required` result: `error_kind`, exit 3, `changed` false, the conditional `command` scope guidance, the `session` message that does not advise `session`, and the `--non-interactive` message that does not advise an agent; and the `incompatible_service` result;
- the option on `request`, `run` and `privilege run` only, its default and values in help, its refusal on `delegate` and for unknown values, its presence in generated completions and `--non-interactive` for each value.

Native acceptance remains pending: a real request from a terminal prompts there with a desktop agent running; a request from `systemd-run --user --pipe` ends with `approval_required` and shows no dialog; the same request with `--approval-agent session` shows the desktop dialog; and a workload launch from the desktop still prompts. The hermetic tests do not call PolicyKit, so they do not show how a given PolicyKit version answers a call without `AllowUserInteraction`. This record relies on its documented behavior, and the native check is what establishes it.
