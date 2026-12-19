# Security policy

## Supported versions

Brama Firewall is a beta. Only the latest release gets security fixes.

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| older | no |

## Reporting a vulnerability

Please report vulnerabilities **privately**, not in public issues: open the
repository's **Security** tab and choose **Report a vulnerability** (GitHub
private vulnerability reporting). Only the maintainer sees the report.

Include what you can: the Brama version (`apt policy brama-firewall`), the
Ubuntu version, `firewall-cmd --version`, steps to reproduce, and what an
attacker gains.

What to expect:

- an answer within 7 days that the report was read;
- an assessment and a plan within 14 days;
- a fixed release in the PPA as soon as the fix is ready, with credit in
  the release notes unless you prefer otherwise;
- public disclosure after the fix is released, agreed with you.

Brama is maintained by one person in their free time; these are aims, not
guarantees.

## What counts

Brama Firewall is a front end. The firewall itself is firewalld, and what is
allowed is decided by polkit. The following are vulnerabilities in Brama:

- Brama shows a port, a program or a network as not reachable from outside
  when it is reachable (a wrong «visible from the network» verdict that hides
  exposure). Report this privately if it can be exploited; otherwise use the
  «Wrong verdict» issue form.
- Brama changes a firewall rule, a zone or a setting without the user
  pressing a button for it.
- Brama shows a polkit password dialog without a user action.
- Brama makes a temporary rule permanent, or leaves a rule open after its
  time ran out, without telling the user.
- Any way to make Brama run code or change the system with more privileges
  than the logged-in user has.

Bugs in firewalld, NetworkManager or polkit themselves belong to those
projects.

## Threat model in short

- **No root.** Brama and its background agent run as the logged-in user.
  There is no setuid helper and no privileged service of Brama's own.
- **polkit decides.** Every change goes through the D-Bus APIs of firewalld
  and NetworkManager, and polkit checks it with the system's policy. Ubuntu's
  default asks for the administrator password; Brama never weakens that.
- **Brama never installs polkit rules** and does not ask the user to install
  any. Unlocking keeps the authorization only for the time polkit allows.
- **No password dialog without a user action.** Reading state uses only calls
  that the policy allows without a password, or that are checked first
  without interaction; a password dialog appears only after a button press.
- **Read-only system data.** Listening sockets come from the kernel
  (`sock_diag`), processes from `/proc`, refused packets from the journal
  (readable by members of `adm`). Nothing of it leaves the computer.
