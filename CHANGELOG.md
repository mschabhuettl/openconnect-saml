# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.35.1] – 2027-01-02

A security fix for Windows. If you use Windows and give a `.cmd` or `.bat`
file to `--csd-wrapper` or `--auth-script`, update and read "Security" and
"Fixed": a wrapper may have to be changed. If you use Windows and give
another file to one of these options, read "Fixed". For everybody else
nothing changes.

### Security

- **On Windows a gateway could run commands of its own on your computer
  if a `.cmd` or `.bat` file was given with `--csd-wrapper`** and the
  gateway asked for a host scan. Windows hands such a file to `cmd.exe`,
  and `cmd.exe` read the ticket, the group and the address as a part of
  its own command line. A value with
  certain signs in it ended there, and what followed ran as a command,
  with the rights of this program. To start openconnect on Windows it
  must run as administrator, so for a connection these are the rights of
  an administrator. Only a gateway you log in at, someone who can answer
  in its place, or whoever wrote an AnyConnect profile file you use could
  do this.
  All versions from 0.33.0 to 0.35.0 are affected, on Windows only. A
  wrapper that is a program (`.exe`) is not affected, nor is anyone who
  does not use `--csd-wrapper`. It was shown on Windows with 0.34.2 and
  stand-in scripts: a command of the test ran with a hostile ticket,
  group and address, and with a hostile token and host name if the script
  wrote them into a line of its own.
  The program now starts `cmd.exe` itself, with a line that it writes
  for it. Before that it checks each value: only the letters `A` to `Z`,
  large and small, digits, spaces and `. _ : / + = - [ ]` are let
  through. With any other sign the file is not started, and the login
  ends with a message that says which value it was. The login also ends if the
  path of the file has one of `% & ^ ! " < > |` or a control character in
  it, or if the line is longer than the 8191 characters that `cmd.exe`
  takes. Names that Windows also takes for a batch file, such as `.cmd`,
  `x.cmd.` or `x.cmd\.`, are treated in the same way.
  What to do: update. Until then, give no `.cmd` or `.bat` file to
  `--csd-wrapper` on Windows. What the file itself does with
  `%CSD_TOKEN%` and the other variables is up to its author: see "Host
  scan scripts on Windows" in `docs/authentication.md`.
- **On Windows the same was possible with a `.cmd` or `.bat` file given
  with `--auth-script`**, or as `auth_script` in a profile, in a login
  with `--headless`. The address of the login comes from the gateway, and
  `cmd.exe` ended the line at the first `&` in it. What followed ran as a
  command. Ordinary addresses have an `&` as well, so the file often got
  only a part of the address.
  All versions from 0.23.0 to 0.35.0 are affected, on Windows only. This
  was reproduced with a stand-in for `cmd.exe` on Linux, not on Windows.
  Such a file is now refused. The log says so, and the login goes on as
  after any other failure of the script.
  What to do: update, and use a program (`.exe`) instead. Until then,
  give no `.cmd` or `.bat` file to `--auth-script` on Windows, and take
  it out of your profiles.

### Fixed

- On Windows a PowerShell script given with `--csd-wrapper` for the host
  scan could not be started ("[WinError 193] %1 is not a valid Win32
  application",
  [#149](https://github.com/mschabhuettl/openconnect-saml/issues/149)).
  A `.ps1` file now runs through PowerShell, under the execution policy
  of the machine, with the same arguments and variables as a program
  gets.
- On Windows a `.cmd` or `.bat` file given with `--csd-wrapper` now
  receives its values as `"T"` where it received `\"T\"` before. A
  wrapper that worked around the backslashes must be changed.
- On Windows `--csd-wrapper` is no longer passed on to openconnect, whose
  Windows build does not know the option and ended with its usage text
  after the login.
- On Windows the program given with `--auth-script` now also gets the
  variable `SYSTEMROOT`, without which many programs do not start there.

### Not verified

- The start of host scan scripts was tried before the release on one
  Windows machine with Windows PowerShell 5.1, with small scripts that
  write down what they receive. The values were given to the program
  directly: no gateway and no login was part of it. Ordinary values
  arrived unchanged in a `.ps1`, a `.cmd` and a `.bat` file. Every
  hostile value was refused before a batch file was started. A `.ps1`
  file got the hostile values unchanged, each as one argument or
  variable. With the new code no command of the test ran. The tests of
  the project that only run on Windows passed.
- Two small changes came after that: a path such as `x.cmd\.` now counts
  as a batch file, and a line of more than 8191 characters is refused. On
  Windows only the tests of the project cover them, and these start no
  file for it.
- A file whose name really ends in a dot or a space, given with a path
  that starts with `\\?\`, could not be started on Windows, neither with
  0.34.2 nor with the new code. So nothing was shown for such a file.
- Not tried on Windows: `--auth-script`, with a batch file or with a
  program, and the start of openconnect after a login with
  `--csd-wrapper`. That openconnect for Windows does not have this option
  is known from its source only.
- Not tried at all: a real gateway that asks for a host scan, Cisco's own
  scan program, and PowerShell 7. No person has tried this version on a
  Windows machine.
- Limits: the values given to a `.ps1` file or to a program are not
  checked. If it hands them on to `cmd.exe` or has them run as commands,
  a gateway can still run commands of its own.

## [0.35.0] – 2027-01-02

A security fix for the kill switch on macOS, one for the start of
openconnect on Windows, and a change for everybody who uses a kill
switch: there is no connection any more if it cannot be set up. If you
use one, read "Security" and "Changed" before you update. If you use
Windows, update, and read the second point of "Security". If neither is
the case, logins and connections work as before. Three things can
differ: what `doctor` and `status` say about the kill switch where `sudo`
wants a password, the exit code of `doctor` there (see "Fixed"), and a
config file that cannot be read: it now stops a login, and commands that
save settings, if it mentions `kill_switch` or if you have no right to
read it.

### Security

- **On macOS the kill switch said that it was on, but blocked nothing.**
  `killswitch enable`, `--kill-switch` and `[kill_switch]` loaded the
  rules into an anchor of pf, but the main rule set never referred to
  this anchor, so pf did not use it. All traffic could still leave the
  Mac outside the VPN while the program said "enabled" and "ACTIVE". All
  versions from 0.9.0 to 0.34.2 are affected, on macOS only. Linux is not
  affected.
  The kill switch now adds the reference to the main rule set that is
  loaded, and `disable` takes it out again. `/etc/pf.conf` is not changed.
  `enable` fails if pf does not use the rules afterwards, and
  `killswitch status`, `doctor` and `openconnect-saml status` say "ACTIVE"
  only if pf is on, refers to the rules and has one that blocks.
  `disable` also left pf switched on. It now switches it off again if it
  was off before, and says so if that is not known.
  While it is on, only traffic to the VPN server, to the allowed DNS servers,
  to private networks with `allow_lan`, through `utun0` to `utun15` and
  inside the Mac itself goes on, also over connections that are there
  already. Everything else is blocked, and other connections that are there
  already are cut at once, with one exception: a connection that another rule
  of pf lets through, and that pf keeps a state for, goes on until it ends:
  one that was there before, or a new one from outside. pf looks at its
  states before the rules. Close programs with such connections before the
  kill switch is switched on. No rule of the kill switch lets IPv6 traffic
  outside the VPN through, so `enable` fails for a server without an IPv4
  address. If the kill switch cannot be removed, the message says how to open
  the network.
  What to do: update. Until then, do not rely on the kill switch on macOS.
  If you used it, run `openconnect-saml killswitch disable` once after the
  update; pf stays on then. If nothing else on your Mac uses pf,
  `sudo pfctl -d` switches it off.
  From this version on the kill switch really blocks on macOS. With
  `enabled = true` in `[kill_switch]` or in the section of the profile,
  or with `--kill-switch --detach`, it stays on when the VPN ends, also
  after `disconnect`: only the traffic listed above goes on then, and a
  new login can fail because DNS or the login page is blocked.
  `openconnect-saml killswitch disable` opens the network again.
  "Traffic to the VPN server" means one port: 443, or that of
  `--ks-port`. A port in the address of the server is not used for this.
  "Not verified" below says on which machine this was seen and what was
  not tried.

- **On Windows a gateway could put its own commands on the command line
  that starts openconnect.** On Windows openconnect is started through
  PowerShell, with administrator rights, which the program needs there.
  Two values on that line can come from the gateway and were passed on
  as they were: the hash of its certificate from its final answer, and
  the address, when the gateway redirects to another one. A hash with a
  quote in it could end the argument there and add commands, and so
  could the user group from an AnyConnect profile file, which is part of
  the address. An address from a redirect with a quote in it could add
  words of its own to the line, also such with the form of an option for
  openconnect. This was found by reading
  the code and then shown on Windows with 0.34.2 and a stand-in for
  openconnect: a command of the test ran, and an added `--script` option
  reached the stand-in. Only a gateway you log in at, someone who can
  answer for it, or whoever wrote a profile file you use could do this.
  All earlier versions are affected, on Windows only. The answer is now
  refused, on every system, unless the hash has the form of one: letters
  from A to Z, digits and `+ / = : -`, at most 200 signs. In the
  address, all signs other than letters from A to Z, digits and
  `: / ? # [ ] @ & + = % . _ ~ -` are written as `%XX` on Windows before
  it goes on that line. A group `My Group` is `My%20Group` there. What to
  do: update. "Not verified" below says what was not tried.

### Changed

- **No connection without the kill switch that was asked for.** With
  `--kill-switch`, or `enabled = true` in `[kill_switch]`, the program
  connected without a kill switch when it could not be set up, and only
  wrote an error to the log. It now does not connect: it ends with the new
  exit code 29 and says why, and in which state the rules are. This also
  holds for `--detach`, `--reconnect`, systemd units and systems that
  have no kill switch, such as Windows. If your connection ends with this
  message, correct the reason it gives. If `ip6tables` or IPv6 is missing,
  use `--ks-no-ipv6` or set `ipv6 = false` in `[kill_switch]`. To connect
  without a kill switch, leave the option or the setting out. If a systemd
  unit uses the kill switch, run the same `service install` command again,
  then `service stop` and `service start`: otherwise systemd starts it
  again every 30 seconds after this error, and each start logs in again.
  This writes the unit anew, without anything you added by hand. If you
  added `--kill-switch`, set `enabled = true` in `[kill_switch]` first,
  not in the section of a profile, and copy other `--ks-` options too
  (`--ks-allow-dns` is `dns_servers`, `--ks-allow-lan` is
  `allow_lan = true`, `--ks-no-ipv6` is `ipv6 = false`).
  For a unit of the whole system this must be in the config file of root
  (mostly `/root/.config/openconnect-saml/config.toml`), not in your own.
  The setting then counts for every connection with that file, except
  for a profile with its own section. `--socks` and `--forward` do not
  work with it.
  `--ks-port` and `--ks-sudo` have no setting: with these, do not install
  the unit again. Add the line `RestartPreventExitStatus=29` under
  `[Service]` by hand, and also the line `RestartPreventExitStatus=27` if
  it is not there (units from before 0.29.2), then run
  `systemctl daemon-reload` (with `--user` for a unit of your account).
  On a machine without `ip6tables`, set `ipv6 = false` in `[kill_switch]`
  of that file (or install `ip6tables`) before you start the unit again.
  An older version may have left rules for IPv4 there: if you no longer
  want a kill switch, run `openconnect-saml killswitch disable`
  once.
  `doctor` shows such units; run it with `sudo` for a unit of the whole
  system.
- **All settings of the kill switch come from one section.** With a
  `[profiles.NAME.kill_switch]` section, `dns_servers`, `allow_lan` and
  `ipv6` were still taken from `[kill_switch]`, and those of the profile
  were ignored. Now the section of the profile counts alone, as it did for
  `enabled`. If you relied on the other settings of `[kill_switch]` there,
  copy them to the section of the profile. This matters most for
  `ipv6 = false`: without it the profile asks for rules for IPv6, and on a
  machine without `ip6tables` or IPv6 the connection ends with exit code 29.

### Fixed

- A certificate hash in the gateway's answer that was made of digits
  only was read as a number, so a leading zero was lost and openconnect
  refused the gateway. It is now taken as it stands.
- `openconnect-saml killswitch disable` said "Kill-switch disabled" when
  it could not ask `iptables` whether the kill switch was on, for
  example because `sudo` wanted a password it could not get. The rules
  stayed. It now ends with the error and exit code 1.
- `killswitch disable` also said "Kill-switch disabled" when removing the
  rules failed. It now checks that they are gone, and ends with the
  reason and exit code 1 if they are not. A rule that was put in twice is
  removed as well.
- An error about a value from a library during the login that the
  program does not know ended in two tracebacks, the second one about
  the program itself ("not enough values to unpack"). It now ends in
  its own traceback only.
- A path given for AnyConnect profiles that is neither a file nor a
  folder ended with the name of the path as the exit value. It now ends
  with exit code 17, and the message names the file.
- `killswitch status` said "inactive" when it could not ask `iptables`,
  for example because `sudo` wanted a password it could not get. It now
  says "unknown" with the reason, and ends with the new exit code 28.
  `doctor` showed the same as "inactive" and now shows a warning with the
  reason, so it ends with exit code 2 where it ended with 0 before. In
  `openconnect-saml status` the kill switch is "unknown" then, and
  `kill_switch` is `null` with `--json`. `doctor` also said "iptables not
  installed" when only its folder was not on the `PATH`.
  This also holds if you never used the kill switch: where `sudo` wants a
  password, `doctor` now ends with exit code 2 (1 if a check failed), on
  macOS as well. To ask only about the kill switch, run
  `openconnect-saml killswitch status`, which asks for the password. With
  `sudo`, `doctor` can find out, but it then mostly checks the config
  file, keyring and sessions of root. Adapt a script that relies on exit
  code 0 or on `kill_switch` being `false`.
- `killswitch status`, `doctor` and `openconnect-saml status` said that
  the kill switch was active as soon as its chain was there, also when
  nothing was blocked because another program had removed the jump from
  `OUTPUT` or had emptied the chain. They now say "not in use" and that
  the traffic is not blocked. When only the rules for IPv6 were left, or
  only one of two chains was in use, they said "inactive" or "ACTIVE".
  They now say "partly on". In both cases `killswitch status` ends with
  the new exit code 30.
- They also said "ACTIVE" without a limit when there were no rules for
  IPv6, as with `--ks-no-ipv6`. They now say "ACTIVE for IPv4, IPv6 is not
  blocked", and `killswitch enable --ks-no-ipv6` says the same instead of
  "All non-VPN traffic will be blocked". The exit code of
  `killswitch status` stays 0. When the rules for IPv6 could not be asked
  for, the kill switch is "unknown" (exit code 28).
- `status --json` has the new field `kill_switch_state`: `on`, `ipv4` (only
  IPv4 is blocked), `partly`, `unused`, `off` or `unknown`; `kill_switch`
  is `true` for `on` and `ipv4`.
- A config file that could not be read was left out with an error in the
  log, and `--server` connected without the kill switch that the file asked
  for. If such a file mentions `kill_switch` (also in a comment, with
  `enabled = false` or with another spelling such as `kill-switch`), or may
  not be read at all, the program now ends with
  exit code 29 before the login, also with `--authenticate`. (`connect NAME`
  does not find the profile then and ends with exit code 1, as before.) What
  to do: correct the file;
  `openconnect-saml config validate` shows the error.
- Such a file was also replaced by a new one without the kill switch when
  settings were saved, for example by `profiles add`, `setup` or a login, and
  kept with the suffix `.unreadable`. These commands now end with an error
  and leave it as it is. Any other file that cannot be read is still kept
  and replaced as before.
- A config file without the right to read it ended in a traceback. It is now
  treated as a file that cannot be read.
- `config validate` ended in a traceback for a config file that is not UTF-8
  text. It now says so and names the line.
- `--reconnect` did not notice when the kill switch was gone, for example
  because another program had flushed the firewall. It now looks before each
  attempt and sets it up again, also when only the rules for IPv6 are gone.
  If that fails, it ends with exit code 29.
- `--kill-switch --reconnect` removed the kill switch at the end also when
  the profile has it switched on. It now stays, as without `--reconnect`.
- A malformed name of the VPN server, such as `vpn..example.com`, ended in a
  traceback when the kill switch was switched on, and one that was on was
  gone. It now ends with a message. The name is looked up before any rule is
  changed, so the old rules stay in place during that time.
- `doctor`, `openconnect-saml status` and `killswitch status` no longer
  write their questions to the firewall to the log, and ask fewer of them.
- `doctor` and `openconnect-saml status`, also with `--watch`, and the
  window of `gui` no longer ask for the password of `sudo` or `doas` to
  find out about the kill switch. Where one is needed, the kill switch is
  "unknown", and the message of `doctor` says so. `killswitch status`
  asks for the password as before.
- Ctrl-C while the kill switch was refreshed could remove one that was on,
  or leave half of the rules. The rules that were there before are now
  put back first.
- `killswitch enable --ks-sudo` with a tool that is not there ended in a
  traceback. It now ends with a message and exit code 1.
- Switching the kill switch on without `ip6tables` put in the rules for
  IPv4 and then failed, so the traffic stayed blocked after an error.
  Without `sudo` and `doas` it ended in a traceback. It now fails before
  the first rule, and the message names `--ks-no-ipv6`. If a later step
  fails, the rules that were put in are removed again, or the old ones are
  put back if there were some. The message says in which state the rules
  are, also if that fails.
- On macOS (`pf`) `killswitch status` and `killswitch disable` had the
  same faults: "inactive" when `pfctl` could not be asked, and "disabled"
  when the rules stayed. They are corrected in the same way, and `doctor`
  now also shows the kill switch on macOS.
- The kill switch ended with "iptables command not found" when
  `iptables` was installed but its folder (mostly `/usr/sbin`) was not on
  the `PATH`, as for a normal user on Debian. `iptables` and `ip6tables`
  are now also looked for in `/usr/local/sbin`, `/usr/sbin` and `/sbin`.

### Not verified

- The kill switch on macOS was seen to block on a CI runner with macOS
  26.7.3: one kind of machine, and a fresh pf with Apple's own rules,
  once with two more rules loaded by hand. Only `killswitch enable`,
  `status` and `disable` were run there, with a `sudo` that does not ask
  for a password. There, while it was on, the allowed server was reached, another
  address was not, and connections inside the machine went on; after
  `disable` the rules of pf and its state were the same as before. No
  person has tried it on a Mac of their own. Not tried: a Mac with its
  own rules in `/etc/pf.conf`, a VPN that is up, IPv6, a long session
  (DHCP renewal), a new connection from outside that another rule lets
  in, macOS versions before 26, a connection with `--kill-switch` or
  `[kill_switch]`, `doctor` and `openconnect-saml status`, traffic to an
  allowed DNS server or a private network, `killswitch disable` after an
  older version had switched it on, and a `pfctl` that does not know the
  option `-o` (that path was only run against a stand-in).
- The kill switch on Linux was run against real `iptables` and
  `ip6tables` rules (nf_tables backend, 1.8.11) in a network namespace
  of its own, not against iptables-legacy, not with `doas`, and not with
  a `sudo` that asks for a password.
- The code of this version was tried at one real gateway before the
  release, not with the released package: one login on Linux with
  `--headless` and `--authenticate`, with a one-time code, without a
  host scan and without a kill switch, went through as before, and the
  new check took the certificate hash of that gateway. No tunnel was
  set up there, and the browser was not used.
- No connection to a real gateway was made with a kill switch. That a
  connection does not start without the kill switch that was asked for
  was tried with stand-ins for the login and for openconnect. A systemd
  unit that ends with exit code 29 was not run under systemd. The error
  box of the `gui` window for a config file that cannot be read was not
  tried. On Windows only the automated tests were run, and what the next
  point describes.
- The check of the certificate hash and the writing of the address for
  Windows were tried on Windows with PowerShell 5.1 and a stand-in for
  openconnect that writes down what it was started with, in fifteen
  cases, ordinary and hostile. Three hostile hashes were refused before
  the start. In the other twelve the stand-in got the eight words it
  should get and no others, and no command of the test ran. The values
  were given to the program directly, in this test and in the one with
  0.34.2: no login and no redirect of a gateway was part of them.
  Neither was tried with the real openconnect, so what it does with an
  added option was not seen, nor with PowerShell 7 in the place of
  `powershell.exe`, by a person, or at a gateway. On Windows openconnect
  is still started through PowerShell. Options you give yourself after
  `--`, and paths of your own, go on that line as before.
- Limits: the kill switch is set up after the login. A run that ends
  with exit code 29 because the kill switch cannot be set up has
  already logged in. (With a config file that cannot be read it ends
  before the login.) On Linux connections that are there already go on
  until they end, and new ones from outside are answered, as before. On
  macOS a connection that another rule of pf lets through and keeps a
  state for goes on, as said above, and on both
  systems a rule of another program that stands before the rules of the
  kill switch and lets traffic through is not noticed: the kill switch
  is shown as active. As tunnels, macOS lets only `utun0` to `utun15`
  through, and Linux only interfaces whose names start with `tun`,
  `utun` or `ppp`. This includes those of other programs. A tunnel with
  another name, such as `wg0`, is blocked. On both systems "traffic to
  the VPN server" means one port: 443, or that of `--ks-port`. A port in
  the address of the server is not used for this, and there is no
  setting for it in the config file.

## [0.34.2] – 2027-01-01

A security fix for the address of a proxy that holds a login and is not
written correctly, and a correction for `history clear`. Nothing changes
for a login or a connection that worked before. An address given with
`--proxy` that cannot be read now ends the program with exit code 2
before the login. Before, it failed at the first request with exit code
4 or a traceback, and with exit code 4 a command given with `--on-error`
was run; now it is not. If you use a proxy with a user name and a
password, read "Security".

### Security

- **A part of a proxy password could be written to the log, or sent in
  a name lookup.** This needs a proxy with a login, given with `--proxy`
  or in a proxy variable of the environment (`HTTPS_PROXY`,
  `ALL_PROXY`), whose user name or password holds a `/`, `#`, `?` or
  `\` that is not encoded (also the `\` in `DOMAIN\user`). The HTTP
  library then reads the address wrongly. The first request of the
  login failed, and the ERROR line about it, at the default log level,
  could quote the user name and the password up to that sign ("Request
  error: Failed to parse: ... is not a valid host or port"). With a
  proxy variable, `doctor` showed the same text. With some forms, a
  part of the login was taken for the name of the proxy, looked up in
  the DNS and named in the error: the user name, or the part of the
  password between an `@` and such a sign. Digits at the start of the
  password could be shown as the port. With a `socks5://` address and a
  sign that only looks like one of these, such as a full-width slash,
  the whole login stood in a traceback. With `socks://` it could stand
  there as well. With a `[` and a `]` in the password, the part between
  them could stand in a traceback, depending on the version of Python.
  All versions up to 0.34.1 are affected.
  An address given with `--proxy` is now checked before anything is
  sent. One that cannot be read, or that would be read as another host
  than the one meant, ends the program with exit code 2 and a message
  that does not show it. An address that starts with `socks://` (before:
  a traceback) gets that message too. With the exceptions under "Not
  verified", the text of an error about an address that could not be
  read is no longer quoted, in the log, in the output of `doctor` and in
  a traceback.
  What to do: write such a sign in the user name or password of a proxy
  address encoded: `%2F` for `/`, `%23` for `#`, `%3F` for `?`, `%5C`
  for `\`, and also `%40` for `@`, `%5B` for `[`, `%5D` for `]`. If
  your proxy address has no such sign in its user name or password, and
  none that only looks like one, and does not start with `socks://`,
  and the `@` before the host is not written as `%40`, you need to do
  nothing more. Otherwise look at every log, traceback and
  output of `doctor` that you posted or that others can read, for
  "Failed to parse:", "connect to proxy", "netloc", "SOCKS version" and
  "does not appear to be an IPv4". If a part of the password
  is there, also as a host name or a port, change the password and
  delete the post, or remove that part from it and, on GitHub, from its
  edit history as well. If the password holds an `@` and after it a
  `/`, `#`, `?` or `\`, a part of it may have been sent in a name
  lookup: change it in any case. Do so as well if the `@` before the
  host was written as `%40`: then the whole login may have been looked
  up and shown.

### Fixed

- `openconnect-saml history clear` also deletes `history.jsonl.old`, the
  file with older entries that is kept beside the history once it has
  grown beyond 512 KB. Before, that file stayed.

### Not verified

- The code of this version was tried at one real gateway before the
  release, not with the released package: one login with `--headless`,
  without a proxy and without a tunnel, went through as before. No
  proxy was used there.
- The check of `--proxy` and the error texts were only tried in the
  tests and by hand on one Linux machine, with addresses that lead
  nowhere and against a stand-in proxy on the same machine. No real
  proxy with a login was used, and nothing was tried on macOS or
  Windows by a person.
- Limits: only `--proxy` is checked, a proxy variable of the
  environment is not. If such a variable holds a login with a sign that
  is not encoded, the HTTP library still reads it wrongly, and a part
  of the login can still be looked up in the DNS and shown in the
  error: the user name and the digits after it, if the password starts
  with digits before a `/`, `#`, `?` or `\`
  (`http://user:12/rest@proxy`); the part of the password between an
  `@` and such a sign (`b` in `http://user:a@b/c@proxy`); the user name
  up to such a sign in it. A variable that starts with `socks://` ends
  in a traceback or an error line; the address is not shown in it,
  except what follows a line break in it. Write these signs encoded
  there as well, and `socks5://` instead of `socks://`.
- Write the `:` and the `@` that separate user name, password and host
  as they are. An address given with `--proxy` in which that `@` is
  written as `%40` is refused like the others; in a proxy variable the
  whole login can then be taken for the name of the proxy, looked up
  and shown.
- Three made-up forms of `--proxy` are still not recognised, all with a
  password that starts with digits before a `/`: the `@` before the
  host encoded twice (`%2540`), a full-width `＠` in its place, and
  `/..` after the host. The user name is then taken for the name of the
  proxy, looked up and shown. No part of the password is.
- What you give to openconnect after `--`, such as `-- --proxy ...`, is
  not checked. openconnect gets the address of the proxy, login
  included, on its command line, where other users of the machine may
  see it in the process list.

## [0.34.1] – 2027-01-01

A security fix for what the program writes to its log, to the connection
history and in the output of `doctor`. Apart from two small corrections
for `--headless` (see "Fixed"), nothing changes in how a login or a
connection works. If you have ever passed on or kept a log of this
program or the output of `doctor` (an issue, a CI job, the journal of a
unit), or use `--reconnect`, read "Security".

### Security

- **The query of an address could be written to the log and to the
  history file.** When a request of the login failed, the text of the
  error named the address of that request in full, and the program wrote
  that text into ERROR and WARNING lines at the default log level (for
  example "Request error: ... for url: ..." and "The login failed:
  ..."). What a login carries in a query was in those lines: a SAML
  message, the session of the login page, and, with a login form that is
  sent by GET, the password itself. With `--reconnect`, the text of an
  error in a new login also went into the connection history, a file
  that stays: in recent versions only if the password had not been sent
  yet, in old ones (0.28.0 for example) also after that, with the
  password if the form was sent by GET. With `--log-level DEBUG` the
  HTTP library wrote every request with its query. `doctor` showed where
  a gateway sends on, query included. All versions up to 0.34.0 are
  affected, mainly with `--headless`.
  Log lines, new history entries, the output of `doctor` and the
  traceback of an error nobody caught now show an address with its
  scheme, host and path only. "Not verified" names the few cases that
  are not covered.
  What to do: search every log and every output of `doctor` that you
  posted or that others can read for a `?` or a `;` in an address or
  after `GET` or `POST`, and for the line "Failed to parse headers". For
  a unit from `service install`, `journalctl -u 'openconnect-saml@*'`
  shows the log (with `--user` for a user unit). If you find none of
  these, you need to do nothing. If what follows is more than you want
  others to see, delete the post, or remove that part from it and, on
  GitHub, from its edit history as well. If a password was in it, change
  the password. The history file is not rewritten: look at the file that
  `openconnect-saml history path` names, or delete it with
  `openconnect-saml history clear`. If there is a file
  `history.jsonl.old` beside it (older entries, kept once the history
  has grown beyond 512 KB), look at that too and delete it yourself:
  `history clear` leaves it.
- When a server sent a header that the HTTP library could not read, the
  library logged a warning, at the default log level, with the address
  of the request, query included, and the headers that followed, which
  can be a cookie the server sets. With the package `rich` installed (it
  comes with the extra `tui`), a traceback with the local variables of
  every frame was added. That warning is no longer logged, and
  tracebacks in lines from any library are plain now.

### Fixed

- `--headless` did not see that a login had come back to the gateway if
  the gateway wrote its address in another way than the page it came
  back to, with capitals in the host name or with `:443` written out.
- While `--headless` waits for a cookie handed over from your own
  browser, the data of a request to a wrong address of its local port is
  now read (up to 64 KiB) before the connection is closed. Before, the
  connection could end while the sender was still sending, which on
  Windows gave the sender an error where it should get "not found".
  Nothing was taken from such a request before, and nothing is now.

### Not verified

- The code of this version was tried at one real gateway before the
  release, not with the released package: one login with `--headless`
  and `--log-level DEBUG`, without a tunnel. It went through as before,
  and none of the addresses and request lines in its log had a query.
- Everything else was only tried in the tests: the errors of a login
  against a small local server, `doctor`, the Qt window and the warning
  about headers with stand-ins. No failing login at a real identity
  provider was tried.
- Known limits: if an address holds a blank, a double quote or an angle
  bracket that is not encoded, what follows that sign is still shown. An
  address without scheme and host (`/path?query`) is only recognised in
  the lines and errors of the HTTP library, not in other text, such as
  what a login page writes to the browser's console. An error in
  the start of the Qt window itself is printed by Python's
  `multiprocessing`, not by the program. A proxy password with a `/` or
  `#` that is not encoded can appear in an error that names no address.
  An error about an answer of an unexpected kind names the content type
  the server sent.
- `--headless` now compares the address of the gateway in five places by
  host and port. Tests with an address written in another way cover one
  of them.
- The fix for the local port was made after one failure of one test on
  Windows. Its cause is concluded from the error and the code; the
  failure was not produced again on Windows, before or after.
- Nothing of this version was tried on macOS or Windows by a person.

## [0.34.0] – 2026-12-31

Fixes for `--headless`, `--no-totp`, `--wait` and Ctrl-C at the kill
switch. Two of them change what happens: `--headless` sends a login form
differently, and `--no-totp` and `--totp-source none` now give no code. Read "Changed" and the entry on
`--no-totp` under "Fixed" if you use either.

### Changed

- `--headless` now sends a login form the way a browser sends it when you
  press Enter in it. A box or a choice that is not ticked is not sent
  (before, it went out with an empty value, which some servers take for
  ticked). Of the buttons only the first one that sends the form goes
  out, with its name and value, as a `<button>` too (before, every
  `<input>` button with a name went out, "Cancel" beside "Login", and a
  `<button>` never). Fields that share a name all go out, not only the
  first, except where the program fills in the user name, the password
  or the code: that goes out once. A field that the page has switched
  off still goes out, as before (the first of its name), unless a field
  of its name that is not switched off goes out; a button that is
  switched off counts as the first button too. The scripted login at
  Microsoft Entra is not touched by this.
  If a login with `--headless` that worked stops after the update, for
  example at a form whose first button is not the one to log in with,
  `--browser qt` and `--browser chrome` are not affected; please report
  it.

### Fixed

- `--wait` after the `--` separator was reported as moved back but had no
  effect. It now sets the wait, as it does before the separator, and a
  value that is no number ends with an error and exit code 2.
- Ctrl-C while the kill switch is set up after the login (for example at
  the question for the sudo password) ended with a Python traceback. It
  now ends with exit code 130 and says how to remove a kill switch that
  is set up in part. Ctrl-C while the kill switch is removed at the end
  no longer skips the rest of the clean-up, and says the same.
- `--headless` could not log in at a form with a field whose name has a
  quotation mark in it: it gave up on the page with "Invalid predicate".
  A name written for it could also get the password put into a field of
  that name.
- `--no-totp` and `--totp-source none`, given on the command line, now
  give no one-time code to the login in any of the three ways to log in
  (Qt, Chrome, without a browser). Before, a secret stored in the keyring
  by an earlier login was still used, so a page that asked for a code got
  one. The stored secret is not touched. If your login relied on that,
  leave the option out: the stored secret then gives the code as before.
  With the option, `--headless` ends with exit code 27 at a page that
  asks for a code.
  The setting `totp_source = "none"` saved in the config file or in a
  profile is unchanged: it stops the question for a secret, and a secret
  that is stored still gives a code if the page asks for one. To stop
  that as well, give the option, or remove the secret
  (`--reset-credentials --user NAME` removes it together with the saved
  password).

### Not verified

- The code of this version was tried at one real gateway before the
  release, not with the released package, with two logins without a
  tunnel. `--headless` went through as before, so that gateway's login
  form passes the new way of sending a form. `--headless --no-totp`
  ended with exit code 27 at a form the program has no answer to, and
  the source of the code was not asked. That this was the page for the
  code, and that the password went out only once, is concluded from the
  program and from a run against a stand-in page, not seen at the
  gateway. No secret is stored on that machine, so the fault itself, a
  stored secret used despite `--no-totp`, was only tried in the tests.
- Apart from that one login, how `--headless` sends a form was only tried
  against pages written for the tests, built after the login forms of
  Keycloak and others. No other identity provider was tried.
- The kill switch was replaced by a stand-in in the tests of Ctrl-C. No
  firewall rule was set or removed.
- Nothing of this version was tried on macOS or Windows by a person. The
  automatic tests run on Windows without the end-to-end ones; on macOS
  only those of the local mode run, and none of them covers the changes
  above.

## [0.33.0] – 2026-12-31

`--csd-wrapper` now does something during the login: if the gateway names
a host scan (Cisco Secure Desktop), your script runs before the login
page opens. If you pass that option today, read "Changed" before you
update. For everybody else the login is unchanged. If you have ever
posted a log of this program, read "Security" as well.

### Security

- **The ticket and the token of a host scan could be written to the log.**
  When a gateway gave an answer of a kind the program does not know, the
  ERROR lines about it showed the first 500 bytes of that answer. If a
  host scan was named within them, its ticket and its token, as far as
  they fit, were in those lines, at the default log level. All versions
  up to 0.32.0 are affected. Both belong to the host scan of a login:
  with them a scan result is handed to the gateway, and the token is sent
  with the login. The lines now end before the `<host-scan>` part. If you
  posted a log with the line "Unexpected response type from VPN server"
  or "Invalid response type in current state" in it, look whether it
  shows a `<host-scan>`, and if so, delete the post, or remove that part
  from it and, on GitHub, from its edit history as well.

### Added

- The host scan (Cisco Secure Desktop) during the login, for gateways
  that give no session without it
  ([#149](https://github.com/mschabhuettl/openconnect-saml/issues/149)).
  When the gateway's answer to the first request names a host scan and
  `--csd-wrapper` is given, the script runs before the login page opens,
  called as `openconnect` calls it. Then the program waits until the
  gateway has taken the result, sends the first request again and sends
  the token of the scan with the final request. See "Host scan" in
  `docs/authentication.md`.

### Changed

- `--csd-wrapper` now runs your script during the login if the gateway
  names a host scan, with `--authenticate` as well. Before, the script
  was only handed to `openconnect`, which is started with a finished
  session and has no login left to run it for. It runs as the user the
  program runs as.
- **A login that worked can fail now** if you give `--csd-wrapper`, the
  gateway names a host scan without insisting on it, and the script is
  missing, cannot be started, is stopped by a signal, takes more than 5
  minutes or never hands a result to the gateway, or if the gateway
  names the scan in a way the program refuses, cannot be reached while it
  checks the result, answers then with an error or in a way the program
  does not know, or refuses the login because of what the script
  reported. The login then ends, at once or after up to about 10 minutes,
  where it went through before because the script never ran. Correct the
  script, or leave the option out.
- If the gateway names a host scan and `--csd-wrapper` is not given, one
  line at INFO says so. The login itself is unchanged.

### Not verified

- The code of this version was tried at one real gateway before the
  release, not with the released package: `--headless` and `--browser qt`
  with a hidden window, without `--csd-wrapper`, went through as before,
  and `--headless` with `--csd-wrapper` went through without the script
  being run, all without a tunnel. That gateway names no host scan, so
  the scan itself was not tried there.
- The host scan was only tried against a stand-in gateway built from the
  source of `openconnect`, with a stand-in script. Neither a real gateway
  with a host scan, nor Cisco's scan program, nor the scripts of
  `openconnect` were tried. Whether a gateway wants the scan
  before the login page, as `openconnect` does it and as it is built
  here, or after it, is taken from that source and not seen.
- How `openconnect` treats a redirect while it waits for the gateway (as
  the end of the wait) is read from its source and built the same way,
  without following the redirect; no gateway was seen to send one.
- The tests that start a script for the host scan run on Linux only. On
  macOS nothing of it was run; on Windows it is not supported and not
  tried.

## [0.32.0] – 2026-12-26

Two changes in behaviour, so read "Changed" before you update: the two
browsers answer Microsoft's "Stay signed in?" with no, and `--detach`
together with `--reconnect` is refused.

### Changed

- `--browser chrome` and `--browser qt` answer Microsoft's "Stay signed
  in?" with no, as `--headless` does in its own way for Microsoft's pages
  since 0.22.4. Before, they answered yes.
  What to do: nothing, unless you relied on the browser staying signed in
  between logins (for example to be asked for the one-time code less
  often). Then put `stay_signed_in = true` at the top of the configuration
  file, see [the documentation](docs/configuration.md#stay-signed-in).
  With `--browser qt` and rules of your own nothing changes: your rules
  decide. If the page has the box of that question but not the known
  button for no, or has that button and a field of the login as well, the
  page is handled as before (the answer is yes, or the login waits for
  you) and in most cases a warning says so. A version before 0.32.0 does not know the
  setting and runs without the whole configuration file if it finds it.
- `--detach` together with `--reconnect` is refused with a message and
  exit code 2. Before, `--detach` was ignored without a word and the
  program stayed in the foreground. For a VPN that is kept up in the
  background, use `openconnect-saml service install`. In a unit or script
  of your own that passes both, remove `--detach`: nothing else changes.

### Fixed

- The table of exit codes said 130 for every stop with Ctrl-C. That is
  the code during the first login; a tunnel stopped with Ctrl-C ends
  with 0.
- The "Security" entry of 0.31.0 named too few logins when that version
  came out, and was corrected after it: it said "at login pages other
  than Microsoft's". Logins at Microsoft with `--headless` were affected
  too, except where its separate way for Microsoft's pages applies; see
  the entry of 0.31.0 in `CHANGELOG.md` for the versions and conditions. If you passed over
  0.31.0 for that reason, read it again.

### Not verified

- The answer no to "Stay signed in?" was tried at stand-in pages only,
  never at a login page of Microsoft. The button for no is the one that
  Microsoft's own tests and other programs for this page use.
- Nobody here has seen Microsoft's page with that question. If it also
  has a field for the user name, the password or the code, even one kept
  off the screen, the answer is yes as before, and a warning says so, or
  the login stops there, with `--browser qt` possibly without a warning.
  `--browser qt` then no longer ticks the box. A field that the page's
  styles hide altogether counts for `--browser qt` only.
- At one real gateway, whose login runs through Keycloak and has no such
  question, one login with `--browser chrome` and one with `--browser qt`
  went through on this version's code before the release, not with the
  released package. `--headless` was not tried again there.
- macOS and Windows beyond the automatic tests.

## [0.31.0] – 2026-12-25

The login pages of Keycloak are known in all three ways to log in, and a
safety fix for `--headless`: it no longer sends a form that leaves you a
choice and that it has nothing to fill into. **This changes what
`--headless` does at such a page, and when `--reconnect` and a hidden Qt
window give up: read "Security" and "Changed".** This version's code was
tried at one real gateway before the release; see "Not verified" for
what that covers.

### Security

- `--headless`: a form that it had filled nothing into was sent, also
  if it asks you something. Its
  fields went out as they stood, a box that was not ticked as an empty
  value. Of its buttons, every `<input type="submit">` was sent, but only
  the first of those that share a name; a `<button>` was not sent. A page
  that asks for a decision, such as whether to trust this device, was
  thereby sent on without your answer, and what was sent could mean yes.
  Now a form that it has nothing to fill into and that leaves you a
  choice is not sent, and the login stops there with a message.
  Keycloak's question whether to trust this device is known and answered
  with no, unless you set `trust_device = true`. What a real login page
  made of what was sent before was not tested. Affected: every
  version with `--headless`, from 0.2.0 up to 0.30.1, if a user name was
  set. This includes logins at Microsoft, except where the separate way
  for Microsoft's pages applies: since 0.22.4 if the login address that
  the gateway names is Microsoft's, and since 0.26.2 also at a Microsoft
  login page reached on the way, if a password is saved or was entered.
  If you used `--headless` at a login that asks such a question, look at the trusted devices and
  sessions of your account.

### Added

- The login pages of Keycloak are known in all three ways to log in
  (`--headless`, `--browser chrome`, `--browser qt`): user name and
  password, the one-time code, and the question whether to trust this
  device. That question is answered with its own "no" button; a name
  for the device and a box to tick on that page are left as the page
  has them. To answer yes, set `trust_device = true` at the top of the
  configuration file.

### Changed

- The built-in rules of `--browser qt` are no longer written into the
  configuration file. A file that holds the built-in rules of an earlier
  version unchanged now gets the built-in rules of the version you run, so
  that new ones reach you. Rules that you wrote or changed stay exactly as
  they are and replace the built-in ones, as before. Nothing to do.
- The source of the one-time code (`--totp-source`: a 2FAuth server,
  Bitwarden, 1Password, pass, KeePassXC, the prompt) is asked when a login
  page has a field for the code, and once in a login. Before, `--headless`
  asked it at every form of a login and `--browser qt` at the start of
  every login, also when no code was needed. `--browser qt` still asks a
  second time if the code expired before it was sent, and `--browser
  chrome` if a field could not be filled or a second host asks for a code
  that was not seen going out. Nothing to do.
- `--browser qt`: while a login page shows a field for the password or
  the one-time code and the program has none to fill in, it clicks
  nothing on that page. Before, it could click the button while you were
  typing. Type it and send the page yourself.

- `--reconnect` ends when the login works but openconnect ends within 30
  seconds, three times in a row. Before, it logged in again without end,
  up to every 5 minutes. A connection that was up and drops is tried
  again as before. A unit from `service install` goes on as before, at
  most every 5 minutes, and says in its log why.
- `--browser qt --browser-display-mode hidden` ends a login that is not
  finished after 3 minutes. Before, it waited without end. If your login
  needs longer, for example for an approval on your phone, run it with
  the window shown. When the password had gone out by then, this is a
  failed login like any other: exit code 27, and a unit stays stopped
  until you start it again.

- `--headless` stops at a login page that asks for something it has no
  answer to: a form with nothing for it to fill in and with something to
  type, to tick or to choose between. Its own login ends there (at a
  terminal it then offers the login in your own browser, as after every
  page it cannot do), and the message names the page by its path, without
  the server, and says what is on it (the kind, id and name of its fields
  and buttons, never their values). If your login has such a page, use
  `--browser chrome` or `--browser qt`, or `--auth-script`.

### Fixed

- `--browser qt`: the window logs at the level of the program. Before,
  it wrote its debug lines at every level: each address of the login, the
  names of the cookies set, and the requests to the source of the
  one-time code with its server and account number. Its first lines also
  held the whole login address with what follows the question mark; now
  the address is cut there, at every level. The user name and the gateway
  are still named at the default level. Look
  through a log of an earlier version before you post it. For the debug
  lines now run with `--log-level DEBUG`.
- `--headless`, at login pages other than Microsoft's: the session is
  read at the address the gateway names for the end of the login. A
  gateway that sends a browser on from there to a page of its own and
  takes the session back no longer ends the login with "No forms found",
  and a page of the gateway whose script goes on to that address is
  followed there, once. The message about a page that stops a login also
  says which requests led there (method, path, status and the names of
  the cookies set, no values) and what a script on the page does: whether
  it names that address or the cookie, goes to another address, writes
  a cookie or sends a form, and which paths it names.
- `--headless`: the page by which a Cisco gateway passes a finished login
  on (the form `samlform` with the field `csrf_token`) is taken to put
  that value into the cookie `CSRFtoken` by script, and the gateway to
  refuse the form without it. That one cookie is now set, for the
  gateway only, only from this form, and only if the page's scripts
  write a cookie and name it and the gateway has not set it itself; no
  script is run. A login that ends at a page without a form
  after the gateway refused it says so in plain words, if the gateway
  names the cookie by which it says no.
- `--browser qt`: a one-time code that expires in the moment before its
  click is not sent any more. A new one is written first.

### Not verified

- No login page of Microsoft was tried with this version, in any of the
  three ways to log in.
- The pages of Keycloak and the end of a login at a Cisco gateway were
  tried at one real gateway, before the release and not with the released
  package: see "Tried at a real gateway" in `docs/authentication.md` for
  what was tried and what was not. Apart from that, only stand-in pages
  built like the real ones were used.
- The page by which a gateway passes a login on, and its script, were
  not seen: the stand-in is built from the names of its fields and
  cookies. One real gateway refused the login before `--headless` had
  this change and accepted it after; that the cookie made the difference
  is concluded from this.

## [0.30.1] – 2026-12-23

A safety fix for one corner of `--headless`. Nothing else changes.

### Security

- `--headless`, while it waits for a login in your own browser (the
  fallback when it cannot do the login itself; since 0.29.2 only with a
  terminal, before that also without one, as in a systemd unit): a
  web page open in a browser on the same machine could send a value of
  its own to the local address the program waits at, at a fixed port and
  path. The program took it for the result of your login and connected
  you to a VPN session chosen by that page. No password or code of yours
  left. All versions with `--headless` up to 0.30.0. Now the address has a
  part that only the terminal shows; everything else is answered with 404.
- The same local address wrote each request, with the value in it, to the
  log at `--log-level DEBUG`. It does not any more.

### Changed

- The fallback now says what to do, in three steps: log in in your
  browser, look up the cookie it names, open the local address with the
  value of that cookie. Before, it waited for the gateway to send the
  result there, which no gateway does, and timed out.
- A request to the old address `/callback` is answered with 404. If a
  script of yours calls that address, take it from the output.

### Fixed

- The value is taken as it stands in the address. Before, a `+` in it
  became a blank and a `&` cut it off. A percent sequence such as `%3D`
  is no longer decoded either: a script that hands the value over must
  not encode it.
- A connection to the local address that sends nothing no longer holds up
  the next one, and the address opened as printed, with `VALUE` not
  replaced, no longer uses up the one attempt.

### Not verified

- Whether a real gateway accepts the value of the cookie when it is
  handed over by hand. Only tested against the local address itself.

## [0.30.0] – 2026-12-23

A safety fix, and the last of three. 0.29.2 and 0.29.3 limited how often a
rejected password or one-time code is sent again, but each limit hung on
something the login page controls, and a page could get past it. Now
there is one count for the whole login attempt, kept by the program
outside the page. **This changes what happens after a failed login: read
"Changed".**

### Security

- `--browser qt`: a page that rejects the password or the code without
  loading a new page, and draws its button again or hides the field for a
  moment, still got it every 5 seconds without limit. The sentence in the
  notes of 0.29.3 that such a page gets it "up to three times" was wrong
  for these pages.
- `--headless`: a login page that answered the password with a redirect
  that repeats the request (HTTP 307 or 308) got it with every step of
  the redirect, up to 31 times. A page that put the password back into a
  field of its next form got it again, up to 20 times.
- `--browser chrome`: a page that put the password back into a hidden
  field and looked like "Stay signed in?" got it again every few seconds.
- A login that ended with another error after the password went out, for
  example a server error or a timeout of the login page, was not counted
  as a failed login. `--reconnect` and units from `service install` then
  logged in again, and sent the password again each time.
- `--headless` with an auth script: when the script failed, the password
  went to the login page as well.

All versions up to 0.29.3 are affected.

### Changed

- The password and the one-time code leave the program once in a login
  attempt, whatever the page, the form, the host or the way of logging
  in. Before, the limit was per host.
- **Once one of them went out, every end of that login but success is a
  failed login with exit code 27**: a refused password, but also a server
  error, a timeout, an answer nobody understands or a closed browser
  window. `--reconnect` ends there, and a unit stays stopped until you
  start it. The price: an outage in the seconds after the password went
  out leaves a unit stopped. `openconnect-saml doctor` shows such a
  unit; check the password, then `service start`. Before the password
  went out everything is as it was: an unreachable gateway is tried
  again.
- `--browser qt` works differently inside. The script in the page no
  longer knows the password or the code. The window writes each of them
  once, into one empty field that can be seen, and allows one click on
  that page for it. On a page that shows such a field again, or that
  holds the password or the code in any field, nothing is filled in or
  clicked: you go on by hand, and a line in the output says so. A hidden
  window ends the login there. On the pages after that ("Stay signed
  in?", the choice of a method) it clicks as before, 10 times at most.
  A field is filled about a second later than before.
- `--browser qt`, rules of your own: `fill` takes `username`, `password`
  and `totp`. Another value is ignored with a warning.
- `--headless` counts at the request, not at the form: the second request
  that would carry the password or the code is not sent, and the login
  ends with exit code 27. That holds for redirects too.
- `--headless` with an auth script: after the script got the password, no
  other way of logging in gets it.
- `--browser chrome` clicks nothing on a page that holds a password or
  code that already went out.
- Closing the browser window gives exit code 2 only before the password
  went out, 27 after.
- `openconnect-saml doctor` reports a unit that is stopped because its
  login was not completed.

Units need no reinstall for this, unless they are from before 0.29.2.

### Not verified

- Tested against login pages on the test machine: in a real Qt window,
  a real Chromium and the headless login, among them a page that tries
  in random order what a page can do to be sent the password again. Not
  against a real identity provider or gateway.
- **The real Microsoft login in `--browser qt` is unproven with this
  version.** Pages built like it go through in the tests. If yours stops
  at a step, finish it by hand and please report it.
- A login that needs the password on two pages stops at the second one.
  In `--browser qt` and `--browser chrome` you see the page with the
  empty field and a line in the output: type the password and go on.
  `--headless` ends with exit code 27. There is no option to allow it.
  Please report such a login.
- A login that asks for the password, a choice and the code without
  loading a new page in between goes on by itself in `--browser qt` only
  if the page takes the password out of its field after each step. If it
  keeps it there, nothing more is clicked: click yourself.
- What the program cannot prevent: a page whose own script sends what it
  was given more than once, a page that sends it on in another form, and
  a browser that repeats a request by itself after a redirect (Qt and
  Chrome).
- A hidden Qt window can still wait without end on a page that rejects
  the login with a message only.
- `--browser qt` allows one click for a password or code it wrote. On a
  page where the first thing its rules click is not the button that
  sends the form, for example a checkbox, the form stays filled in and
  is not sent: click the button yourself.

## [0.29.3] – 2026-12-23

A safety fix for `--browser qt`, the browser that is used when no other
is chosen. It completes 0.29.2, which only covered `--headless`.

### Security

- The window of `--browser qt` could send a rejected password or one-time
  code again and again. It fills in the form and clicks the button by
  itself, and it did so on every page anew: a login page that answered a
  wrong password with a new page and the same form got the password
  again at once, several times a second, for as long as the window was
  open. In a test with a local page that was more than 500 times in 40
  seconds. A page that stays and only shows a message got it again every
  15 seconds. This can lock the account.
  It happens on pages whose fields and button the
  [auto-fill rules](docs/configuration.md#auto-fill-rules) match: with
  rules of your own for a login page, and on pages that name their
  fields as Microsoft's do. Microsoft's own page for a wrong password
  was spared, because the default rules stop there; they have no such
  stop for a wrong one-time code.
  This affects all versions up to 0.29.2. The notes of 0.29.2 said that
  the browsers were not part of the problem: for `--browser qt` that was
  wrong. `--browser chrome` already had the limit; that was tested again.
- With `--browser qt` and `--reconnect`, a login that was refused after a
  lost connection opened the window again after every pause.

### Changed

- `--browser qt` fills in the password and the one-time code once per
  login and host. If a page of that host asks for one of them again,
  nothing is filled in or clicked there any more, and a line in the
  output says so: enter it yourself, or close the window and check the
  saved password. With `--browser-display-mode hidden` nobody can do
  that, so the login ends there with exit code 2.
- While a page stays the same, `--browser qt` clicks a button at most
  three times.
- `--browser qt` puts the password and the code only into a field that
  can be seen. Before, a hidden field was filled as well, and its content
  was sent along with the step before. A rule of your own that fills a
  hidden field with `fill = "password"` or `fill = "totp"` no longer does
  anything; the user name is filled in as before.
- `--reconnect` ends with exit code 2 when the browser window is closed
  during the login after a lost connection, as at the first login.
  Before, it tried again.
- `--headless` puts the one-time code only into a text field that a user
  could type into: not into a hidden, disabled or read-only field, and
  not into a button.

### Fixed

- `--headless` with a one-time code: a login form with a hidden field
  whose name contains "token" or "code", as many forms have against
  forged requests, got the code written into that field. Since 0.29.2
  the form for the code that followed was then taken for a second
  request, and the login ended there.

### Not verified

- All of this was tested against login pages on the test machine, in a
  real Qt window and a real Chromium, not against a real identity
  provider or gateway.
- A login that shows the password field on two pages of the same host on
  purpose now waits for you at the second one with `--browser qt`.
  Please report such a login page.
- A page that rejects the password without loading a new page, and
  without the mark of Microsoft's page, can still get it up to three
  times in `--browser qt`, 15 seconds apart. (Corrected with 0.30.0:
  for a page that draws its button again it was every 5 seconds without
  limit, see there.)

## [0.29.2] – 2026-12-23

A safety fix for `--headless`, `--reconnect` and the units of
`service install`. If you use one of them, read "Changed" and reinstall
your units.

### Security

- `--headless` could send a rejected password again and again. A login
  form that came back after a wrong password got the password up to 20
  times within one login, and the scripted Microsoft login could send a
  rejected one-time code up to 8 times. With `--reconnect`, a login that
  was refused after a lost connection was repeated without end, at most
  5 minutes apart. (Corrected with 0.30.0: a redirect or a page that put
  the password back into its form still got it more often, see there.)
  A unit from `service install` was started again 30 seconds after
  every failed login. Each of these sends the password once more, which
  can lock the account. This affects all versions up to 0.29.1; the
  browsers (`--browser qt`, `--browser chrome`) were not part of it,
  except through `--reconnect` and units. (Corrected with 0.29.3:
  `--browser qt` had a problem of its own, see there.)

### Changed

- `--headless` sends the password and the one-time code once per login
  and host. If the login page asks for one of them again, it has rejected
  it, and the login ends there.
- A login that was refused or cannot be completed ends with the new exit
  code 27 and one line that says why. Before, it ended with a Python
  error and exit code 1. A gateway or login page that cannot be reached,
  or that answers with a server error, still ends with 4, and an answer
  of the gateway that the program does not understand ends as before.
- `--reconnect` ends with exit code 27 when the login after a lost
  connection is refused. It keeps trying while the gateway cannot be
  reached, as before.
- Without a terminal, as in a unit or a cron job, `--headless` no longer
  waits 5 minutes for a login in a browser that nobody can open. With a
  terminal it still offers that, but not after a rejected password.
- A unit from `service install` stays stopped after a failed login, until
  you start it again. It still starts again after 30 seconds if the
  gateway cannot be reached or the connection is lost. **Units that are
  already installed do not have this.** Run the same `service install`
  command as before again, then restart the unit:

  ```bash
  openconnect-saml service install --user --server vpn.example.com -u alice@example.com
  openconnect-saml service stop --user --server vpn.example.com
  openconnect-saml service start --user --server vpn.example.com
  ```

  `openconnect-saml doctor` shows units that still need this.

### Fixed

- `service install` and `service uninstall` show the message of
  `systemctl` if it fails, not a Python error.

### Documentation

- "systemd" in Operations says plainly that a unit logs in without a
  browser: it needs the password in the keyring and a configured source
  for the one-time code, and a login with an approval on the phone, a
  security key or a browser window does not work in a unit.

### Not verified

- Tested against a mock gateway and its login form, and with the unit
  under a real systemd (a refused login is tried once, a lost tunnel
  starts the unit again). Not tested with a real gateway or a real login
  page.
- `--headless` takes the password or the code for rejected when the same
  host asks for it a second time in one login. A login that asks twice on
  purpose now ends there; use `--browser chrome` or `--browser qt` then,
  and please report it.
- The scripted Microsoft Entra login of `--headless` already sent the
  password once. That it now sends the code once was tested with stand-ins
  for Microsoft's pages only.

## [0.29.1] – 2026-12-23

Nothing changes in how the program connects or logs in.

### Fixed

- The completions for zsh and fish offer `--client-os` and
  `--chrome-user-data-dir`, as the one for bash already did.

### Documentation

- Installation with pipx or uv, with the commands that `--browser chrome`
  needs there.
- Diagnostics has a section for the login with `--browser chrome`: what
  "The login page asks for the password again" means and what to do.

### Tests

- The login of `--browser chrome` now runs in a real Chromium against
  local test pages on every change, and once a week all tests run against
  the newest Python, Playwright, Chromium, Qt, `openconnect` and `ocserv`.

### Not verified

- The list of 0.29.0 still holds, with one change: that
  `--chrome-user-data-dir` removes the token of an earlier login is now
  tested in a real Chromium, against local test pages.

## [0.29.0] – 2026-12-22

### Changed

- On macOS the program now reports macOS to the gateway, as `mac-intel`
  and `AnyConnect Darwin_i386`, also on Apple Silicon. Before, it reported
  Linux in the login requests, in the User-Agent of the login and in the
  User-Agent of `openconnect`. On Linux and Windows nothing changes: on
  Windows the login still reports Linux and `openconnect` Windows, unless
  you give `--client-os win`.

  A gateway can treat macOS differently from Linux: it can refuse the
  connection, ask for a host scan or give you other access. If that
  happens after the update, report Linux again as before:

  ```bash
  openconnect-saml connect work --client-os linux-64
  ```

  To keep it that way, set `OPENCONNECT_SAML_CLIENT_OS=linux-64` in your
  environment. (Iago Passos, @iagodpassos)

### Added

- `service install` takes `--socks PORT` and `--forward PORT:HOST:PORT`.
  The unit then runs the VPN without root, so `sudo` without a password is
  not needed for it.
- `--client-os` sets the platform that is reported to the gateway:
  `auto` (the default), `linux`, `linux-64`, `win`, `mac-intel`, `android`
  or `apple-ios`. `$OPENCONNECT_SAML_CLIENT_OS` sets it too. It does not
  change the `--os` of `openconnect`; give that after `--` as before.
  (Iago Passos, @iagodpassos)
- `--chrome-user-data-dir DIR` keeps the profile of `--browser chrome` in
  a directory. The session of the login page and "Don't ask again for …
  days" of the second factor then last from one login to the next. See
  "Keeping the login between connects" in the documentation. Needs
  Playwright 1.43 or newer. (Iago Passos, @iagodpassos)

### Fixed

- `--browser chrome` stopped at the password of a Microsoft login. The
  page shows the password field already on the screen for the email, so
  the password was filled in one step early and then never submitted. It
  is submitted now, and so is "Stay signed in?".
- With approval in the authenticator app and no one-time code configured,
  `--browser chrome` chose "use a verification code" and so left the
  approval screen. It now does that only when it has a code to enter.
- `--browser chrome` ticks "Don't ask again for … days" when the page
  shows it, and no longer unticks a checkbox that is already ticked.
- `--browser chrome` puts the password and the one-time code into a login
  page only once per login. If the page rejects one of them and asks for
  it again, it is not filled in or submitted again, however the page shows
  the error. Enter it yourself, or start the login again. A wrong password
  is so not sent again and again, which could lock the account.
- `--browser chrome` gets the one-time code from a password manager only
  when the page asks for it. Before, it asked for a code on every step of
  the login, twice.

  All fixes for `--browser chrome` are by Iago Passos, @iagodpassos.

### Not verified

- macOS was tested with one Cisco Secure Access gateway with a Microsoft
  Entra login, on Apple Silicon: the login, the connection profile it
  got and the tunnel were the same as before. Other gateways and their
  rules for macOS were not tested.
- The Microsoft login was tested in July 2026 with one Cisco Secure Access
  gateway, a Microsoft Entra login and approval in the authenticator app,
  on macOS. The one-time code was not part of that test. It ran the first
  version of the fix. What was added since, the limit for the password and
  the code and the check for a login form with "Stay signed in", ran only
  against local test pages.
- If the "Stay signed in?" page of a login holds an empty password field,
  also one that is not on the screen, `--browser chrome` takes it for a
  new question for the password and stops there with a warning. Click
  "Yes" yourself then. A local test page without such a field goes
  through. A real Microsoft login was not tested with this version.
- That `--chrome-user-data-dir` removes the token of an earlier login
  before a new one was tested only with a stand-in for the browser.
- The limit for the password and the code was tested in Chromium with
  local test pages that reject them, not with a real Microsoft login. It
  recognises a sent password or code in the request of the page. If a page
  encrypts them before it sends them, it can get each of them twice.
- `--client-os win` on Windows was not tested with a gateway.
- A unit from `service install --socks` or `--forward` was not tested with
  a VPN under systemd: the unit was checked by systemd, and its command
  was run under systemd up to the login.

## [0.28.0] – 2026-12-17

### Fixed

- The VPN of a systemd unit from `service install` was ended and started
  again every 5 minutes. This affects units installed with any version
  from 0.3.0 to 0.27.0, and an update alone does not change them. Run the
  same `service install` command as before again, then restart the unit:

  ```bash
  openconnect-saml service install --user --server vpn.example.com -u alice@example.com
  openconnect-saml service stop --user --server vpn.example.com
  openconnect-saml service start --user --server vpn.example.com
  ```

  For a unit of the whole system, use `sudo` and leave out `--user`.
  `openconnect-saml doctor` reports units that still have the problem.
- `--browser qt` clicked the buttons of the login page again every second,
  also while the page was still working, which could break the login. It
  now waits 5 seconds between two clicks. (Found by @gazpachoking)
  This also applies to your own `auto_fill_rules`: all fields are filled in
  first, then the first matching button is clicked. The same button gets
  another click when other filled fields are visible, or after 15 seconds.
  If a page needs several clicks in a row, its login now takes a few
  seconds longer. You do not have to change your rules.
- `--browser qt` submitted the page for the one-time code once before it
  had filled in the code.
- `--browser qt` used the one-time code from the start of the login, even
  if it had expired since. It now gets a new one when the page asks for
  the code. A password manager can therefore ask you to unlock it a second
  time during the login. Keep it unlocked, or use `--totp-source none` and
  type the code into the page.
- Ctrl-C with `--reconnect` ended `openconnect` before it could restore
  routes and DNS settings. The program now waits for it, at most 10
  seconds. (Reported for `openconnect-sso` by László Vaskó)

### Not verified

- The changes to `--browser qt` were tested in the Qt browser with copies
  of login pages, not with a real Microsoft login.
- `openconnect` ending at once on Windows, which the fix for Ctrl-C has to
  handle, was only simulated.
- The new type checks of the source code (mypy) run on Linux only.

## [0.27.0] – 2026-12-16

### Added

- VPN without root: `--socks PORT` opens a SOCKS5 proxy into the VPN,
  `--forward PORT:HOST:PORT` a port to one server. Network interfaces,
  routes and DNS settings of the computer stay as they are. Needs
  `ocproxy`. `--json` reports the ports to other programs. See "VPN
  without root" in the documentation. Tested on Linux with a test
  gateway, not tested with a VPN on macOS and against no real company
  gateway.
- `--browser-display-mode hidden` now also works with `--browser chrome`.
  Chrome then needs no display, for example on a server or in a container
  (#67). Before, the option had no effect there. If the display is
  missing, the error message now says so.

### Fixed

- `disconnect` could end another program of the same user: if the VPN
  had ended uncleanly and its process number was in use again, that
  process got the signal. The start time of the process is now recorded
  and compared. On Windows, end a VPN started with an older version by
  hand once.
- A second `connect` for a profile that is already connected took over the
  record of the first VPN, which could then no longer be ended with
  `disconnect`. It is now refused with exit code 1. To connect again, run
  `disconnect` first. (Found by @universetraveller)
- The login no longer hangs at gateways that never finish their start page,
  such as Meraki MX. (Chase Sterling, @gazpachoking)
- If the login group is unknown to the gateway and it answers with a list
  of groups, the program now selects the matching one or asks. Without a
  terminal it stops with exit code 3 and names the groups.
  (Stan Dragnev, @sdragnev)
- `--browser chrome` took a placeholder that some gateways set on the login
  page for the finished login. (Found by @gazpachoking)
- Microsoft Authenticator with `--browser chrome`: the number to enter is
  now shown in the terminal, which matters if the browser has no window.
  Tested with a copy of the page only. (Idea: @salty-flower)
- Options before `connect`, as in `--no-totp connect work`, no longer send
  `connect work` to `openconnect`. Before another subcommand they now give
  an error. (Found by @sdragnev)
- The hidden Qt window no longer uses the GPU, which filled the log with
  errors on Windows. (Chase Sterling, @gazpachoking)

### Changed

- The code for using security keys without a browser is gone. No part of the
  program ever called it. Security keys work with `--browser chrome`, as
  before. The extra `fido2` is now empty, and `doctor` no longer tells you
  to install it.
- The declared licence is now `GPL-3.0-only` instead of `GPL-3.0-or-later`.
  The projects this one descends from, `openconnect-sso` and
  `openconnect-lite`, are `GPL-3.0-only`, so the earlier statement was
  inaccurate. What you may do under version 3 stays the same.

### Known problems

- On Windows `disconnect` may only end the PowerShell process around
  `openconnect`. This is untested; reports are welcome.

## [0.26.2] – 2026-12-16

### Fixed

- `config import` no longer replaces an active configuration file it
  cannot read. It now stops with an error and leaves the file as it is.
  Before, everything in the file was lost.
- A gateway that cannot be reached, a timeout or an invalid address
  during login now gives a short error and exit code 4 instead of a
  Python traceback.
- Help texts of `--useragent`, `--strap`, `--quiet`, the kill-switch and
  the browser step of `setup` said something other than what happens.
- `status` said "connected" when no VPN was running, because it took its
  own process for the VPN. Scripts that read `status --json` got the same
  wrong answer.
- `--headless` with Microsoft Entra ID: the login with user name, password
  and TOTP code now also starts when the gateway's own login address
  redirects to Microsoft. Before, it ended at a page saying that
  JavaScript is required (#19). If Microsoft refuses the login, the
  program now stops with the reason instead of waiting for a browser.
- The text of `--headless` with the address to open in a browser goes to
  stderr, so it no longer breaks `--authenticate json`.
- A hook with an unbalanced quote gives an error instead of a traceback.
- The descriptions of the optional packages in the AUR were cut off.

### Changed

- The log names only the program of a hook, not its arguments, which may
  contain secrets.
- Unexpected error output of `bw`, `op`, `pass` and `keepassxc-cli` is no
  longer copied into the log. The message names the command that shows it.

### Documentation

- All pages are rewritten and checked against the program. Corrected
  among other things: the example config file, the commands for systemd
  units (the VPN user is `-u`, not `--user`), the location of the config
  file on macOS and Windows, hook variables that never existed, and
  security keys with `--headless`, which do not work.

## [0.26.1] – 2026-12-16

### Security

- **A configuration file that cannot be loaded no longer shows its
  secrets.** If `config.toml` had an unknown key or another mistake and
  the `rich` package was installed (it comes with the `[tui]` extra),
  most commands, for example `profiles list`, `status` and
  `connect PROFILE`, printed an error trace that included the parsed
  file and with it the 2FAuth token. Versions 0.4.0 to 0.26.0 are
  affected. Passwords and TOTP secrets in the system keyring are not.
  In addition, a token written without quotes could be repeated in the
  error message, with or without `rich`. If you shared such output, for
  example in a bug report or a CI log, revoke that 2FAuth token and
  create a new one.
- DEBUG logs no longer contain the query part of the URLs visited during
  a login, the login data of a `--proxy` URL, or the values of secret
  options passed through to `openconnect`, such as `--key-password`.

### Fixed

- Messages logged before a connection starts go to stderr instead of
  stdout, so they no longer break `status --json` and other output meant
  for scripts.
- `config show`, `validate`, `edit`, `diff` and `import` use the file
  given with `--config` or `$OPENCONNECT_SAML_CONFIG`. Until now they
  ignored it and worked on the default file.

## [0.26.0] – 2026-12-10

### Security

- **Cookie values from the Qt browser are no longer written to the
  DEBUG log.** With `--log-level DEBUG` every cookie the embedded
  browser reported, including the SSO token cookie, was logged with its
  value. Only the cookie name is logged now. If you shared a DEBUG log
  of a Qt-browser login made with 0.25.0 or earlier, treat the session
  it shows as exposed (it expires with the VPN session).
- The VPN session token is no longer part of the printable form of the
  authentication result, so it cannot end up in an error message or log
  line if a gateway answers out of sequence.

### Added

- **`--strap` (experimental): STRAP session key binding (#71).** Some
  gateways, Cisco Meraki MX among them, accept the SAML login and then
  refuse the tunnel with `401 Unauthorized` / "Cookie was rejected by
  server" unless the client proves possession of a key it announced
  during login. With `--strap`, openconnect-saml creates that key,
  announces it and passes it to `openconnect` (9.0 or newer), which
  signs the tunnel request. Needs the `cryptography` package
  (`pip install 'openconnect-saml[strap]'`). Off by default; tested
  against `openconnect` only, not against a gateway that enforces STRAP.

### Changed

- `pyotp` is no longer a runtime dependency. Packagers can drop it.
- **`--user` and a profile's own username are no longer overridden by
  the top-level `[credentials]`.** If the configuration had a top-level
  `[credentials]` section (the setup wizard writes one), its account was
  used for every connection, so a profile for a second organisation
  logged in with the first organisation's user name, password and TOTP.
  The top-level account is now only used when no other user is given.
  Connecting to a named profile also no longer replaces an existing top-level
  `[credentials]` after a password prompt. If you relied on the old
  behaviour, remove the `username` from the profile or drop `--user`.

### Fixed

- **A stored TOTP secret is no longer deleted when a code cannot be
  computed (#70).** pyotp 2.12.0 to 2.12.2 reject secrets shorter than
  112 bits, which includes the 16-character (80-bit) secrets Microsoft
  Entra ID hands out. openconnect-saml treated that rejection as a
  corrupt secret and removed it from the keyring, then pressed "Verify"
  with an empty code. The secret now always stays in the keyring; an
  unusable one is reported with an error and the login continues without
  a code. Leaving the "TOTP secret" prompt empty still disables TOTP for
  the account (`totp_source = "none"`), but no longer deletes anything.
  **If your secret was deleted by 0.25.0 or earlier, run once with
  `--totp-source local` and enter it again at the prompt**; it cannot
  be recovered from the keyring.
- TOTP codes are now computed by openconnect-saml itself (RFC 6238,
  standard library), so secrets of any length the identity provider
  issues keep working, and secrets pasted with spaces are accepted.
- **Qt browser no longer crashes with `--proxy` or when the identity
  provider opens a popup window (#58).** PyQt6 only exposes enum members
  under their enum type; `QNetworkProxy.HttpProxy`,
  `QNetworkProxy.Socks5Proxy`, `QWebEnginePage.WebDialog` and
  `QSizePolicy.Minimum` raised `AttributeError` in the browser
  subprocess. All four now use the scoped names, which every supported
  PyQt6 (6.7 and newer) provides. Thanks to @salty-flower for the
  analysis.
- **`--route` / `--no-route` (and `routes` / `no_routes` in profiles)
  work now (#59).** They were passed to `openconnect` as `--route` and
  `--no-route`, options it does not have, so every connection with
  routes failed with "unrecognized option". Routes now reach the
  `vpnc-script` through `openconnect --script`, as `CISCO_SPLIT_INC_*` /
  `CISCO_SPLIT_EXC_*` variables. IPv6 networks are accepted, invalid
  networks are rejected before `openconnect` starts, and a `--script`
  you pass yourself is kept. Needs the `vpnc-script` to be installed;
  not supported on Windows. See `docs/networking.md`.
- **A failed TLS handshake is no longer reported as a certificate
  problem (#63).** `SSLV3_ALERT_HANDSHAKE_FAILURE` and similar errors
  were answered with the advice to use `--no-cert-check`, which cannot
  help. The message now names `--ssl-legacy`, and `doctor` gives the
  same hint.
- **`--ssl-legacy` now also allows legacy cipher suites** (RSA key
  exchange, SHA-1 MACs) during the SAML auth phase, not only legacy
  renegotiation. Gateways that offer nothing else failed the handshake
  even with the option set.
- `--ssl-legacy` together with `--no-cert-check` no longer crashes with
  "Cannot set verify_mode to CERT_NONE when check_hostname is enabled".
- The help text of `--ssl-legacy` claimed it was forwarded to
  `openconnect` as `--allow-insecure-crypto`. It never was; the text now
  says so and how to pass that option yourself.
- **`--detach` no longer fails silently when `sudo` needs a password
  (#62).** The detached `openconnect` was started in a new session with
  its output discarded, where `sudo` has no terminal to ask on, so
  `connect --detach` returned 0 without a tunnel. openconnect-saml now
  checks first whether `sudo`/`doas` can start `openconnect` without a
  password. If not, the password is asked for on the terminal,
  `openconnect` goes to the background by itself once the tunnel is up,
  and a failed start is reported with a non-zero exit code. Setups with
  a `NOPASSWD` rule behave as before. A VPN started this way runs as
  root, so `disconnect` cannot stop it and prints the `sudo kill PID`
  command instead. The approach (`openconnect --background` without a
  new session) is the one @universetraveller proposed in #69.
- `disconnect` no longer forgets a session it is not allowed to stop
  and no longer answers "No active session" in that case.
- **A configuration file that cannot be read is no longer overwritten
  without a trace.** If `config.toml` had a syntax error or a key this
  version does not know (for example after a downgrade), it was ignored
  and the next successful login replaced it with defaults, losing all
  profiles. The file is now kept next to the new one as
  `config.toml.unreadable`; fix it and move it back to restore your
  settings.
- The configuration file is written to a temporary file and moved into
  place, so an error while saving can no longer leave it truncated.
- **`connect --detach` no longer tears the session down the moment it
  returns.** With `--detach`, a kill switch enabled by `--kill-switch`
  was removed again as soon as the VPN was in the background, the
  `on_disconnect` hook and the "disconnected" notification fired at
  connect time, and the history entry was closed. All of this is now
  left alone while the detached VPN runs. Note: `disconnect` does not
  remove a kill switch; run `openconnect-saml killswitch disable` after
  disconnecting a detached session that was started with `--kill-switch`.
  `on_disconnect` is not run for detached sessions.
- `--reconnect` now passes the client certificate (`--cert`,
  `--cert-key`, or the profile's) and `--no-cert-check` on to
  `openconnect`. Profiles that need a client certificate failed in
  reconnect mode, which the systemd service always uses.
- Qt browser: when no TOTP code (or other credential) is available, the
  login field is left alone. It was overwritten with an empty value once
  a second, so a code could not be typed by hand.

## [0.25.0] – 2026-05-26

Tagged but never published to PyPI or the AUR. Use 0.26.0.

### Security

- **Auth request/response bodies are no longer logged verbatim at
  DEBUG.** `authenticator.py` logged the full SAML auth init/finish
  bodies at DEBUG; the finish request embeds the SSO token and the
  finish response carries the VPN **session token**, so running with
  `--log-level DEBUG` (common when troubleshooting) wrote a replayable
  credential to stderr / log files. Both steps now log only a
  non-sensitive breadcrumb (HTTP status + byte size).

### Added

- **`--chrome-executable PATH`** - drive a specific installed
  Chromium / Chrome / Edge binary with `--browser chrome` instead of
  downloading Playwright's ~150 MB bundled Chromium. This is the only
  way to use a plain distro `chromium` (e.g. `/usr/bin/chromium`),
  because Playwright has no `chromium` *channel* - `--chrome-channel`
  can only select Google Chrome / Edge. Also the practical path for
  FIDO2 hardware-key MFA on systems where `--browser qt` can't drive
  WebUSB: a real system Chromium ships WebUSB enabled. Closes #39 and
  resolves the last actionable part of #24. Takes precedence over
  `--chrome-channel`; the path is validated up front with an actionable
  error instead of a dense Playwright traceback.
- **Shell completion for `--chrome-channel` and `--chrome-executable`**
  (bash, zsh, fish) - `--chrome-channel` was previously missing from the
  completion scripts entirely.

### Fixed

- A missing program now gives a clear message instead of a
  traceback:
  `killswitch` when `iptables` is missing; the `service` subcommand
  when `systemctl` is missing (Windows / minimal containers); the
  headless `--auth-script` when the script path doesn't exist; and
  `run_openconnect` when the `openconnect` binary itself isn't on PATH
  (clear message + exit code 20).
- **`config import` now validates** the merged config before
  overwriting the existing one (a comment promised this but the code
  skipped it) - a corrupt import can no longer clobber a working config.
- **NetworkManager export** strips newlines from `username` / `user_group`
  so they can't inject arbitrary INI sections into the `.nmconnection`.
- **`history` export** handles unwritable destinations with a clean
  error + non-zero exit instead of an `OSError` traceback.
- **FIDO2 base64url padding** made standards-correct
  (`'=' * (-len(s) % 4)`) for all residue classes.
- **`interactive_tui` no longer crashes on import on Windows** -
  `termios`/`tty` are now lazy/guarded, with a clear "requires a POSIX
  terminal" message and a pointer to `status [--watch] [--json]`.

### Changed

- **Clearer diagnostics & UX** - `doctor` detects a system browser and
  suggests `--chrome-executable`, with sharper keyring / libfido2 /
  openconnect install hints; `setup` wizard gained step labels, clearer
  prompts and URL-scheme stripping; TUI status wording improved.

## [0.24.5] – 2026-05-06

### Added

- **`--totp-source prompt`** - interactive 6-digit-code prompt at
  every connect, with **nothing stored** to the keyring or config.
  Useful for users who'd rather type the code from their phone
  authenticator app every time than persist a TOTP secret on the
  machine. Stdin not-a-TTY is supported (one line from the pipe),
  so scripted runs can pipe a one-shot code in. New section in
  `docs/authentication.md` explaining the storage model
  (TOTP = secret + time, only the secret is stored, code is recomputed
  per RFC 6238) so the difference between `local` and `prompt` is
  clearer.

## [0.24.4] – 2026-05-06

### Changed

- **`--no-sudo`, `--csd-wrapper` and `--ssl-legacy` now have help
  text.** All three Connection-options flags previously had no
  `help=` argument, so they were invisible in
  `openconnect-saml --help` and users had to dig through the
  source to find them. Triggered by #41 - user couldn't find
  `--no-sudo` and asked for the feature it already provides. No
  behaviour change.

## [0.24.3] – 2026-05-06

### Changed

- **Friendlier "Playwright is not installed" error.** When
  `--browser chrome` runs without the `playwright` Python module
  available, the wrapper now points at both `pip install
  'openconnect-saml[chrome]'` *and* AUR's `python-playwright`,
  with a warning that the bare `aur/playwright` package is the
  Node.js library and won't satisfy `import playwright`. Triggered
  by #39 - Arch user installed the wrong AUR package because the
  naming intuition is "pip's `foo` ↔ AUR's `python-foo`" and got
  the same ImportError.

## [0.24.2] – 2026-05-06

Documentation + AUR packaging follow-ups on top of v0.24.1. No code
changes to the runtime - same wheel as v0.24.1 plus updated docs and
a regenerated AUR `PKGBUILD` / `.SRCINFO`.

### Docs

- `docs/authentication.md` distinguishes between distro and PyPI Qt
  builds for FIDO2 hardware keys: PyPI's `PyQt6-WebEngine` is
  confirmed broken (WebUSB stripped at compile time, #24), but
  distro `qt6-webengine` packages (Arch, Debian, Fedora, …) build
  from upstream Qt sources and may have WebUSB enabled. Marked as
  **unverified, please test and report on #24** - replaces the
  earlier blanket "use --browser chrome" recommendation with one
  that depends on how the user installed.
- New caveat in the `--chrome-channel` section: Playwright doesn't
  expose a `chromium` channel, so plain `pacman -S chromium` users
  can't skip the Playwright download via the new flag. Two
  workarounds documented (AUR `google-chrome`, or just run
  `playwright install chromium` once).

### Packaging

- AUR `PKGBUILD` is now regenerated from scratch by
  `aur-publish.yml` on every release, instead of being
  sed-patched. That eliminates the drift risk between `PKGBUILD`
  and `.SRCINFO` (deps used to live in two places).
- New `optdepends` in the AUR package:
  - `python-rich` - rich-formatted output for the `status` and
    interactive `tui` subcommands (without it, both fall back to
    plain text).
  - `python-playwright` - required for `--browser chrome` backend
    (run `playwright install chromium` after install).
  - `python-fido2` - hardware-key (Yubikey / Nitrokey) auth in
    `--browser headless` mode.
  - `keepassxc`, `bitwarden-cli`, `1password-cli`, `pass`,
    `pass-otp` - TOTP-source backends, only needed if the user
    actually uses the matching `--totp-source`.

## [0.24.1] – 2026-05-06

### Added

- **`--chrome-channel CHANNEL` flag.** When using `--browser chrome`,
  pick a system-installed Chrome / Edge instead of letting Playwright
  download its bundled Chromium (~150 MB). Valid values: `chrome`,
  `chrome-beta`, `chrome-dev`, `chrome-canary`, `msedge`, `msedge-beta`,
  `msedge-dev`, `msedge-canary`. Default unchanged (Playwright bundled
  Chromium). Closes the request from #24 to reuse already-installed
  browsers.

### Docs

- `docs/authentication.md` calls out that **`--browser qt` cannot
  drive FIDO2 hardware-key MFA on PyPI installations**. The PyPI
  `PyQt6-WebEngine` wheel ships Chromium with WebUSB compiled out
  entirely, so `navigator.credentials.get()` for USB security keys
  is silently rejected before WebAuthn ever fires (root cause for
  #24's "Yubikey LED never blinks" symptom). Recommends `--browser
  chrome` (with optional `--chrome-channel` for system Chrome) or
  `--auth-script` as the supported FIDO2 paths.

### CI

- Pipeline action bumps validated end-to-end via the new
  `workflow_dispatch`-triggerable `release.yml` / `publish.yml`:
  `astral-sh/setup-uv@v7` (was v4), `actions/download-artifact@v8`
  (was v4). Closes Dependabot #34 + #32 in favour of #36.

## [0.24.0] – 2026-05-06

A maintenance + features release: two new authentication
backends (KeePassXC TOTP, experimental ADFS / WS-Trust scripted
flow), an mkdocs-material site, contributor docs (CONTRIBUTING,
CODE_OF_CONDUCT), changelog entries for older releases, pre-commit
and Dependabot. No breaking changes.

### Added

- **Federated Microsoft Entra (ADFS / WS-Trust 2005) scripted flow.**
  Closes the federated half of the Entra path that was bailing out
  with a clean error since v0.22.4. When `GetCredentialType` reports
  `FederationRedirectUrl`, the wrapper now:
  1. Hits Microsoft realm-discovery (`getuserrealm.srf`) to find the
     tenant's WS-Trust 2005 endpoint;
  2. POSTs a SOAP envelope (UsernameToken with the user's password)
     to that endpoint;
  3. Extracts the SAML 1.1 assertion from the RSTR;
  4. Wraps it in a `wresult` POST to `login.microsoftonline.com/login.srf`
     so MS issues federated-auth cookies;
  5. Picks up the regular post-password page, which carries the
     SAMLResponse form bound for the SP / Cisco gateway.

  Marked **experimental** - the flow is well-spec'd but we don't have
  a federated test tenant in CI, so the first real-world failure
  will surface in a user issue. Logs a clear startup warning and
  recommends `--browser chrome` as the fallback. All POST targets
  (realm-discovery, WS-Trust endpoint, login.srf) are checked
  against `--allowed-hosts`. Password is XML-escaped in the SOAP
  body.

- **KeePassXC TOTP provider** (`--totp-source keepassxc`). Reads
  the OTP from a `.kdbx` database via `keepassxc-cli show -a TOTP`.
  New flags: `--keepassxc-db PATH`, `--keepassxc-entry NAME`,
  `--keepassxc-keyfile PATH` (optional). Database password comes
  from `KEEPASSXC_DB_PASSWORD` env var (preferred for unattended
  runs) or an interactive `getpass` prompt; never on argv.
  Profile-persistable as `[keepassxc]` config section.

### Docs / Project hygiene

- New `CONTRIBUTING.md` (dev setup, issue/PR conventions, release
  policy = main + tags / no per-version branches, project
  layout walkthrough).
- New `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1, by reference).
- README "Credits" expanded to thank named contributors from recent
  issues and PRs.
- mkdocs-material site at `mkdocs.yml` + `.github/workflows/docs.yml`
  rebuilds + deploys to GitHub Pages on every push to main that
  touches `docs/`.
- Backfilled CHANGELOG entries for v0.1.0 through v0.7.1 from the
  per-tag git log so every released version has notes.

## [0.23.0] – 2026-05-05

### Added

- **External authentication script (`--auth-script PATH`, also a
  per-profile `auth_script` field).** When set, the wrapper hands
  the SAML phase off to your script: the script gets
  `<login_url> <token_cookie_name> <username>` on argv with the
  password on stdin, must print the SSO token to stdout, and gets
  `--timeout` seconds to do so. Useful for IdPs the built-in
  scripted flow can't drive (in-house SSO, ADFS / WS-Trust, bespoke
  MFA). The subprocess only inherits `PATH` and `HOME` - anything
  else has to be set explicitly inside the script. When `auth_script`
  is read from a profile config (vs CLI) the wrapper logs a
  `WARNING` so a malicious config edit can't silently inject
  code-execution under sudo. Thanks @derkarnold for #29.

## [0.22.5] – 2026-05-05

### Diagnostic

- **`--browser qt --log-level DEBUG` now traces the WebAuthn surface**
  (#24 follow-up). The v0.21.0 fix unblocked the slot-signature crash
  on Qt 6.11+, but the follow-up report shows `webAuthUxRequested`
  still never fires for some users when DUO asks for a security key
  - Yubikey/Nitrokey LEDs don't blink. Existing logging was silent
  on why. v0.22.5 wires four new diagnostic streams behind
  `--log-level DEBUG`:

  - Every JavaScript ``console.log/warn/error`` from the IdP page,
    so DUO's WebAuthn capability detection (`credentials.create`
    availability, feature-flag checks, …) is visible.
  - ``featurePermissionRequested`` for Geolocation / Mic / Camera /
    Notifications.
  - ``selectClientCertificate`` (some IdPs route key auth via it).
  - Every ``urlChanged``, including hash-fragment redirects that
    ``loadFinished`` alone misses.

  Plus a startup `libfido2` availability probe - on Linux,
  QtWebEngine delegates the actual hardware-key ceremony to libfido2,
  and missing libfido2 / udev rules is a common silent reason
  WebAuthn never reaches the key. If the lib isn't found we log a
  clear warning naming the distro package + ``/dev/hidraw*``
  permission requirement.

  No behaviour change for non-debug runs.

## [0.22.4] – 2026-05-04

### Added

- **Console-only Microsoft Entra ID / Azure AD login** - closes the
  follow-up half of #19. The original cert-verification half was
  already fixed in v0.22.0 + v0.22.2; the reporter then asked
  whether *fully* console-based VPN bring-up was planned for MS365
  SSO. It is now: when the IdP is Entra
  (`login.microsoftonline.com` and friends) the headless
  authenticator drives Microsoft's multi-step login protocol
  directly via HTTPS POSTs: `GetCredentialType` → password →
  MFA / TOTP → KMSI ("Stay signed in?") → SAMLResponse. No browser
  binary, no DISPLAY, no callback server. Works for tenants that
  accept username + password + TOTP. Tenants that mandate FIDO2 /
  phone-push / conditional-access surface a clear
  `HeadlessAuthError` pointing at `--browser chrome` instead (which
  also runs Chromium headless via Playwright - no DISPLAY needed),
  since those flows can't be scripted from a pure-HTTP path. Every
  Entra POST target is checked against `--allowed-hosts` before
  credentials or the SAMLResponse leave the process.
- **Friendlier `--browser chrome` startup error** when the Chromium
  binary is missing (extras installed but `playwright install
  chromium` was skipped).

### CI

- **Integration tests skip on Windows.** They drive long-lived
  subprocess + mock-HTTPS-server interactions that flaked
  intermittently on the Windows GHA runner (slower TIME_WAIT, mock
  gateway thread shutdown timing). Two consecutive identical CI runs
  on the v0.22.3 commit produced one green and one red Windows job -
  the latter held the PyPI publish back. Linux + macOS still cover
  the integration suite, plus all unit tests run on Windows.

### Notes

- v0.22.3 made it to GitHub Releases + AUR but **not** to PyPI: the
  `publish.yml` gate flaked on Windows even though the identical
  `release.yml` gate on the same commit was green. Skipping
  integration tests on Windows in this release removes that flake
  vector going forward.


## [0.22.3] – 2026-05-01

### Fixed (Windows)

- **`UnicodeEncodeError` on `cp1252` console** - Windows defaults
  stdout/stderr to the active console codepage (typically cp1252),
  which can't encode the `→` / `✓` / `✗` glyphs we use in CLI output
  (`profiles add`, `config validate`, etc.). A bare `print(...)`
  containing one of those crashed the whole command on a Windows
  console. The CLI entry point now reconfigures stdout/stderr to
  UTF-8 with `errors="replace"` on Windows.
- **`getpass.getpass` blocked on Windows when stdin was piped** -
  on Windows `getpass.getpass` reads from the console handle
  (``msvcrt.getwch``), not from `sys.stdin`. Subprocess-driven runs
  (CI, scripts, ``run`` mode) that supply a password via stdin
  blocked forever waiting for console input. New `_read_password()`
  helper in app.py uses `sys.stdin.readline` when stdin isn't a
  TTY and `getpass` otherwise.
- **`_pid_alive` raised `OSError [WinError 87]` for stale PIDs** -
  on Windows `os.kill(missing_pid, 0)` raises a generic `OSError`
  instead of `ProcessLookupError`. We now catch the bare `OSError`
  and treat it as "not alive" so stale session records get pruned
  cleanly instead of propagating the error up.
- **`sessions.kill()` crashed on Windows when the SIGTERM grace period
  expired** - the escalation step did `os.kill(pid, signal.SIGKILL)`,
  but `signal.SIGKILL` doesn't exist on Windows (`AttributeError`).
  The function now uses `getattr(signal, "SIGKILL", None)` and skips
  the escalation on platforms without it. Windows' `SIGTERM` is
  already an unconditional `TerminateProcess`, so skipping the
  escalation matches existing runtime behaviour.
- **`profiles add` wizard prompted in subprocess-driven test runs** -
  `is_interactive = sys.stdin.isatty()` returned `True` on Windows
  even for an inherited `subprocess.DEVNULL` / nul stdin, so the
  wizard fired and EOF'd. Tightened to
  `sys.stdin.isatty() and sys.stdout.isatty()`: scripted callers
  always capture stdout (so isatty=False) and real users at a
  terminal don't.
- **`cryptography` is now an explicit `[dev]` extra** - the encrypted
  backup tests and the integration mock gateway both lazy-import
  `cryptography`. On most Linux setups it arrives transitively via
  other deps, but on Windows the dep tree didn't pull it in, so
  ~12 tests failed with `ModuleNotFoundError`. Now declared.

### CI

- **Windows job (`test (windows-latest, 3.12)`) now also routes
  pytest output through `tee pytest-output.txt` with
  `set -o pipefail`** and sets `PYTHONIOENCODING=utf-8`. Without
  that the cp1252 default codepage tripped pytest/coverage during
  the terminal report on Windows runners. Linux/macOS jobs are
  unaffected.

### Notes

- v0.22.2 was tagged but never reached PyPI / AUR - the release gate
  added in v0.22.2 caught the Windows matrix failure and held back
  every downstream job (`build`, `publish`, `Create GitHub Release`,
  `Trigger AUR update` all `skipped`). v0.22.3 is what actually
  ships the v0.22.2 changes (issue #19 follow-up) plus the Windows
  fixes above.

## [0.22.2] – 2026-05-01

### Fixed

- **Wrapper-only flags placed after `--` were silently forwarded to
  openconnect (#19)** - `openconnect-saml connect work --reconnect --
  --no-cert-check` looked like it should disable cert verification
  for the wrapper, but the `--` made argparse stop and the flag ended
  up appended to openconnect's argv (where it doesn't exist). The
  wrapper-side TLS verify still fired and the user saw
  `CERTIFICATE_VERIFY_FAILED`. We now hoist `--no-cert-check`,
  `--ssl-legacy`, `--reconnect`, `--background`, `--allowed-hosts`,
  `--on-error`, and `--wait` back onto the wrapper when they appear
  in the openconnect-args list, with a stderr warning explaining
  the corrected placement. Genuinely-openconnect flags
  (`--no-dtls`, `--script`, ...) are unchanged.
- **`requests.exceptions.SSLError` in the SAML phase now logs a
  helpful hint** pointing at `--no-cert-check` instead of letting
  the bare TLS traceback bubble up. The cert hash is still pinned
  via openconnect's `--servercert`, so the bypass only affects the
  requests-side handshake.

## [0.22.1] – 2026-04-30

### Fixed

- **`connect PROFILE --reconnect` (and other known flags) was forwarded
  to `openconnect`** - the `openconnect_args` positional used
  `argparse.REMAINDER`, which is greedy and swallows known flags placed
  *after* the profile name. `--reconnect` was prefix-matched as
  `openconnect --reconnect-timeout`, ate the server URL as its value,
  and openconnect bailed out with `No server specified`. Replaced with
  `parse_known_args`, so known flags are parsed and only truly-unknown
  args (everything after `--`, or anything argparse can't claim) are
  forwarded. Surfaced by a real-world test against `univpn.uni-graz.at`.
- **Empty TOTP input caused a forever re-prompt loop** - hitting Enter
  at the `TOTP secret (leave blank if not required)` prompt stored the
  empty string in keyring. `pyotp` then logged
  `Non-base32 digit found` on every reconnect, and the prompt came
  back. Now an empty answer sets `totp_source = "none"` and clears the
  stale entry from keyring, so the opt-out is remembered. The keyring
  side also auto-purges any pre-existing corrupt secret on first read
  (#143 follow-up).
- **`openconnect-saml tui` on Arch suggested the wrong install
  command** - the error said `pip install openconnect-saml[tui]`, but
  Arch users install `python-rich` from pacman. The hint is now
  distro-aware (Arch / Debian-Ubuntu / Fedora-RHEL) via `/etc/os-release`
  and falls back to the pip command otherwise.

## [0.22.0] – 2026-04-30

### Fixed

- **`--no-cert-check` had no effect on most Linux distros (#19 redux)** -
  setting `session.verify = False` is silently overridden by the
  `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` env vars (which most distros
  set by default). Now we also flip `session.trust_env = False` when
  the user opts out of cert verification, so the flag actually works.
  Affects both the SAML auth session and the headless authenticator.
- **`profiles add` aborted in non-interactive runs** - the wizard
  prompted for `username` / `user_group` whenever they weren't on the
  command line, even with no controlling TTY. The prompt would receive
  EOF and exit. Now we only prompt when stdin is a TTY, and require
  `--server` explicitly otherwise. Restores CI / scripting use.
- **`openconnect-saml --quiet status` (and other global-flag-then-
  subcommand combinations) misclassified as legacy mode** - argparse
  ran the legacy connect dispatcher and bailed on missing `--server`.
  The legacy detector now skips past `--config FILE`, `--quiet`,
  `--check` before deciding.

### Added

- **End-to-end integration test harness** (`tests/integration/`) - an
  in-process mock Cisco AnyConnect gateway + SAML IdP on a single
  HTTPS origin (self-signed cert generated at runtime) lets the test
  suite drive the real CLI through the full auth flow. 38 new
  integration tests (706 total) covering auth → cookie roundtrip,
  profile lifecycle, sessions / disconnect / groups / history /
  doctor / migrate, and `--no-cert-check` against a real self-signed
  cert. The three bugs above were all surfaced by this harness.
- **Documentation completion pass** - every CLI surface added in
  v0.8.2–v0.21.0 is now documented under `docs/` (cli-reference,
  operations, networking, profiles, configuration, authentication,
  diagnostics). Previously-undocumented: `profiles copy`,
  `profiles set`, `--no-cert-check`, `--allowed-hosts`, `--on-error`,
  `--auth-only`, `--background`, `--wait`, `config import`,
  `config diff`, `groups rename`, `setup --advanced`,
  `--version --check`, `service install --user`, `run`,
  `history export`, `--cert` / `--cert-key`, `schema_version`.

### Notes

- This release is bug-fix-only on the runtime side; behaviour for
  previously-working invocations is unchanged. The fixes restore
  flags that were broken for at least one common scenario each.

## [0.21.0] – 2026-04-30

### Fixed

- **Qt browser regression in v0.8.2 (#24)** - the WebAuthn UX handler
  was decorated with ``@pyqtSlot(object)``, which PyQt6 6.11+ rejects
  with `TypeError: decorated slot has no signature compatible with
  webAuthUxRequested(QWebEngineWebAuthUxRequest*)`. This broke
  `--browser qt` mode entirely on modern PyQt builds, regardless of
  whether WebAuthn was involved. The decorator is now removed so
  PyQt accepts the slot without strict signature matching, and the
  `userNames` property is read both as a callable and as an attribute
  for cross-version compatibility.
- Diagnosis credit: [@salty-flower](https://github.com/salty-flower) on #24.

### Added

- **`--on-error CMD` hook** - runs a command if authentication or
  connect fails. The exit code is exposed to the hook via the `RC`
  environment variable (e.g.
  `--on-error 'curl -X POST -d "vpn failed: $RC" ...'`). Useful for
  alerting / monitoring integrations.
- **`groups rename OLD NEW`** - round out the group-management API.
  Symmetric with `profiles rename`.

### Notes

- This release is pure-additive *plus* the regression fix. Users on
  v0.8.2–v0.20.0 with `--browser qt` and PyQt6 ≥ 6.11 should
  upgrade - the previous releases would raise the slot-signature
  error before the browser even loaded.

## [0.20.0] – 2026-04-30

### Added

- **`profiles copy SRC DST`** - duplicate a saved profile under a new
  name. ``--force`` overwrites an existing target.
- **`config import FILE`** - merge another TOML config into the
  active one. By default existing keys win (keeps your overrides
  safe); ``--force`` lets the incoming file replace them. Dicts are
  merged recursively, lists/scalars wholesale.
- **`service install --user`** (and the rest of the `service` actions)
  - install per-user systemd units under
  ``~/.config/systemd/user/`` and manage them with `systemctl --user`.
  No `sudo` required. Existing system-unit deployments are
  auto-detected so you don't have to remember which mode you used.
- **`--no-cert-check`** - disables TLS verification for the SAML
  auth phase (and passes `--no-system-trust` through to openconnect).
  Closes the gap that left issue #19 reachable.
- **`--allowed-hosts HOST,HOST,...`** for headless mode - explicit
  hostname whitelist for the redirect chain (supports `*.suffix`
  globs). The gateway and login URL hosts are auto-allowed; any
  redirect off that path is refused with a clear `HeadlessAuthError`.
  Closes the long-open #11 security gap.
- **`schema_version` bumped to 2** - first real migration in the
  framework. ``profiles migrate`` adds `schema_version = 2` to
  configs that don't have it; existing v1 configs continue to load
  unchanged.

### Notes

- All additions are pure-additive. Existing CLI flags, configs, and
  workflows continue to work without changes. No new runtime
  dependencies.

## [0.19.0] – 2026-04-30

### Added

- **`run PROFILE -- COMMAND ARGS`** - transient session subcommand:
  brings the profile up in detached mode, waits for the tunnel,
  runs `COMMAND` with `ARGS` in the foreground, and tears the
  tunnel down on exit. Useful for one-shot tasks that need the VPN:
  ```bash
  openconnect-saml run work -- curl https://internal.example.com
  openconnect-saml run --wait 30 work -- ssh prod.internal
  ```
- **`history export`** - write the connection history to CSV or JSON
  (`--format csv|json`, `-o FILE` for output, stdout otherwise).
  CSV columns: timestamp, event, profile, user, server,
  duration_seconds, message - directly importable into spreadsheets
  or BI tools.
- **`config validate` checks external TOTP binaries** - when a
  profile uses `totp_source = 1password / bitwarden / pass`, the
  validator now warns if the corresponding `op` / `bw` / `pass`
  binary isn't on PATH, so misconfigurations surface before the
  first connect attempt rather than during one.
- **Kill-switch state in status** - the `status` command's plain,
  rich, and JSON outputs now include a `kill_switch` field. When
  active, the rich/plain renderers show a bold-red `ACTIVE` row.

### Notes

- All additions are pure-additive; no behaviour changes for users
  who don't opt in to the new flags. No new runtime dependencies.

## [0.18.0] – 2026-04-30

### Added

- **`NO_COLOR` support** - when the env var is set (any value, per
  https://no-color.org) or stdout isn't a TTY, `doctor` and the plain
  `status` renderer fall back to ASCII glyphs (`OK` / `FAIL` / `--`)
  instead of UTF-8 symbols. Easier to grep, friendlier for log
  collectors and CI.
- **`connect --background`** - alias for `--detach`. Same semantics,
  the more obvious spelling for new users.
- **`connect --wait SECONDS`** - when used with `--detach`, blocks
  the supervisor for up to `SECONDS` until the tunnel interface
  appears. Useful in scripts that need the VPN actually up before
  proceeding (e.g. ``openconnect-saml connect work --detach --wait 30``).
- **`config diff FILE`** - produces a redacted unified diff between
  the active config and another TOML file. Secrets are stripped on
  both sides before diffing, so it's safe to share the output for
  troubleshooting.
- **`setup --advanced`** - adds prompts for client certificate path,
  on-connect / on-disconnect hooks, and a per-profile kill-switch
  flag. The default (non-advanced) wizard is unchanged for
  beginners.
- **`doctor` reports active sessions** - new "Active sessions" check
  shows how many recorded VPN sessions are currently live, with the
  profile names listed.

### Notes

- All additions are pure UX / scripting wins; no behaviour changes
  for users who don't opt in to the new flags. No new runtime
  dependencies.

## [0.17.0] – 2026-04-30

### Added

- **`profiles set NAME FIELD VALUE`** - programmatic, scriptable
  field editor for saved profiles. No editor invocation required:

  ```bash
  openconnect-saml profiles set work browser chrome
  openconnect-saml profiles set work notify true
  openconnect-saml profiles set work cert ~/certs/work.pem
  openconnect-saml profiles set work username alice@example.com
  openconnect-saml profiles set work browser ""        # clear override
  ```

  Allowed fields: `server`, `user_group`, `name`, `browser`, `notify`,
  `on_connect`, `on_disconnect`, `cert`, `cert_key`, `username`,
  `totp_source`. Booleans accept `true|false|yes|no|1|0|on|off`.
  Empty value clears optional fields.

### Notes

- Pure-additive UX release - no behaviour changes for existing
  workflows. Useful primarily in CI / automation scripts where
  `config edit` (which spawns `$EDITOR`) is impractical.

## [0.16.0] – 2026-04-30

### Added

- **`history show` filters** - three new flags for slicing the
  connection log:
  - `--filter PROFILE` keeps only events for the named profile
  - `--event {connected,disconnected,reconnecting,error}`
    keeps only the chosen event type
  - `--since WHEN` drops entries older than `WHEN` (ISO 8601
    timestamp, or relative phrase like ``"1 day ago"`` /
    ``"30 minutes ago"``)
  Filters compose; `--limit` applies after filtering. Works with
  the existing `--json` output.

### Notes

- Pure-additive UX release. Existing `history show` invocations
  behave unchanged when no filter flag is passed.

## [0.15.0] – 2026-04-30

### Added

- **`--version --check`** - opt-in PyPI lookup that surfaces a hint
  when a newer release is available. Best-effort with a 3-second
  timeout; never blocks normal startup. Plain `--version` still
  works exactly as before.
- **First-run hint** - running an interactive command on a system
  with no profiles configured prints a one-line "Looks like
  this is your first run - try `openconnect-saml setup`" reminder.
  Skipped on non-TTYs and for `setup` / `completion` / `doctor` /
  `config` / `--version`.
- **`--auth-only`** - friendly alias for `--authenticate shell`,
  the most-used auth-only invocation. Useful for CI / scripts that
  just want to print the cookie and exit.

### Notes

- Pure UX release. No new runtime dependencies, no behaviour changes
  for users who don't opt in to the new flags.
- Network requests for `--version --check` go to
  `https://pypi.org/pypi/openconnect-saml/json` and respect a 3s
  timeout. Failure is silent - offline use is unaffected.

## [0.14.0] – 2026-04-30

### Added

- **Client-certificate authentication** - `--cert FILE` and
  `--cert-key FILE` flags. Profiles also gain `cert` and `cert_key`
  fields under `[profiles.<name>]` so each VPN can carry its own
  client cert. The paths are passed through to openconnect as
  `--certificate` / `--sslkey`. Tilde expansion happens at use time
  so `~/certs/work.pem` works as expected.
- **Encrypted profile backups** - `profiles export --format encrypted`
  produces a passphrase-protected file (Fernet AES-128-CBC + HMAC,
  PBKDF2-SHA256 with 480 000 iterations and a per-file random salt).
  The corresponding `profiles import FILE` autodetects the
  ``OPENCONNECT_SAML_BACKUP`` magic header and prompts for the
  passphrase. No new runtime dependency - `cryptography` ships with
  `keyring`/`secretstorage` on Linux.

### Notes

- Pure-additive release. Existing JSON exports / imports continue to
  work; encrypted backups are interchangeable with JSON ones - the
  payload format is identical, only the on-disk representation
  differs.

## [0.13.0] – 2026-04-30

### Added

- **`-q` / `--quiet` global flag** - raises the log threshold to
  `WARNING` for the duration of an invocation. Suppresses
  informational output without forcing the user to remember
  `--log-level WARNING`. Explicit `--log-level ERROR` still wins.
- **"Did you mean…?" suggestions** - when `connect <profile>` or
  `disconnect <profile>` cannot find the requested name,
  Python's `difflib.get_close_matches` surfaces the three most
  similar candidates so typos are immediately fixable.
- **Setup wizard XML auto-discovery** - at startup, `setup` scans
  `/opt/cisco/anyconnect/profile`,
  `/opt/cisco/secureclient/anyconnect/profile`, and `~/.cisco/profile`
  for `.xml` profiles. If any are found, it offers to bulk-import
  them - same logic as `profiles import-xml` but pre-applied so new
  users don't have to know about that subcommand.
- **Shell completion** - the `bash` script now completes
  `disconnect`, `sessions`, `groups`, `history`, `killswitch`, and
  `config` subcommands and their actions / arguments. New hidden
  helpers `completion _groups` / `_sessions` feed dynamic name
  lists into bash / zsh / fish.

### Notes

- Pure-additive UX release. No new runtime dependencies, no
  behaviour changes for users not opting in to the new flags.

## [0.12.0] – 2026-04-30

### Added

- **`profiles import-xml FILE`** - bulk-import VPN profiles from an
  AnyConnect ``.xml`` profile file (the same format
  ``openconnect`` already reads from
  ``/opt/cisco/anyconnect/profile/*.xml``). Each ``HostEntry`` becomes
  one saved profile keyed by ``HostName``. ``--prefix STR`` namespaces
  the imports; ``--force`` overwrites existing profiles with the same
  name.

- **Profile groups** - `[profile_groups.<name>]` lists profile keys
  to connect / disconnect together:

  ```toml
  [profile_groups]
  work = ["vpn-eu", "vpn-us"]
  ```

  Or via CLI: `openconnect-saml groups add work vpn-eu vpn-us`. Then
  `openconnect-saml groups connect work` brings every member up in
  detached mode and `groups disconnect work` stops them all. Other
  actions: `groups list`, `groups remove`.

### Notes

- Pure-additive release; existing CLI flags, configs, and profiles
  continue to work unchanged.
- ``Config.profile_groups`` is a new top-level dict (default empty).
  Older tools loading the config see an empty dict if the field is
  absent, no migration required.

## [0.11.0] – 2026-04-30

### Added

- **Per-profile setting overrides** - `[profiles.<name>]` now accepts
  five optional fields that take precedence over the corresponding
  top-level config / CLI defaults:
  - `browser` - `qt` / `chrome` / `headless`
  - `notify` - `true` / `false`
  - `on_connect` / `on_disconnect` - shell command strings
  - `kill_switch` - full `[kill_switch]`-shaped subsection (per-profile
    enabled / allow_lan / ipv6 / dns_servers)

  When unset (default), behaviour is unchanged - top-level config or
  CLI flag wins. Resolution order is always **CLI > per-profile >
  top-level config**.

- **`profiles add --browser BACKEND` and `--notify`** - set those
  fields directly when creating a profile.

- **Config schema versioning** - new `schema_version = 1` field on the
  top-level `Config`. Future breaking changes bump this and surface a
  hint in `profiles migrate`. Existing configs without the field
  default to schema 1 transparently.

### Notes

- Pure-additive release; existing CLI flags, config files, and
  profiles continue to work unchanged.
- All overrides are stripped from `as_dict()` when ``None``, so saved
  configs don't grow noisy `<field> = ""` rows.

## [0.10.0] – 2026-04-30

### Added

- **Multi-session support** - connect to several VPN gateways
  simultaneously without juggling shells:
  - `connect --detach` daemonises the openconnect process after auth so
    `openconnect-saml` exits while the tunnel keeps running.
  - `disconnect [PROFILE]` stops a specific session by profile name;
    `disconnect --all` stops every active session at once.
  - `sessions list [--json]` enumerates every recorded live session
    (profile, pid, server, started_at). Stale records are pruned on
    read.
- **Session state file** - `$XDG_STATE_HOME/openconnect-saml/sessions/<profile>.json`
  (mode `0600`). Owned by the user, holds metadata only (profile name,
  server, username, pid, parent pid, start timestamp). Never any
  secrets.
- **Status / TUI / GUI now consume session records** - when one or
  more recorded sessions are live, `status` prefers the recorded
  metadata over `pgrep` output; falls back to pgrep when no record
  matches.

### Notes

- `connect --detach` requires sudo to be cached (or `NOPASSWD`) since
  the openconnect-saml supervisor process exits before openconnect
  finishes prompting. For interactive use, run plain `connect` and
  push it to the background with `Ctrl-Z` + `bg` if needed, or stick
  to `--reconnect` for long-running supervisor mode.
- All additions are opt-in / backwards-compatible. Existing CLI flags,
  config files, profiles, and history continue to work unchanged.

## [0.9.0] – 2026-04-29

### Added

- **Interactive TUI** - new `openconnect-saml tui` subcommand opens a
  full-screen, keyboard-driven terminal UI with:
  profile list (↑/↓ to select, Enter / `c` to connect), live status
  pane with traffic counters and rate, history view (`h`), refresh
  (`r`), disconnect (`d`), quit (`q`). Requires the `[tui]` extra
  (`rich`).
- **Expanded GUI** - `openconnect-saml gui` got a tabbed Tk interface:
  *Profiles* tab (list with full schema, Add / Edit / Delete dialogs,
  Connect / Disconnect, log pane), *Status* tab (live counters / rate
  refreshed every 2s), *History* tab (recent events refreshed every
  5s), and a global Browser-backend selector in the toolbar.
- **macOS kill-switch via `pf`** *(experimental)* - second backend for
  the existing `killswitch enable / disable / status` commands. Loads
  a self-contained pf anchor (`openconnect-saml-killswitch`) without
  touching `/etc/pf.conf`. Linux iptables behaviour is unchanged.
- **`profiles migrate` subcommand** - schema clean-ups for existing
  configs:
  - lift legacy `[default_profile]` into `[profiles.default]` so
    everything is multi-profile-aware
  - drop unused `[2fauth]` / `[bitwarden]` / `[1password]` / `[pass]`
    sections that no profile references anymore
  Dry-run by default; `--apply` persists changes.
- **`doctor --json`** - machine-readable diagnostics output for
  monitoring / scripting. Mirrors the exit-code logic of the
  human-readable variant (0 OK / 1 fail / 2 warn).
- **`status --watch` bandwidth rate** - TX / RX deltas computed
  between samples; surfaced as a new `Rate ↑/↓` row in plain / rich /
  JSON output.

### Changed

- **`app.py` TOTP-provider configuration extracted** into two
  testable helpers: `resolve_totp_source(args, credentials)` (pure)
  and `configure_totp_provider(args, cfg, credentials)` (mutating).
  The `_run` async function shrank by ~80 LoC and gained a new test
  module (`tests/test_totp_resolver.py`) covering every provider's
  CLI / config-fallback / missing-config path.

### Notes

- macOS pf backend is marked **experimental**; iptables remains the
  reference implementation. macOS users should still expect to test
  with `--browser chrome` for hardware-token flows since Qt-WebEngine
  on macOS sometimes builds without WebAuthn.
- All additions are opt-in / backwards-compatible. Existing
  CLI flags, config files, and saved profiles continue to work
  unchanged.

## [0.8.5] – 2026-04-29

### Changed

- **Documentation overhaul** - the previous 750-line README.md is now
  a 100-line landing page that links into a topic-per-file `docs/`
  reference. Eleven new files cover installation, browser backends,
  authentication / TOTP / FIDO2, profiles, networking (split-tunnel +
  kill-switch), operations (reconnect / systemd / status / history /
  notifications / hooks), configuration, diagnostics, the full CLI
  reference, contributor setup, and migration guides. No content was
  dropped; existing flows are easier to find. See [docs/README.md](docs/README.md)
  for the index.

### Notes

- Pure documentation release. No code, behaviour, or CLI surface
  changes; existing scripts, configs, and profiles continue to work
  unchanged.

## [0.8.4] – 2026-04-29

### Added

- **`--config FILE` global flag** - overrides the default XDG config
  path for the duration of one invocation. Also reads
  `OPENCONNECT_SAML_CONFIG` from the environment for non-interactive
  use (CI, multi-tenant setups, automated tests). Works with every
  subcommand and the legacy CLI form.
- **`status --json`** - machine-readable output for monitoring
  scripts / Prometheus exporters / dashboards. Emits a single JSON
  object per invocation with `connected`, `server`, `interface`, `ip`,
  `uptime`, `tx`, `rx`, `profile`, `user`, `reconnects`. Compatible
  with `--watch`.
- **`history stats` subcommand** - aggregates connect/disconnect
  events into a summary: total connections, total time online, mean
  session length, error count, profile usage breakdown, last-connect
  timestamp. Accepts `--json`. Uses the existing `history.jsonl`.
- **`doctor` SAML endpoint probe** - when `--server <host>` is
  provided, runs an HTTPS probe of the URL and verifies the response
  looks like an AnyConnect SAML page (200/302/303/307 or
  `Server: ... AnyConnect ...`). Catches misconfigured URLs (404 to
  the wrong path), TLS errors, and corporate proxies that intercept
  the gateway.

### Notes

- All additions are opt-in and backwards-compatible. Existing
  workflows continue to work without changes.
- The HTTP probe in `doctor` uses `requests` (already a core
  dependency); it follows redirects only when the server explicitly
  returns 3xx with a `Location` header.

## [0.8.3] – 2026-04-29

### Changed

- **Refactored `config.py`** - five near-identical `_convert_<provider>`
  helpers replaced with a single `_node_converter(cls)` factory; the
  TOML-key/Python-attr renaming (`2fauth` ↔ `twofauth`,
  `1password` ↔ `onepassword`, `pass` ↔ `pass_`) is now table-driven
  via `_TOML_KEY_ALIASES`, removing duplicated `from_dict` / `as_dict`
  bodies on `ProfileConfig` and `Config`. Behaviour is identical;
  the TOML serialization round-trips byte-for-byte.
- **Centralized XXE-safe XML parser** - `_make_safe_parser()` in
  `authenticator.py` and `profile.py` consolidated into
  `openconnect_saml.xml_utils.make_safe_parser()`. Same
  `resolve_entities=False`, `no_network=True` defaults.
- **GUI now respects the chosen browser backend** - the `gui` launcher
  no longer hardcodes `--browser chrome`; it offers a Browser dropdown
  (chrome / qt / headless) so users on platforms where Playwright is
  broken (e.g. Ubuntu 26.04, #22) can pick Qt or headless instead.
- **`logger.warn()` → `logger.warning()`** - replaced 16 deprecated
  calls across `app.py` and `browser/browser.py` so Python 3.14+
  doesn't emit `DeprecationWarning` at runtime.

### Fixed

- **AUR `.SRCINFO` generation** - the workflow used to write
  `sha256sums = SKIP` while `PKGBUILD` carried the real checksum, and
  emitted a non-existent `download = …` field. Now both files share the
  same `sha256` and `.SRCINFO` is produced in a single atomic commit
  alongside `PKGBUILD` (no more two-commit churn per release).
- **Windows test failure** - `test_export_nmconnection_to_file` asserted
  POSIX `0o600` mode bits; split into a portable test plus a
  POSIX-only test gated on `platform.system() != "Windows"`.

### Notes

- No CLI / config / profile-format changes; pure-internal release.
  Existing installs upgrade transparently.

## [0.8.2] – 2026-04-29

### Added

- **NetworkManager profile export (#22)** - `profiles export` now supports
  `--format nmconnection` to render a profile as a
  `.nmconnection` file compatible with the `network-manager-openconnect`
  plugin and the Ubuntu/GNOME VPN UI. UUIDs are derived from the profile
  name so re-exports overwrite the same connection in NM rather than
  duplicating it. Single profile → single file (or stdout); multiple
  profiles → write into a directory. Secrets are not written.
- **`--no-totp` / `--totp-source none` (#22)** - explicitly skip the
  interactive TOTP prompt for accounts that don't use TOTP. Saved into
  profiles by `setup` and `profiles add`, so subsequent `connect` runs
  no longer ask.
- **1Password & pass options in `setup` wizard** - the interactive setup
  wizard can now configure the 1Password and pass TOTP providers, not
  only `local`/`2fauth`/`bitwarden`/`none`.

### Fixed

- **Qt-mode hardware security keys (#24)** - Yubikey / Nitrokey / FIDO2
  keys now work with the Qt WebEngine browser. The `webAuthUxRequested`
  signal is wired to a UX handler that drives the SelectAccount /
  CollectPin / FinishTokenCollection / RequestFailed states. Requires
  Qt-WebEngine ≥ 6.7; older versions log a warning and recommend
  `--browser chrome`.
- **AUR publish workflow** - switched to `webfactory/ssh-agent`, which
  keeps the AUR signing key in memory instead of writing it to disk
  during the workflow run, and dropped debug output that exposed the
  key length and the first 50 characters of the key in CI logs.

### Changed

- `pyqt6` and `pyqt6-webengine` are now pinned to `>=6.7` (required for
  WebAuthn UX support). Existing installs continue to work, but FIDO2
  hardware-key flows in the Qt browser need the newer Qt.

## [0.8.1] – 2026-04-29

### Added

- Minimal `openconnect-saml gui` profile launcher for selecting saved profiles, connecting, disconnecting, and viewing process output.
- Chrome MFA diagnostics for push/number-challenge pages.

### Fixed

- `openconnect-saml connect <profile> --browser chrome` now honors the browser override instead of passing it through to OpenConnect.
- Chrome auto-fill recognizes more username fields and avoids repeated submit clicks that could refresh Duo/security-key pages.
- SAML auth-request parsing now handles namespaced `sso-v2-*` fields and newer Cisco/Duo form-action responses, with clearer diagnostics when login attributes are absent.

## [0.8.0] – 2026-04-17

### Added

- **1Password TOTP provider** - new `--totp-source 1password` that delegates
  OTP generation to the `op` CLI. New flags: `--1password-item`,
  `--1password-vault`, `--1password-account`. New `[1password]` config
  section with `item`, `vault`, `account` keys.
- **pass (password-store) TOTP provider** - new `--totp-source pass` using
  the `pass otp` extension. New flag `--pass-entry`; new `[pass]` config
  section with an `entry` key. Requires `pass-otp` to be installed.
- **Kill-switch** (Linux / iptables) - a new `killswitch` subcommand with
  `enable`, `disable`, and `status` actions. Installs a dedicated chain
  (`OPENCONNECT_SAML_KILLSWITCH`) that allows only loopback, the VPN server
  IP, configured DNS resolvers, and output on `tun*`/`utun*`/`ppp*`
  interfaces. Also reachable as a one-shot CLI flag: `--kill-switch`
  (alongside `--ks-allow-dns`, `--ks-allow-lan`, `--ks-no-ipv6`,
  `--ks-port`, `--ks-sudo`). Persistent configuration via
  `[kill_switch]` section.
- **Profile export / import / rename / show** - export a single profile or
  all profiles as JSON, with secrets stripped (`password`, `totp`,
  `totp_secret`, 2fauth `token`); import accepts single-profile or
  multi-profile payloads, supports `--as <name>` renaming and `--force`
  overwrite. New `profiles rename <old> <new>` and
  `profiles show <name> [--json]` commands.
- **`config` subcommand** - `config path` prints the config file path,
  `config show [--json]` prints the current configuration with secrets
  redacted, `config validate` performs schema and semantic checks (TOML
  syntax, profile `server` required, `active_profile` existence, missing
  `[2fauth]`/`[bitwarden]` sections for profiles that reference them,
  CIDR sanity on `routes`/`no_routes`, file-permission check), and
  `config edit` opens the file in `$EDITOR`.
- **`doctor` subcommand** - one-shot system diagnostics: Python version,
  `openconnect` binary presence, sudo/doas, `/dev/net/tun`, core and
  optional Python dependencies, keyring backend, config directory
  permissions, DNS resolution and TCP reachability of an optional
  `--server`, and whether the kill-switch is currently active.
- **Connection history** - every connect / disconnect / reconnect / error
  event is logged to `$XDG_STATE_HOME/openconnect-saml/history.jsonl`
  (owner-read 0o600, rotated at 512 KiB). New `history` subcommand with
  `show [--limit N] [--json]`, `clear`, and `path` actions. Opt-out per
  session with `--no-history` or globally via `connection_history = false`
  in the config.

### Changed

- `--totp-source` now accepts `local`, `2fauth`, `bitwarden`, `1password`,
  and `pass`.
- `ProfileConfig` and `Config` gained optional `onepassword`, `pass_` and
  `kill_switch` fields (all backwards-compatible, all default to `None`).
- Exit-code allocation for missing TOTP-provider configuration:
  `21` (2fauth), `22` (bitwarden), `23` (1password), `24` (pass).

### Fixed

- `profiles` management now properly updates `active_profile` when a
  profile is renamed.

### Notes

- All additions are opt-in and backwards-compatible. Existing configs,
  saved profiles, and CLI invocations continue to work unchanged.
- Kill-switch is Linux-only (iptables); on other platforms the command
  surfaces a clear `KillSwitchNotSupported` error.
- Connection history is enabled by default. It contains no secrets
  (only timestamps, server URL, profile name, username, and
  event/duration). Pass `--no-history` or set `connection_history =
  false` in config to disable.

## [0.7.1] – 2026-04-14

### Fixed

- The auth-target-URL probe (initial GET to discover redirects) used
  the AnyConnect-headered session, which some Cisco entry hosts
  reject with `404`. Switched to a plain `requests.Session` for that
  one probe - the AnyConnect headers come back for the real auth
  POST. Restores connect on gateways like Hungarian universities.
- AUR publish workflow rewritten end-to-end after multiple
  KSXGitHub-action regressions: direct `git push` instead of the
  third-party action, `--nosign` PKGBUILD, generates+commits
  `.SRCINFO` in the same atomic commit as the PKGBUILD bump,
  explicit git author config, no-op when nothing changed.

## [0.7.0] – 2026-04-14

### Added

- **`--useragent UA`** for `openconnect`'s outgoing connection. Some
  gateways gate access on UA string; this lets you spoof one without
  patching the wrapper.

## [0.6.1] – 2026-03-31

### Security

- Security fixes in credential handling, XML parsing, starting other
  programs and TLS verification (#10).

### Fixed

- Removed the duplicate PyPI publish step from `release.yml` -
  `publish.yml` is the canonical PyPI workflow, so the duplicate was
  racing and occasionally double-publishing.

## [0.6.0] – 2026-03-31

### Added

- **Split-tunnel routing**: `--route CIDR` (include) and `--no-route
  CIDR` (exclude) on top of openconnect's own routing. Useful when
  you want only the corporate /16 to go through the VPN and DNS to
  stay local.
- **Bitwarden TOTP provider** (`--totp-source bitwarden`,
  `--bw-item-id UUID`) via the `bw` CLI.
- **Desktop notifications** for connect/disconnect events via
  `notify-send` (Linux) / `osascript` (macOS) / Windows-toast.
- **`setup` wizard** - interactive first-run flow that walks the
  user through profile creation, credential storage, browser pick,
  TOTP provider, etc. The output gets written to the standard
  config file so subsequent `connect` runs are zero-arg.
- Several security fixes (#9).

## [0.5.0] – 2026-03-31

### Added

- **Multi-profile support** - `profiles add/list/show/remove`
  subcommands, `connect <profile-name>`, profile-specific config
  overrides. Replaces the single-server-per-config assumption.
- **Connection TUI** - live status display via `openconnect-saml
  status` (uptime, traffic, server, IP). `--watch` mode for
  refreshing display.
- **Shell completion** for bash / zsh / fish via `openconnect-saml
  completion`. Installed by default in the AUR package.

## [0.4.0] – 2026-03-31

### Added

- **2FAuth TOTP provider** (`--totp-source 2fauth`, `--2fauth-url`,
  `--2fauth-token`, `--2fauth-account-id`) - fetches the live OTP
  from a self-hosted [2FAuth](https://docs.2fauth.app/) instance via
  its REST API. Useful when you want TOTP centralised across
  devices without giving keyring access on each machine.

## [0.3.0] – 2026-03-31

### Added

- **`--browser chrome`** - Playwright-driven Chromium backend, runs
  headless without a DISPLAY. Provides the first FIDO2 / hardware
  key path that actually works in this wrapper.
- **`service` subcommand** - install/start/stop/status/logs for a
  systemd user-unit so the VPN can come up at login.
- **Auto-reconnect** (`--reconnect` / `--max-retries N`) - supervises
  the openconnect subprocess and reconnects with backoff when it
  drops.
- **FIDO2 / Yubikey support** (`[fido2]` extra, `python-fido2`).
  Only effective in browser modes that surface WebAuthn (Qt 6.7+,
  Chrome).

### Docs

- Modernised README - badges, feature table, collapsible sections,
  migration guide from `openconnect-sso`.

## [0.2.0] – 2026-03-31

### Added

- **Headless / CLI mode** (`--headless` / `--browser headless`) -
  no Qt, no Chromium, no DISPLAY needed. Drives the SAML form via
  `requests` + `lxml`. Falls back to a localhost callback server
  when scripted form-fill can't satisfy the IdP. Makes PyQt6 truly
  optional via a `[gui]` extra.

### Fixed

- Skip platform-specific tests on Windows that depended on POSIX-only
  modules (`termios`, `fcntl`, …).

## [0.1.1] – 2026-03-30

### CI

- Final security review and CI/CD pipeline pass (#4): integration
  tests run on Linux + macOS, switched lint/install plumbing to
  the standard `pip` flow, Linux jobs install `libegl1` for the
  PyQt6 import-time check.

## [0.1.0] – 2026-03-30

Initial public release of the maintained fork.

### Foundation

- Combines features from
  [vlaci/openconnect-sso](https://github.com/vlaci/openconnect-sso)
  and [kowyo/openconnect-lite](https://github.com/kowyo/openconnect-lite).
- Initial SSL legacy renegotiation support, better TOTP handling,
  better error messages, configurable timeouts, on-connect scripts,
  window-size config (#1, #2, #3).
- AUR PKGBUILD ships from day one.
- Published to PyPI as `openconnect-saml`.
