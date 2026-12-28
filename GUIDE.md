# Aegis MFA, a short guide

Aegis MFA adds a second step after the password of the Unraid webGUI: a code
from an authenticator app, a passkey or one of your backup codes. This walks
through the parts that are not obvious the first time. The tables say what
each word on the page, each number and each command means.

## Finding it

**Settings > Aegis MFA Settings**, in the User Utilities group, is the one
page the plugin has. The shield in Unraid's header bar, in view from every
page, opens it too.

![The shield in the header bar and Aegis MFA Settings under User Utilities](mockups/01-where-it-lives.svg)

The page, the code prompt, the setup wizard and the notifications are in the
language chosen under Settings > Display Settings: Simplified and Traditional
Chinese, French, German, Greek, Italian, Portuguese (Portugal and Brazil),
Russian, Spanish, Swedish or English. With any other language they are in
English. This guide uses the English names.

## The settings page

A switch at the top right, four cards and six sections. **Account enrolment**
is open when the page loads and the other five start folded. Click a heading
to open it. With the keyboard, Tab moves from one control to the next, Enter
or Space opens a heading, and an orange outline shows where you are. There is
no Apply for the whole page. Each button does its job at once, and some of
them ask first.

![The settings page](mockups/02-the-settings-page.svg)

| Card | What it shows |
|------|---------------|
| Enrolled | Accounts that have set up their second step, out of the accounts that sign in to the webGUI. On current Unraid that is root alone, so it reads 0 / 1 or 1 / 1. |
| Locked IPs | Addresses that are locked out right now. The number is coloured when it is not 0. |
| Failed today | Wrong codes and failed passkeys today, from every address. A reboot starts it at 0 again. |
| Status | One of the four words below. |

| Status | What it means |
|--------|---------------|
| Off | The plugin is switched off. The login asks for the password and nothing else. |
| Dry-run | Switched on, inside its trial window. The login shows the second step with a way past it. |
| Protecting | Switched on and enforcing. |
| Not protecting | Switched on, yet the login is not asking. The plugin's lines are missing from Unraid's login files, or `secrets.json` cannot be read, or Trusted LAN holds an entry that covers every address. A red line above the cards says which. |

## Turning it on

The plugin does nothing until you press **Enable MFA** and confirm. Then two
things happen: Unraid's login gets its second step, and a 24-hour dry run
begins.

root now shows as Pending under Account enrolment. The next page you open is
not the page you asked for but a card that says "Set up two-factor
authentication". **Begin setup** starts the wizard, and **Not now, continue to
the dashboard** puts it off.

**Disable MFA** takes the second step out of the login at once. Enrolments
and settings are kept for when you turn it back on.

Unraid 7.3.1 is the oldest release the plugin installs on.

## The dry run

![The dry run notice](mockups/03-the-dry-run.svg)

For the first 24 hours nothing can lock you out. The code prompt shows up at
every sign-in, with a link under it, **Continue without a code (dry-run)**,
and the link is still there after a wrong code. Use the time to set up your
account and to see one sign-in with a code go through.

When it does, press **Enforce now** in the blue notice on the settings page.
If you leave it, the dry run ends by itself when the 24 hours are over.
Either way Status then reads Protecting and the link is gone, also for a
browser that got in through it: that one is asked at its next page.

The dry run happens once per server. Turn the plugin off and on again later
and it enforces straight away. The question you confirm says so.

## Setting up your account

![The three steps of the setup wizard](mockups/04-setting-up.svg)

Begin setup opens a wizard of three steps.

**Scan.** Scan the QR code with an authenticator app. Google Authenticator,
Authy, 1Password and Bitwarden all do, as does any other app that makes
6-digit codes. Where the camera is no help, type the secret under "Or enter
this secret manually" into the app. The QR code is drawn by your own server,
so the secret goes nowhere else.

**Verify.** Type the code the app shows. It proves the app took the secret.

**Backup codes.** Ten codes for the day the phone is lost or broken, each
good for one sign-in. They are shown this once, so save them now.
**Download as text file** is one way. To finish, tick the box and type one
of the ten into the box under it. That one is used up by doing so, as the
line under the box says, which is why the account starts with "9 backup codes
left". Cross it off your copy.

**Finish setup** does not sign you in. It ends at the code prompt, and the
next code from the app takes you in. The code you typed in the Verify step
is used up, so the prompt answers it with "Invalid code". Every other browser
that was signed in to the account is signed out, and has to pass the second
step as well.

When you come in through the passkey address, the wizard opens with a choice
between **Authenticator app** and **Passkey**. More on that under Passkeys.

Until an account is set up, its password is all that protects it. The setup
card opens for anyone who has the password, so whoever gets there first sets
up their own app. Set your account up right after you turn the plugin on.

## Signing in

![The code prompt after one wrong code](mockups/05-signing-in.svg)

After the password comes the code prompt. Its box takes the 6-digit code from
the app, or a backup code, with or without the dash.

On a phone the box opens the number pad, and a backup code has letters. The
words "one of your backup codes" under the box are a link to a box that takes
letters. The line under that one leads back.

A code lasts 30 seconds. The one before it and the one after it are accepted
too, so a clock that is half a minute off does no harm. A code that got you in
once is refused the second time, even inside its 30 seconds.

After a wrong code the prompt says how many attempts are left and shows the
server's time. Codes are worked out from the clock, so a server or a phone
with the wrong time is the usual reason they stop matching. The server's
clock is under Unraid's **Settings > Date and Time**.

**Use a passkey instead** is there when the account has a passkey and you
came in through the passkey address.

An account with a passkey and no authenticator app gets a prompt that asks
for the passkey or a backup code. Its box takes backup codes only.

One code covers the browser session. You are not asked again until you sign
out or the session ends.

## Getting back in

Read this before you need it. The first way is the everyday one. The other
three do not go through the webGUI at all.

| You have | Do this | What happens |
|----------|---------|--------------|
| A backup code | Type it into the code prompt. On a phone, tap "one of your backup codes" under the box first. | You are in. That code is used up. |
| SSH, or a keyboard and a screen on the server | Run `aegis-mfa disable`. | The plugin is switched off and the login asks for the password only. Enrolments stay. |
| The same, but `aegis-mfa` fails or is missing | Run `bash /boot/config/plugins/aegis.mfa/recover.sh`. | The same result without needing PHP. It leaves a file named `DISABLE.flag` behind. |
| Only your hands on a server that boots from USB | Shut it down, put the flash drive in another computer, create an empty file `config/plugins/aegis.mfa/DISABLE.flag` and boot the server from it again. | The plugin counts as switched off from that boot on. |

SSH is not behind the second step. `ssh root@tower`, or the IP of the server
in place of the name, asks for the password alone.

`DISABLE.flag` outranks the switch. While that file exists the plugin stays
off, and a line at the top of the settings page says why. Turning the plugin
back on removes the file. **Enable MFA** says so in its question and again in
its answer, and `aegis-mfa enable` does the same.

The USB route is of no use on a server with an internal boot device. There
the console is the way in.

**Locked Out?**, at the bottom right of the code prompt, spells out the last
three when you hover it. So does the **Recovery** section of the settings
page.

## The account row

![The account row, its four buttons and the five badges](mockups/06-the-account-row.svg)

Account enrolment lists the accounts Unraid has. On current Unraid only root
signs in to the webGUI, so only root has buttons.

| Badge | What it means | What the login does |
|-------|---------------|---------------------|
| None - Not set up for MFA yet | The plugin has not put the account on its list yet. This is what root shows before the plugin is first switched on. | Asks for the password only. |
| Pending | On the list, not set up, inside the grace period. The line under the name says when that ends. | Shows the setup card, with a link to put it off. |
| Locked | The grace period ran out before the account was set up. | Shows the setup card with no link past it. The account is not shut out: Begin setup still works. |
| Enrolled | Set up. The line under the name counts the backup codes that are left. | Asks for a code, a backup code or a passkey. |
| No webGUI sign-in | A share user. It has no buttons and stays out of the Enrolled count. | Nothing. It never reaches this login. |

**Setup link** is for a lost authenticator. It makes a link that opens the
setup wizard once more. The link is shown once, as a path to put after the
address of your webGUI, and it is valid for 24 hours and for one use. Open it
in a browser that has passed the password: sign in there, and when the code
prompt shows, open the link. Opened earlier it lands on the login page and
has to be opened again. While a link is waiting, the code prompt of that
account says so. The old app and the old codes keep working until the new
setup is finished.

**New codes** makes ten new backup codes. They appear on the settings page
with the same routine as in the wizard, ending with **Confirm new codes**.
The old codes work until then, the new ones wait 30 minutes for it, and the
one you type back is used up here as well.

**Reset** removes the secret, the passkeys and the backup codes of the
account and puts it back to Pending with a new grace period. It also signs
the account out of every other browser. The one you press Reset in stays
signed in.

While the codes of an account are locked, its row shows **Codes locked**
next to the badge, the minutes that are left and an **Unlock** button. More
on that under Wrong codes and lockouts.

**Sync accounts** compares the list with the accounts of Unraid. While the
plugin is on, that happens by itself at boot and every ten minutes, so the
button is for when you would sooner not wait.

Under the buttons are the ways the account signs in: **Authenticator app**,
and one chip for each passkey. The chip carries the name of the passkey, a
pencil that changes the name and a cross that removes the passkey. A passkey
that is the only way in cannot be removed. **Add a passkey** and **Add an
authenticator app** add the other kind to your own account.

## Passkeys

![The Passkeys section](mockups/07-passkey-address.svg)

A passkey replaces the code with a fingerprint, a face, the PIN of the device
or a security key. Two things about it matter here: a passkey works from one
web address only, and browsers allow passkeys only over HTTPS.

So the plugin has to know that address first. Open the settings page from the
HTTPS address you use, open **Passkeys** and click the address in the line
"You're on ... right now, click to use it". Or type it into **Passkey
address**: `https://`, the name, a port if you use one, and nothing after
it. Then press **Save passkey address**. The myunraid.net address of a server
is one that works.

From then on, and only when you come in through that address:

- the setup wizard offers **Passkey** next to **Authenticator app**,
- your account row has **Add a passkey**,
- the code prompt has **Use a passkey instead**.

From any other address the plugin works with the code and the backup codes,
as before.

**Add a passkey** asks for a name first. Name it after the device it lives
on, a laptop or a security key, so that two of them can be told apart. A
passkey made in the setup wizard is called Passkey until you change that
with the pencil on its chip.

Tick **Behind an HTTPS-terminating reverse proxy** only when something in
front of Unraid, such as Nginx Proxy Manager, Traefik or a Cloudflare Tunnel,
handles HTTPS and hands plain HTTP on. Unraid then never sees HTTPS itself,
and without the tick the passkey buttons stay hidden. The tick changes what is
shown, not what is checked.

A passkey does not replace the backup codes. The passkey route of the wizard
has two steps, **Create passkey** and the same ten codes.

Passkeys from Apple devices, Android, FIDO2 security keys and Windows Hello
on a TPM 2.0 work. Very old Windows Hello setups that use RSA keys do not.

Change the name in the address later and the passkeys made for the old name
stop working. Remove them and add new ones.

## Trusted LAN

![The Trusted LAN section](mockups/08-trusted-lan.svg)

Addresses listed under **Trusted networks** skip the second step. The
password is still asked. Write one network or one address per line, IPv4 or
IPv6, such as `192.168.1.0/24` or `192.168.1.5`.

What is matched is the address your browser has when it reaches Unraid, not
the address of the server. The line under the box shows yours, and a click on
it adds it to the box. Nothing is saved until **Save trusted LAN**.

While your own address is on the list, a line at the top of the page says so.
Without it a browser that is let through looks just like one that gave a
code.

Saving works at once, also for browsers that are already in. One that was let
through and is no longer on the list is asked for a code at its next page.

Keep the list narrow. Anyone on a listed network needs the password and
nothing more. A line that ends in `/0`, such as `0.0.0.0/0`, would list every
address there is. It is not saved, and the message after **Save trusted LAN**
says so. To stop asking for codes altogether, use **Disable MFA**.

A list saved by an earlier version may still hold such a line, and it stays
in force until the next save. Until then a red line at the top of the page
names it and Status reads Not protecting. Press **Save trusted LAN** and it
is gone.

## Grace period

**Days to enrol** is how long a new account may put the setup off. It is 2
days unless you change it, and the box takes 0 to 90. While they last the
setup card has its "Not now" link. After that the card stays until the account
is set up, and the badge reads Locked.

The days count from Enable MFA or from a Reset. They do not run while the
plugin is off: Enable MFA starts them over for every account that is not set
up yet, also after a Sync accounts or a Reset pressed in the meantime. A new
number is used the next time the count starts. It does not move a date that is
already set.

## Wrong codes and lockouts

Wrong codes are counted twice.

| Counted | Limit | What is locked | For how long |
|---------|-------|----------------|--------------|
| Per address | 5 wrong codes or failed passkeys within 5 minutes | That address, for codes and passkeys alike | 15 minutes |
| Per account, from all addresses together | 20 wrong codes within 15 minutes | The codes of that account, from everywhere. Passkeys keep working. | 15 minutes |

While a lock holds, the code prompt opens with "Too many attempts. Try again
in 15 min." and its box is switched off. When the time is up the page switches
it on again by itself. A sign-in that goes through sets the count of its address
back to zero.

The second count is for an attempt spread over many addresses, where none of
them reaches 5. Nobody gets as far as the code prompt without the password,
so when that count trips, change the password. Unraid sends a notification
when it does.

To lift a lock before its time is up:

- an address: **Unlock** on its row in the lockout history, which also clears
  the count of the account on that row,
- an account: **Unlock** on its row under Account enrolment, or
  `aegis-mfa unlock root` from SSH or the console.

![The lockout history](mockups/09-lockout-history.svg)

**Lockout history** lists the addresses that were locked, with the number of
failures, the time and what is left of the lock. **Unlock** frees an address
that is still locked and leaves its row in place. **Delete** removes a row
whose time is up, and **Clear history** removes all of those together. There
is one row per address and room for 100.

**Keep history** decides one thing, whether the list is still there after a
reboot. The counting lives in memory, so a reboot ends every lock and sets
every count to zero, with the switch on or off. The rows that are still there
then read expired.

## Behind a reverse proxy

Through a reverse proxy every visitor reaches Unraid from the address of the
proxy. Left like that, one lockout shuts out everyone who comes through it,
and a proxy that sits in a trusted network lets all of them skip the code.

Tell the plugin which address is the proxy, from SSH or the console:

```
aegis-mfa proxies 192.168.1.10
```

That is the address the Trusted LAN section shows as yours while you browse
through the proxy. From then on the plugin takes the address of the visitor
from the `X-Forwarded-For` header of the proxy. The proxy has to put the
address of whoever connected to it at the end of that header, which in nginx
is `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.

Several proxies go in one command, with spaces between them. List single
addresses, not networks. A listed proxy never counts as trusted itself, so a
request that comes from it without a usable header is asked for the code.

## Notifications

Four messages go out through Unraid's own notifications, under the name
Aegis MFA. Where they end up, in the webGUI, by email or through an agent, is
set in Unraid's **Settings > Notification Settings**.

| Subject | Level | Sent when |
|---------|-------|-----------|
| Aegis MFA is not protecting logins | alert | The plugin is on and the login is not asking: its lines are missing from Unraid's login files, one of its two files on the flash drive cannot be read, or a file of the plugin itself is missing or damaged. Once for each time it happens. |
| Aegis MFA cannot run its check | alert | The check at boot and every ten minutes stops with an error, most likely over a damaged file of the plugin. Until it runs again, the login may be taking the password alone. |
| Aegis MFA protection restored | normal | That problem is gone. |
| Aegis MFA locked the sign-in codes for root | alert | 20 wrong codes hit the account limit. Once a day for each account. |

## After an Unraid update

An update puts Unraid's own login files back, without the plugin's lines. The
plugin puts them in again at boot, and looks every ten minutes after that.

When an update changes those files in a way the plugin does not recognise, it
leaves them alone. The login then asks for the password only, Status reads
Not protecting and the alert above goes out. That is on purpose: a login
without the second step is better than a login that does not open. It takes a
new version of the plugin to follow such a change.

## When a file of the plugin is damaged

At boot and every ten minutes the plugin also looks at the files its own login
steps need, and at those of the setup wizard for as long as root is not set up.
If one is missing or cut short, because memory ran out while the plugin was
being unpacked for example, it takes its lines out of Unraid's login files and
sends an alert. The login then asks for the password only, instead of showing
an empty page in the place of the code prompt or the wizard.

A reboot unpacks the plugin again. If the alert comes back, remove the plugin
and install it again. The enrolments are kept, and the plugin is switched off
until you press Enable MFA.

## The command line

`aegis-mfa` works over SSH and on the console of the server.

| Command | What it does |
|---------|--------------|
| `aegis-mfa status` | Says whether the plugin is on and enforcing, the word of the Status card, the state of the login files, the trusted networks and proxies, and each account with a note when its codes are locked. When `DISABLE.flag` is what keeps it off, the first line says so. |
| `aegis-mfa disable` | Switches the plugin off and restores the login. When it cannot, it says so, names `recover.sh` and ends with exit code 1. |
| `aegis-mfa enable` | Switches it on, as the button does: with the 24-hour dry run on a server that never had one, and removing a `DISABLE.flag` that is in the way. When the login files cannot be changed it leaves everything as it was and ends with exit code 1. |
| `aegis-mfa enforce now` | Ends the dry run. The plugin has to be on: when it is off, nothing is changed and the exit code is 1. |
| `aegis-mfa enforce 24h` | Starts a dry run of that many hours, also on a server that already had one. The plugin has to be on for this one too. |
| `aegis-mfa unlock root` | Clears the wrong codes counted against that account. |
| `aegis-mfa proxies` | Shows the reverse proxies. With addresses after it, it sets them. With `none`, it clears them. |
| `aegis-mfa preflight` | Tries the changes to the login files on copies and reports whether this server is fit to switch the plugin on. It changes nothing. |
| `aegis-mfa reconcile` | Checks the login files now, as happens by itself at boot and every ten minutes. |
| `aegis-mfa users` | Lists every account of the system and the rule that puts it on the plugin's list or keeps it off. |

## What it covers and what it does not

It guards the sign-in to the webGUI. SSH, the shares over SMB and NFS, and
your Docker containers never went through that sign-in and are not affected.

The Unraid API uses the session of the webGUI, so a session that has not
passed the second step is not accepted there either. API keys are a separate
way in and stay as they are.

The settings page is behind the code prompt like every other page.

The second step is a code or a passkey. There is no push message and no SMS.

## Themes

The settings page and the card of the code prompt follow the Unraid theme,
light on White and Azure and dark on Black and Gray, with nothing to set.

## What it changes and what it writes

The plugin adds a few lines to two of Unraid's own files, `auth-request.php`
and `.login.php`, and keeps an untouched copy next to each. Disable MFA,
`aegis-mfa disable`, `recover.sh` and removing the plugin all put the
originals back.

Its own files are in `/boot/config/plugins/aegis.mfa/` on the flash drive.

| File | What it holds | When it is written |
|------|---------------|--------------------|
| `config.json` | The settings. | When a setting changes. Saving the same value again writes nothing. |
| `secrets.json` | The enrolments: the secret of the authenticator app, the public keys of the passkeys and the backup codes as hashes. | When an account is set up or reset, when it gets new codes, an authenticator app or a passkey, when a passkey is renamed or removed, when a setup link is made or opened, and once at each sign-in that passes. Also when a sync finds the list of accounts changed, and once for each account, the first time the plugin sees it in the webGUI. |
| `lockouts.json` | The lockout history, with Keep history on. | By the ten-minute check, and only when the list has changed. |
| `recover.sh` | The recovery script. | When the plugin is installed or updated. |
| `DISABLE.flag` | Nothing. While it is there the plugin stays off. | By `recover.sh`, or by hand. Turning the plugin back on removes it. |

A copy of the flash drive, or a flash backup, holds the secret of your
authenticator app. It deserves the care of a password.

The counts of wrong codes and the locks live in memory, under
`/var/local/aegis.mfa/`. A wrong code writes nothing to the flash drive,
however many there are.

Removing the plugin restores Unraid's login files and takes the plugin's own
files along. `config.json` and `secrets.json` stay, so a reinstall picks the
enrolments up again, switched off until you turn it on. To erase those too,
delete the folder yourself.

## When something looks wrong

**Codes never match.** Look at the server time under the message. If it is
off, set the clock of the server, or of the phone. If it is right, the app may
hold a secret from an earlier setup: get in with a backup code, press Reset
and set the account up again.

**The code prompt does not come up.** Look at Status. Off and Not protecting
are explained above. With Protecting, either this browser has already given a
code in this session or its address is on the Trusted LAN list, and then a
line at the top of the settings page says so.

**A red line names config.json or secrets.json.** The file is damaged or was
edited by hand and is no longer valid JSON. The plugin will not write over
it. Repair it or delete it: without `config.json` the settings start from
their defaults, and without `secrets.json` the account is set up again.

**A browser was signed out by itself.** The account was reset, or set up
again, from another browser. Both sign every other browser out. Sign in
again.

**Status reads Off and a line at the top names DISABLE.flag.** The recovery
script or the USB route left that file on the flash drive. Enable MFA removes
it. See Getting back in.

**"Invalid code" right after the setup wizard.** The code you typed in the
wizard is used up. Wait for the app to show the next one.

**Enable MFA answers "Could not enable".** Unraid's login files are not in
the shape the plugin knows, or another plugin has changed them. Nothing was
changed and the plugin stays off. `aegis-mfa enable` answers the same way.
`aegis-mfa preflight` says which check fails. When the answer names files of the
plugin instead, see When a file of the plugin is damaged.

**"Too many attempts."** Wait for the minutes it names, or lift the lock as
described under Wrong codes and lockouts.

**No passkey button.** Passkeys show only on the passkey address, and at the
login only in a browser that supports them. Compare the address in the browser
with the one saved under Passkeys, and check the reverse proxy box if a proxy
handles HTTPS. When the settings page is open from another address, a line
under the accounts says so.

**Everyone who comes through the proxy is locked out together.** See Behind a
reverse proxy.

**"That form had already been sent, or this page was out of date."** The page
was reloaded, or the same page is open in two tabs. Nothing was changed.
Press the button again.

For anything else, the **Support** link at the bottom of the settings page
opens the issue tracker, and **Forum Thread** the plugin's thread in the Unraid
forum.
