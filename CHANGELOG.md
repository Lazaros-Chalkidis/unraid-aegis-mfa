
# Aegis MFA

## Version 2026.12.15

### Added
- `aegis-mfa proxies` on the command line tells the plugin which address is your reverse proxy, so it can tell the visitors behind it apart
- `aegis-mfa unlock <account>` clears the wrong codes counted against an account, and `aegis-mfa status` shows when an account's codes are locked
- An Unraid notification when an account's codes get locked, once a day per account. It takes the password to get that far, so the notice says to change it
- Passkeys have names. Add a passkey asks for one, and the pencil on a passkey changes it, so two of them can be told apart
- The account row shows when that account's codes are locked, with the minutes left and an Unlock button
- Status on the settings page reads Not protecting instead of Protecting when logins are not protected: the login patches are not in place, the enrolment file cannot be read, or a Trusted LAN entry covers every address
- The settings page has a Guide link at the bottom, between Support and Credits. It opens the plugin's guide on GitHub

### Security
- The Unraid API accepted a session as signed in as soon as the password passed, before the second factor. A session now counts for the API only after the code, a backup code or a passkey passes
- Sessions open at the time of the update that never passed a second factor are held back the same way until they do
- Behind a reverse proxy listed in `trusted_proxies`, the client address came from the first value of `X-Forwarded-For`, which the visitor can set. That could pass for a Trusted LAN address or dodge a lockout. It is now the last address in the header that is not one of your proxies
- A reverse proxy you list no longer counts as a Trusted LAN client itself, even when its address is inside a trusted network. A request that reaches Unraid from it without a usable `X-Forwarded-For` is asked for the code
- Wrong codes were counted per address only, so an attempt spread over many addresses was never stopped. They are now also counted per account: twenty inside fifteen minutes, from any addresses, lock that account's codes for fifteen minutes. Passkeys keep working, and Unlock on an address or `aegis-mfa unlock` lifts it
- A locked address could drop off the list, and be free to try again, once 500 other addresses had failed after it. Locked addresses are now the last to go
- The passkey address accepted a user name and password in front of the host, a query and a fragment. It now takes only `https://`, a host and an optional port
- A browser that had passed the second factor stayed signed in after Reset, and after the account enrolled again with a new authenticator. Reset and finishing the setup wizard now sign the account out of every other browser
- Trusted LAN accepted `0.0.0.0/0` and `::/0`, which switch the code prompt off for everyone. An entry ending in /0 is no longer saved, and the message says why
- An entry ending in /0 that an earlier version saved stays in force until the next Save under Trusted LAN. Until then the settings page says so in red at the top, Status reads Not protecting, and `aegis-mfa status` names the entry
- The code typed in the setup wizard, and the one that confirms a newly added authenticator app, was accepted once more at the login for as long as it stayed valid. It is now refused there like any other used code

### Fixed
- The enrolment file was written to the flash drive every ten minutes even when nothing had changed. Settings and enrolment are now written only when they change
- A write that was cut short could leave the enrolment file empty, and the next sync then started it over without the secrets. Files are now replaced in one step. A file that cannot be read is no longer overwritten: saving fails with a message that names it, the settings page says so at the top, and an Unraid notification says that logins are not protected
- The package changed the owner of `/usr`, `/usr/local`, `/usr/local/emhttp` and `/usr/local/emhttp/plugins` to the user of the build machine. It is now built as root, and the install sets those four folders back to root
- A passkey address saved with capital letters stopped passkeys from working. The address is now stored in lowercase
- Unlock removed the row from the lockout history although the dialog says it stays. The row now stays and shows as expired
- After Reset, root showed as "No webGUI sign-in" until the next sign-in
- From a locked address the code prompt looked normal until a code was sent. It now shows the lock, and how long is left, as soon as it opens
- Reloading the settings page after an action sent the action again: a second Setup link cancelled the first. A reload now only reloads, and a form sent twice is refused the second time
- A passkey address that was not valid still saved the reverse proxy box. Nothing is saved now. Behind a proxy the "You're on" hint offered an `http://` address that was then refused, and it now offers the address the browser is on, over HTTPS only
- Every boot rewrote `recover.sh` on the flash drive. It is now copied only when it differs
- Every page request read the settings and the enrolment file from the flash drive, even for a session that had already passed the second factor. Such a session is now let through without reading them
- The header icon script looked for its menu entry twice a second for as long as the page stayed open when the entry was missing. It gives up after ten seconds
- An update left the previous version registered as an installed package until the next reboot, with any file the new version no longer ships. The update now removes it
- The setup wizard and New codes did not say that the backup code you type to confirm is used up, which is why the account row shows 9 left. Both say it now
- A setup link opened before signing in lands on the login page and has to be opened again after the password. The message that shows the link now says so, and the code prompt says when a link is waiting for the account
- Days to enrol took any number sent straight to the server, and a number its field does not accept, stored or just typed in, stopped every button on the settings page except Enable MFA and Disable MFA. The server now takes whole numbers from 0 to 90 only and says so, and the buttons work whatever the field holds
- Enter in a field of the settings page pressed the first button on the page instead of the field's own: Sync accounts, Cancel while New codes was open, or Enforce now during the dry run, which ended it. Enter now presses the Save or Confirm next to the field
- In the setup wizard, Enter in the code field pressed Back, and on the backup codes step it pressed Start over, which threw away the secret you had just scanned. Enter now presses Verify and Finish setup
- The setup wizard, and adding an authenticator app from the settings page, stopped with an error when the server name was long enough to push the QR link past 213 bytes, far more than the 15 characters Unraid allows. The page now opens without the QR code, with the secret to type by hand
- On the backup codes step of the setup wizard, the browser would not let Start over through until the "I have saved these codes somewhere safe" box was ticked. Start over now works without it
- With `DISABLE.flag` on the flash drive, which `recover.sh` and the USB way back in leave there, Enable MFA answered that MFA was enabled while the plugin stayed off, and nothing on the page said why. The page now names the file while it is there, Enable MFA and `aegis-mfa enable` remove it and say so, and `aegis-mfa preflight` no longer fails on it
- `aegis-mfa enable` skipped the dry run on a server that never had one and enforced at once. It now starts the 24 hours, as the button does
- `aegis-mfa status`, `enable`, `disable` and `reconcile` printed PHP arrays. They now print plain lines
- For an account with a passkey and no authenticator app, the code prompt asked for the 6-digit code of an app. It now asks for the passkey or a backup code
- A backup code typed with a space before or after it was refused in the setup wizard and under New codes, and a space in front pushed its last character out of the field, on the code prompt too. Spaces are now ignored and the fields have room for them
- Setup link and Reset for an account that is no longer on the list answered as if they had worked, and Setup link made a Pending record for that name. Both now say the account is not on the list and change nothing
- The pencil and the cross on a passkey were half as wide as intended, a small target for a click. Both are now 16 pixels wide, and the question before a passkey is removed names it
- When Unraid's login files were not in the shape the plugin expects, Enable MFA refused and said nothing was changed, but the 24 hours of the dry run had started, so a later Enable could enforce at once. `aegis-mfa enable` went further: it left MFA switched on with nothing protected and added accounts to the list. Both now leave everything as it was, `DISABLE.flag` included, and the command ends with exit code 1
- On a phone the code prompt opens the number pad, so a backup code, which has letters, could not be typed. The words "one of your backup codes" under the field are now a link to a field that takes letters, with a link back, and the pattern at the end of that line is no longer split over two lines on a narrow screen
- In the settings header the subtitle, the "part of AEGIS Suite" tag, the title in the azure and gray themes, and the Enable and Disable button had too little contrast to read comfortably, and so did the text of the message lines at the top of the page in azure and gray, and the Enforce now button of the dry run. All of them now meet WCAG AA

## Version 2026.10.26

### Added
- Passkeys as a second factor: face/fingerprint/PIN or a hardware security key, alongside or instead of an authenticator app. Verified by a from-scratch WebAuthn implementation (ES256 only, no third-party library), consistent with the rest of the codebase
- A new setup step lets you choose an authenticator app or a passkey; backup codes are generated and required either way, unchanged from before
- Settings > Aegis MFA gets a Passkeys section: the HTTPS address a passkey is bound to, and per-account add/rename/remove, with a guard against removing an account's only remaining second factor
- The login challenge offers "Use a passkey instead" whenever one is registered and the address matches
- A "behind an HTTPS-terminating reverse proxy" toggle for the passkey address, for setups like Nginx Proxy Manager where Unraid itself only ever sees the plain-HTTP side of the connection

### Security
- A passkey's signature counter must increase each time it's used, rejecting a cloned authenticator
- Passkey attempts count against the same per-IP lockout as TOTP codes

### Fixed
- The field for typing a code back under New codes showed as a full-width line instead of a small box, because Unraid's own input style took over

Contributed by [Sebastian Oehm](https://github.com/SebastianOehm)

---

### Fixed
- Failed today counted only the last five minutes and reset after a correct code, it now counts the whole day
- Removing a passkey checks that another factor remains at the moment of removal, not from an earlier read

## Version 2026.07.31

### Security
- The settings page now needs a code like every other page. It has the Disable button on it, so the password alone was enough to switch MFA off
- Every action on the settings page carries its own CSRF token
- Two copies of the same code sent at the same moment can no longer both get in
- Setup links and the account name in your authenticator no longer come from a header a visitor can set
- `aegis-mfa enforce` rejects anything that is not a plain number of hours
- The failure counter has an upper bound, so a flood from many addresses cannot fill memory

### Added
- Lockout history: a section listing blocked addresses with the failure count, when they were locked and how long is left. Unlock frees one now, Delete drops a spent row, Clear removes the expired ones
- Keep history switch: blocked addresses survive a reboot. Nothing is written while requests come in, the ten-minute cron saves a snapshot and only when something changed
- The page warns you when the browser you are on is on the trusted list, since an exempt browser looked exactly like a protected one
- Accounts that cannot sign in to the webGUI, share users, are marked as such and left out of the count.

### Changed
- New backup codes now work like the first set: shown once, downloadable, and confirmed by typing one back. Your current codes keep working until you confirm, so closing the page halfway no longer leaves you with none
- Uninstalling keeps your settings and enrolments, and takes only its own files. A reinstall picks them up with MFA switched off. The command to erase everything is printed at the end
- Grace period defaults to two days instead of seven on new installs. An existing setting is left alone
- The Locked out text now explains why SSH still works, gives the exact command, and separates USB boot from internal boot
- The syslog line says which credential was used, `app code` or `backup code` with how many are left

### Fixed
- MFA is enabled but nothing to look at: the notice promised a dry run even when the server went straight to enforcing
- `aegis-mfa status` reported no enrolled accounts on a server that had them
- A half-finished code re-issue reappeared after a full uninstall, offering codes for an account that no longer existed
- Background requests received the login page instead of an answer, which showed up as stray text at the top of the webGUI
- On the white and azure themes the title, the notice and the summary cards could turn invisible
- Downloaded packages piled up on the boot device, one per release
- The stylesheet could stay cached after an update

## Version 2026.07.25

### Improvements
- The shield icon is drawn as a thin outline with a filled keyhole, in the header, on the settings page, in the Plugins list and in the CA artwork, which stays blue
- White and azure get darker overrides for the warning, locked, power, apply and link colours that were hard to read on light backgrounds

## Version 2026.07.24

### Improvements
- Wording changes for clearer phrasing

## Version 2026.07.21

### Fixed
- Support links now point to GitHub Issues, and the README wording was tightened

## Version 2026.07.19

### First release
- TOTP two-factor authentication for the Unraid webGUI, on top of the existing password login
- Any authenticator app works: Google Authenticator, Authy, Bitwarden, whatever you already use
- Root only: root is the only account the Unraid webGUI accepts, and enrols with its own secret and its own backup codes
- Setup wizard: scan a QR, confirm a code, save ten backup codes and type one back to finish
- The QR is generated on the server, the secret never leaves the machine
- Ten single-use backup codes, hashed on disk, with a remaining count in the settings
- Trusted LAN: no code prompt from networks you list, the password is still required. Your own address is shown ready to add
- Grace period: root gets a set number of days to enrol before setup becomes mandatory
- Dry-run: for the first 24 hours nothing is blocked, you see the prompts and failures are only logged, then you enforce when ready
- Lockout: repeated wrong codes lock the source IP out. Counters live in RAM, so brute force never wears the flash drive
- A code that was already used is refused, even inside its own 30-second window
- A failed code shows the server's own time, the usual culprit when codes suddenly stop matching
- Admin actions on the settings page: one-time setup link, fresh backup codes, reset
- Fail-open by design: whatever breaks, corrupt config, a missing file, an Unraid update, the result is password-only login, never a locked door
- The two Unraid login files are checked before they are touched, an unrecognised layout is refused instead of guessed at
- Self-healing: a boot hook and a ten-minute cron re-apply the login patches if an Unraid update removes them
- An Unraid notification fires when MFA is on but the patches are missing, and once more when protection returns
- Ways back in: backup codes, `aegis-mfa disable` over SSH, a `DISABLE.flag` file on the flash, or `recover.sh` on the flash, pure bash, works even with PHP broken
- CLI: `aegis-mfa` covers status, enable, disable, enforce and a preflight report that rehearses the patches before you enable anything
- Every success and failure lands in the syslog with the account and the source IP
- The challenge and the wizard match the Unraid login card, the settings follow the Aegis styling, all four webGUI themes supported
- A notice warns when your Unraid release has not been tested with the plugin yet
- Needs Unraid 7.3.1 or newer, enforced at install
