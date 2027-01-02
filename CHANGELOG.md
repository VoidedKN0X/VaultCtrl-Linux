# Changelog

What changed in each release of VaultCtrl for Linux, newest first. Every release on the [Releases page](https://github.com/VoidedKN0X/VaultCtrl-Linux/releases) has the same notes, with the download and its SHA-256.

This file follows the release list in the app's AppStream metadata (`data/com.vknxworks.VaultCtrl.metainfo.xml`), which is what GNOME Software shows.

## v1.0.30 (2027-01-02)

**Fixed**

- With the phone on its side and the keyboard open there is only a low strip left for the app. The field you type in now stays in sight there in more cases, also with very large text
- Password generator and maximum views of a Send: a number that can't be is now marked, and the app says what it can be. Before, the old number was kept without a word
- A number you typed is also saved when you close the page right after
- A finger that goes up or down over a number field scrolls the page and leaves the number alone. A tap on the field opens the on-screen keyboard
- A newer library for the connection with the phone's keyring, where the app keeps its keys

Tested on a PC with the phone's system and a made-up server: locked and opened with a wrong and the right PIN and by keyboard, the password generator with right and wrong numbers; 400 starts with and without a PIN. On a Fairphone 6: the update from 1.0.29 with a PIN, the sign-in kept, a wrong and the right PIN, five starts while locked. Not tried: a real Bitwarden or Vaultwarden server.

## v1.0.29 (2026-12-31)

**The limit on views of a Send can no longer get lost.** When you changed a Send that may be opened a limited number of times, and the field "Maximum views" was empty for a moment, VaultCtrl took that for 0 and saved the Send without any limit, without saying so. All versions up to 1.0.28 did this. Now an empty field keeps the limit it had; only a 0 that you type means no limit. **If you changed a limited Send before, open it once and look at its limit.**

The same goes for the numbers in the generator: an emptied length was set to the shortest one, 5 characters, and an emptied smallest number of digits or special characters to 0. They now stay as they were.

The limit can be up to 999999 views, as on Android. Before, the field stopped at 1000 and showed a higher limit as 1000.

**Settings saved for the first time are always kept.** Rarely, a file that was read at the very moment it was first saved counted as unreadable until the next start. That was found in a test, never seen in the app.

Seen on a PC with the phone's system and a made-up server: a Send with a limit of 3 saved again untouched, emptied, with 5 and with 0, each time with what the server got, and the same steps with an older version, which lost the limit; the generator's numbers emptied; starting with the settings file damaged, empty and missing: the vault stayed locked and opened with its PIN. Every page in German and French on a screen of 360 points; at rest no processor time that could be measured in 30 seconds; 400 starts, half of them on one processor core and half of them with the vault locked. On a Fairphone 6: the update from 1.0.28 with a PIN, a wrong and the right PIN, five locked starts, and a limited Send emptied, set to 5 and set to 0. Not tried: a real Bitwarden or Vaultwarden server with this version.

## v1.0.28 (2026-12-31)

**Fixed: choosing a file while the vault locks.** When the vault locked while you were choosing a file for an attachment, a Send or a backup, the choice was dropped without a word. After unlocking, VaultCtrl now says that nothing was done and asks you to choose again. Settings you were saving are still saved.

**Security.** The time until the vault locks also counts while a file window is open.

**Fixed: a rare crash.** VaultCtrl could, rarely, close by itself while a window to save a file closed.

Checked on a PC with the phone's system, a stand-in server and a made-up account: the settings saved, and a file chosen for an attachment and for a Send, each with the vault locking in between; the time until it locks; every page in German and French on a screen of 360 points; the pages at rest. On a Fairphone 6: updated from the last version with a PIN, a wrong and the right PIN, five starts. Not tried: a file window on the phone itself, a real server.

## v1.0.27 (2026-12-31)

**Fixed: Send.** Editing a Send twice without leaving its page put the values from before the first edit back. The editor now also shows the expiration date a Send has.

**Fixed: the word separator in the generator.** The field kept a longer text and used only its first letter. It now holds one character, and a new one takes its place.

**Security: when the encryption key of the account is changed on another device,** the app locks at the next sync, says so, and asks for the master password. The PIN and the fingerprint have to be set up again. Nothing is saved with the old key any more. A sync that ends while the vault is being locked no longer opens it again.

Checked on a PC with the phone's system, a stand-in server and a made-up account: the five kinds of items, custom fields, cards, folders, Sends, the generator and the settings, saved and still there after a restart; an attachment added and saved again as the same file; a changed encryption key with the right and a wrong password, in German at twice the text size on a screen of 360 points. On a Fairphone 6: updated from the last version with a PIN, a wrong and the right PIN, five starts. Not tried: a real server with a real key change.

## v1.0.26 (2026-12-30)

With large text, the grey hint in an empty field, the open tab's name, the three kinds in the generator and the chosen value in lists (item type, folder, user name type) are whole and readable; before, they were cut off or in very small letters. The words of the "Use VaultCtrl" button are no longer broken in the middle. The title of a sheet is whole and its last line no longer stands on the edge of the screen. Checked on a Fairphone 6 with made-up data and a test build of the same code: updated from 1.0.25 with a PIN, PIN changed, after a restart the old one is refused and the new one opens, the generator's kinds tapped and a hint seen in an empty field. On a PC with the phone's system: these pages in German, French and Dutch at up to twice the text size, a type chosen from the list, and 100 starts open and locked. Not tried: turning the phone itself, a real finger.

## v1.0.25 (2026-12-30)

With the phone on its side, the page for your PIN goes back to its top after a wrong PIN, so you see "Wrong PIN" or how long to wait. Before, that text stayed out of sight when you had scrolled down to the lower digits. When the phone asks for the keyring's password at the start, there is now time to type it: VaultCtrl waits and goes on by itself. Several lookups at once can no longer block each other (found by reading the code). The turning circle that shows VaultCtrl is busy is visible again. A picture with so many points that opening it could fill the phone's memory is left out. Checked on a Fairphone 6 with made-up data and a test build of the same code: updated from 1.0.24 with a PIN, PIN unlock turned off and on again with a new PIN, after a restart the old one is refused and the new one opens. On a PC with the phone's system: the lock page on its side at two text sizes with wrong PINs, the wait and the right PIN, the keyring's question at the start, the circle, a far too large icon beside ordinary ones, which still show, and 100 starts with and without a PIN. Not tried: turning the phone itself, a real finger.

## v1.0.24 (2026-12-30)

**Fixed: every page fits the phone in very large text.** In German and French, the sign-in page and several others were wider than the phone, so part of them was off the screen. Verification codes stand under the name there, and long titles go on in the next line.

**The PIN page on its side** starts at its beginning; before, it opened scrolled to its end. With a keyboard, Tab and the arrow keys still bring the buttons into view.

**Website icons** in JPEG XL and drawings (SVG) are no longer opened: a damaged one could keep the phone busy without end. The usual sign stands there instead. Icons in PNG, JPEG and WebP work as before.

Nothing changed in how your vault is stored, unlocked or synced.

Tested on a PC with the phone's system, with a made-up vault and server: 20 pages, the sign-in, two-step and new-device pages in German and French in very large text, pages with long names in normal and very large text; damaged JPEG XL files as website icons; the PIN page and the master password page upright, turned and opened on its side; 100 starts locked and 100 with the lock off. On a Fairphone 6, with the same made-up vault: the update from 1.0.23 with a PIN, a wrong and the right PIN, five starts while locked. Not tried: a real Bitwarden or Vaultwarden server, the phone's fingerprint reader.

## v1.0.23 (2026-12-29)

When you set the vault timeout to "Never" and the keyring can't be opened, the message now also says that you still have to unlock at the next start. The symbol in the first card on the You page keeps its square; it was drawn stretched.

## v1.0.22 (2026-12-29)

An item's page also scrolls when your finger starts on its text, such as a long note; before, that marked the text. A tap or click in a long note no longer makes the page jump. With a mouse you can still mark text. Scrolling by finger was tested on a PC with a simulated touch screen, not yet with a real finger on the phone.

## v1.0.21 (2026-12-29)

"Match detection" of a website had a tick on every line; now only the option in use has one. A long note, SSH key or Send scrolls along while you type, and in a low window (the phone on its side, with the keyboard open) the tab bar steps aside, the vault's search field stands at the top, and the field you type in comes back into sight when you turn the phone. Pages that are drawn anew let go of their old rows. Tested on a PC with the phone's system and a stand-in for the server, at normal and double text size; a long note, "Match detection", and the update from 1.0.20 with PIN unlock, a new PIN and a restart were also checked on a Fairphone 6.

## v1.0.20 (2026-12-28)

Vault timeout "Never": if the keyring doesn't take the key, the app now says so; before, it said nothing. Your vault then still opens with your master password. If you close the keyring's password prompt, it now comes up again when you try again; before, that only worked after a new start. Large text: long answers of a question and long lines take a second line instead of being cut off. A rare case in which the app wouldn't have opened is gone; it was found by reading the code and never seen in VaultCtrl. Tested on a PC with the phone's system, with a stand-in server and a stand-in keyring: "Never" with a keyring that works and one that refuses, the closed prompt, PIN off and on, logging out. On a Fairphone 6: the update from 1.0.19 with a PIN, with a new PIN and a restart. No real Bitwarden or Vaultwarden server was used.

## v1.0.19 (2026-12-27)

A message such as "Pick at least one collection" now shows on the open sheet instead of behind it. The card editor shows the month and brand as they were saved, also "02" or a brand that isn't in its list, and a linked field shows what it is linked to instead of "Username".

## v1.0.18 (2026-12-27)

**Fixed:** The page of a proxy or of a Wi-Fi that wants a sign-in is no longer called an ended session. Unlocking with your fingerprint: the app asks for your finger on every lock while it is in front, stops asking when you leave it, and tries once more when another program has the reader. When you leave Settings while it asks for your finger to turn this on, it stays off. Before, the reader could stay busy after you left, so that nothing else could use it. Fingerprint unlock is only turned on when the reader also says which fingers are enrolled; before, it could go off again by itself at the next lock. When the vault locks while fingerprint unlock is being turned on, it stays off. All of this was found by reading the code. Saving an attachment or your settings over a file that exists already no longer leaves a cut-off file when the phone's storage is full (found by reading the code). The account button and the delete key of the PIN page have names for screen readers, and short dates follow the phone's language. Short messages at the bottom are no longer broken inside a word, and long ones stay inside their frame. With very large text, pages are no longer wider than the screen: long words go on a second line. Checked with a stand-in server on a Fairphone 6 and on a PC with the phone's system; the fingerprint only with a stand-in reader, not with a real finger. A real Bitwarden or Vaultwarden server hasn't been tried.

## v1.0.17 (2026-12-26)

When the phone's keyring doesn't answer, VaultCtrl no longer stands still, at the start or after a PIN was entered. (In 1.0.16 that could take about 15 seconds.) At the start it says that it is waiting for the keyring and goes on by itself; after about 15 seconds without an answer you can try again. If the vault should lock in the meantime, it stays locked.

## v1.0.16 (2026-12-26)

An empty answer from your server no longer costs you the vault on this phone. If the server suddenly says that your vault is empty, VaultCtrl keeps the items from the last sync aside and shows a line above the list. You can look at them, read only, or choose the server's vault. The copy goes by itself only when everything in it is back on the server.

While that copy may be the last one, a timeout set to "Log out" locks instead and then asks for the master password. The same goes when the server doesn't accept your login any more, as after it was set up again. Logging out yourself says first what would be lost.

Making the vault easier to open asks for your master password first: turning on "Unlock with PIN" or "Unlock with fingerprint", a longer timeout or "Never", "Lock" instead of "Log out" as the timeout action, and turning off "Lock when the phone locks". Whoever holds the phone with the vault open could otherwise arrange a lasting way in. A shorter timeout and turning the PIN off stay without a question. Whoever has the PIN or the fingerprint on already keeps it.

After five wrong master passwords in these questions, or in the one for a protected item, the vault locks and only the master password opens it: the PIN, the fingerprint and "Never" don't, also not after closing and opening the app.

"Log in again" now only shows when the server really refuses your login, not when it can't be reached.

PIN and timeout from the version before go on working.

Tried on a phone with a made-up vault and a stand-in server. Turning the fingerprint on with a real finger was not tried, only its question.

Known: when the phone's keyring doesn't answer, the window can stand still for about 15 seconds after the start (seen in a test, once; it was twice in 1.0.15).

## v1.0.15 (2026-12-25)

The keys of the PIN page stay in place while its text changes; at large text, taps could miss. New: short vibrations on tabs, switches and PIN keys, and a firmer one for a wrong PIN, in the same places as on Android. They follow the phone's own feedback setting. Fingerprint not tried.

## v1.0.14 (2026-12-25)

A server or proxy that sends a change on to another address (301, 302 or 303) made VaultCtrl say "Moved to the trash" and take the item off the list, although nothing had happened on the server (seen in 1.0.13 with a stand-in server). VaultCtrl now says that the change wasn't carried out and names the other address, and the item stays. Saving an item a third time after its answer was lost twice no longer makes a second one. Settings that can't be read are kept as a copy and told once, and the vault then locks as soon as you leave; a damaged offline copy comes back with the next sync. What can't be saved on a full phone is told. The third save after a lost answer and a failed write of the PIN's counters were only tested automatically. Not tried: a real Bitwarden or Vaultwarden server, and the fingerprint.

## v1.0.13 (2026-12-25)

Saving an item, folder or Send whose answer got lost made a second one when you tapped Save again; VaultCtrl now looks up whether it arrived and goes on with that one. When it isn't sure, it says so. In rare cases a double item is still possible. A web page instead of the server's answer (a proxy or a login page in between) no longer counts as saved. Tested with a stand-in server, not with a real one.

## v1.0.12 (2026-12-24)

Security: while VaultCtrl is locked, open menus and windows are hidden too, and when you switch to another app its window shows only its name. The question for your master password on a protected item stays open while it's checked; after a slow check of a wrong password it no longer responded. Escape closes quick search.

## v1.0.11 (2026-12-24)

Security: while VaultCtrl is locked, open menus and windows are hidden too, and when you switch to another app its window shows only its name. The question for your master password on a protected item stays open while it's checked; after a slow check of a wrong password it no longer responded. Escape closes quick search.

## v1.0.10 (2026-12-24)

Restoring settings from a file now asks first and says what changes. The file can only make the security settings stricter, never looser, and a file from a newer version is refused. Text fields have a name for screen readers.

## v1.0.9 (2026-12-23)

Logging out is finished even when the app is stopped halfway, and a sync that was still running can't bring anything back. Buttons, names and values wrap at large text, and some Dutch, French and German texts are corrected.

## v1.0.8 (2026-12-22)

If the keyring does not answer at start, VaultCtrl no longer risks making a new key in place of the one your vault copy is sealed with. Messages about a failed connection or a file that cannot be read or written no longer show the system's own text such as "Connection refused (os error 111)": they say what happened in plain words, in English, Dutch, French and German.

## v1.0.7 (2026-12-22)

A page title that does not fit next to its buttons (for example Nouveau Send de fichier in French) now goes on two lines instead of being cut off.

## v1.0.6 (2026-12-22)

A security update of the RSA library that opens organisation keys. Wrong PIN tries are now also counted in the keyring, so restoring an older copy of the app files gives no new tries, and VaultCtrl also locks when the phone goes to sleep. The password generator shows its three types in full in Dutch and French. Tapping the tab you are already on scrolls to the top, and messages show above the tab bar.

## v1.0.5 (2026-12-16)

Signing in is refused when the server asks for weaker key stretching than this account used before on this phone, and an account with fewer than 600,000 PBKDF2 rounds gets a warning with advice. A server that redirects to another host shows an error instead of being followed.

## v1.0.4 (2026-12-16)

Final review on a real phone: layout and text fixes (labels no longer cut off, in all four languages), lower idle CPU use where found, and screenshots for GNOME Software. Details in the commits.

## v1.0.3 (2026-12-15)

The floating tab bar sits lower: 12 px above the bottom edge instead of higher up, with lists, mini player, buttons and toasts moved along.

## v1.0.2 (2026-12-15)

Fixes from a security review and testing on a real phone: the app lock checks one PIN at a time (also for Enter on a keyboard), plus app-specific fixes listed in the commits.

## v1.0.1 (2026-12-15)

Full review: memory leaks fixed, lower idle battery use, smoother scrolling with the Android blur, text grows with the system text size, no keyboard popping up on page open, a "Run in the background" switch where the app can run in the background, translations and dates in your language, and many smaller look and stability fixes.

## v1.0.0 (2026-12-14)

First release.
