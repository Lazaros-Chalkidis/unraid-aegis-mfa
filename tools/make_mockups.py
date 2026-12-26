#!/usr/bin/env python3
# ============================================================================
# AEGIS MFA
# Copyright (C) 2026-27 Lazaros Chalkidis
# License: GPLv3
# =========================================================================

import os, html

OUT = 'mockups'
BG, SURF, SURF2 = '#1a1a1a', '#242424', '#2e2e2e'
BORDER, BORDER2 = 'rgba(255,255,255,.10)', 'rgba(255,255,255,.18)'
TXT, MID, DIM, MUTED = 'rgba(255,255,255,.85)', 'rgba(255,255,255,.65)', 'rgba(255,255,255,.45)', 'rgba(255,255,255,.30)'
ACCENT, GREEN, AMBER, DANGER, ON, BLUE = '#42a5f5', '#4caf50', '#ffb300', '#ee7373', '#f47d42', '#4a90e2'
CARD, PAPER, INK, GHOST, FLAME = '#262626', '#f2f2f2', '#3a3a3a', '#9a9a9a', '#ff8d30'
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"

UP, DOWN = 'M2.5 7.8l3.5-3.6 3.5 3.6', 'M2.5 4.4l3.5 3.6 3.5-3.6'
CHECK, CROSS = 'M2.5 6.4l2.4 2.4 4.6-5', 'M3.4 3.4l5.2 5.2M8.6 3.4l-5.2 5.2'
PENCIL = 'M3 9l.7-2.5 4.6-4.6 1.8 1.8-4.6 4.6z'
POWER = 'M6 1.4v4.2M3.5 3.2a4 4 0 1 0 5 0'
HULL = 'M6 .9l4.4 1.2v3.3c0 2.6-1.7 4.4-4.4 5.7C3.3 9.8 1.6 8 1.6 5.4V2.1z'

def esc(t):
    return html.escape(str(t))

def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" font-family="{FONT}" role="img" aria-label="{esc(title)}">'
            f'<title>{esc(title)}</title>'
            f'<rect width="{w}" height="{h}" rx="6" fill="{BG}"/>{body}</svg>')

def box(x, y, w, h, fill=SURF, stroke=BORDER, r=4):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}"/>'

def text(x, y, t, fill=TXT, size=12, anchor='start', weight='normal', sp=0, mono=False):
    more = (f' letter-spacing="{sp}"' if sp else '') + (f' font-family="{MONO}"' if mono else '')
    return (f'<text x="{x}" y="{y}" fill="{fill}" font-size="{size}" '
            f'text-anchor="{anchor}" font-weight="{weight}"{more}>{esc(t)}</text>')

def spans(x, y, parts, size=10):
    inner = ''.join(f'<tspan fill="{c}" font-weight="{w}">{esc(t)}</tspan>' for t, c, w in parts)
    return f'<text x="{x}" y="{y}" font-size="{size}">{inner}</text>'

def lines(x, y, rows, fill=MID, size=9.5, gap=13):
    return ''.join(text(x, y + i * gap, t, fill, size) for i, t in enumerate(rows))

def line(x, y, w, opacity=1):
    return f'<path d="M{x} {y}h{w}" stroke="{BORDER}" opacity="{opacity}"/>'

def note(x, y, t, anchor='start'):
    return text(x, y, t, ACCENT, 10.5, anchor, '600')

def arrow(x1, y1, x2, y2):
    return (f'<path d="M{x1} {y1}L{x2} {y2}" stroke="{ACCENT}" stroke-width="1.6" '
            f'marker-end="url(#a)"/>')

def side(rows):
    return ''.join(arrow(536, y, 520, y) + note(542, y + 3.5, t) for y, t in rows)

DEFS = (f'<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" '
        f'markerHeight="5" orient="auto"><path d="M0 0l10 5-10 5z" fill="{ACCENT}"/></marker>'
        f'<linearGradient id="g"><stop offset="0" stop-color="#e32929"/>'
        f'<stop offset="1" stop-color="{FLAME}"/></linearGradient></defs>')

def tint(c, a):
    return f'rgba({int(c[1:3], 16)},{int(c[3:5], 16)},{int(c[5:7], 16)},{a})'

def ico(x, y, d, c=MID, w=1.4):
    return (f'<path transform="translate({x} {y})" d="{d}" fill="none" stroke="{c}" '
            f'stroke-width="{w}" stroke-linecap="round" stroke-linejoin="round"/>')

def shield(x, y, c=MID, s=1, w=1.15):
    return (f'<g transform="translate({x} {y}) scale({s})"><path d="{HULL}" fill="none" stroke="{c}" '
            f'stroke-width="{w}" stroke-linejoin="round"/><circle cx="6" cy="4.7" r="1.25" fill="{c}"/>'
            f'<path d="M6 5.4v2.4" stroke="{c}" stroke-width="{w}" stroke-linecap="round"/></g>')

def pw(label, k=.62):
    return round(len(label) * 8.5 * k + 14)

def pill(x, y, label, c=MID, k=.62, weight='600'):
    w, col = pw(label, k), c.startswith('#')
    return (box(x, y, w, 15, tint(c, .15) if col else 'rgba(255,255,255,.07)',
                tint(c, .32) if col else BORDER, 3)
            + text(x + w / 2, y + 10.8, label, c, 8.5, 'middle', weight))

def bw(label, d=None):
    return round(len(label) * 6.4 + (34 if d else 20))

def button(x, y, label, c=MID, d=None, w=None):
    w, col = w or bw(label, d), c.startswith('#')
    out = box(x, y, w, 22, tint(c, .14) if col else SURF2, tint(c, .4) if col else BORDER2, 3)
    if d:
        out += ico(x + 8, y + 5, d, c)
    return out + text(x + (w + (14 if d else 0)) / 2, y + 14.6, label, c, 9, 'middle', '700', .6)

def right(x, y, items):
    out = ''
    for label, c in reversed(items):
        x -= bw(label)
        out += button(x, y, label, c)
        x -= 6
    return out

def section(y, title, tag, opened):
    return (box(14, y, 500, 26, SURF2, BORDER, 3) + text(26, y + 17, title, TXT, 11.5, weight='600')
            + pill(480 - pw(tag), y + 5.5, tag, ON) + ico(490, y + 7, UP if opened else DOWN, DIM))

def cards(y, status):
    out = ''
    for i, (label, value) in enumerate([('ENROLLED', '1'), ('LOCKED IPS', '0'), ('FAILED TODAY', '0'), ('STATUS', status)]):
        x = 14 + i * 127
        out += box(x, y, 119, 42, SURF, BORDER) + text(x + 10, y + 15, label, DIM, 7.5, weight='600', sp=.5)
        out += spans(x + 10, y + 34, [(value, TXT, '700'), ('' if i else ' / 1', MUTED, 'normal')], 13)
    return out

def account(y):
    return (f'<circle cx="40" cy="{y + 14}" r="12" fill="{tint(BLUE, .16)}"/>'
            + text(40, y + 17.8, 'R', BLUE, 10.5, 'middle', '700') + text(60, y + 11, 'root', TXT, 11, weight='700')
            + pill(90, y, 'Enrolled', GREEN) + text(60, y + 26, '9 backup codes left', DIM, 9)
            + right(502, y + 3, [('SETUP LINK', MID), ('NEW CODES', MID), ('RESET', ON)]))

def paper(x, y, w, h, edge='rgba(0,0,0,.25)'):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{PAPER}" stroke="{edge}"/>'

def ow(label):
    return round(len(label) * 7.4 + 24)

def obtn(x, y, label, c=FLAME):
    w = ow(label)
    return (f'<rect x="{x}" y="{y}" width="{w}" height="22" fill="none" stroke="{c}"/>'
            + text(x + w / 2, y + 14.6, label, c, 9, 'middle', '700', 1.1))

def pair(x, y, ghost, label):
    return obtn(x, y, ghost, MUTED) + obtn(x + ow(ghost) + 8, y, label)

def rnd(seed):
    while True:
        seed = (seed * 1103515245 + 12345) % 2147483648
        yield seed >> 8

def qr(x, y, n=21, m=4):
    dice, d = rnd(7), ''
    for r in range(n):
        for c in range(n):
            eye = (r < 8 and c < 8) or (r < 8 and c >= n - 8) or (r >= n - 8 and c < 8)
            if next(dice) % 100 < 46 and not eye:
                d += f'M{x + c * m} {y + r * m}h{m}v{m}h-{m}z'
    for ex, ey in [(0, 0), (n - 7, 0), (0, n - 7)]:
        px, py = x + ex * m, y + ey * m
        d += (f'M{px} {py}h{7 * m}v{7 * m}h-{7 * m}zM{px + m} {py + m}v{5 * m}h{5 * m}v-{5 * m}z'
              f'M{px + 2 * m} {py + 2 * m}h{3 * m}v{3 * m}h-{3 * m}z')
    return (f'<rect x="{x - 6}" y="{y - 6}" width="{n * m + 12}" height="{n * m + 12}" fill="#fff"/>'
            f'<path d="{d}" fill="#111"/>')

def codes(n=10):
    dice, out = rnd(11), []
    for _ in range(n):
        raw = ''.join('0123456789abcdef'[next(dice) % 16] for _ in range(10))
        out.append(raw[:5] + '-' + raw[5:])
    return out

os.makedirs(OUT, exist_ok=True)
made = []

b = DEFS
b += box(14, 14, 752, 30, SURF2, BORDER, 3)
x = 26
for word in ['DASHBOARD', 'MAIN', 'SHARES', 'USERS', 'SETTINGS', 'PLUGINS', 'APPS', 'TOOLS']:
    b += text(x, 33, word, TXT if word == 'SETTINGS' else DIM, 9, weight='600')
    x += len(word) * 7 + 14
b += shield(604, 21.5, ACCENT, 1.25)
for i in range(5):
    b += f'<circle cx="{652 + i * 24}" cy="29" r="5" fill="none" stroke="{MUTED}" stroke-width="1.3"/>'
b += arrow(588, 62, 607, 43)
b += note(580, 68, 'The shield opens the settings page', 'end')
b += box(14, 84, 752, 26, SURF2, BORDER, 3)
b += text(26, 101, 'User Utilities', TXT, 12, weight='600')
b += box(14, 116, 752, 78, SURF, BORDER)
for i, label in enumerate(['Aegis MFA Settings', 'Disk Viewer Settings', 'Files Viewer Settings',
                           'Logs Viewer Settings', 'Stream Viewer Settings']):
    cx = 88 + i * 150
    b += (f'<rect x="{cx - 11}" y="130" width="22" height="22" rx="4" fill="none" stroke="{MID}" stroke-width="1.5"/>'
          if i else shield(cx - 12, 129, ACCENT, 2))
    b += text(cx, 176, label, MID if i else ACCENT, 10.5, 'middle')
b += arrow(236, 216, 150, 188)
b += note(244, 220, 'Settings > User Utilities > Aegis MFA Settings')
made.append(('01-where-it-lives.svg', svg(780, 236, b, 'The shield in the top bar and Aegis MFA Settings under User Utilities')))

b = DEFS
b += shield(16, 16, TXT, 2.5) + text(56, 29, 'Aegis MFA', TXT, 14, weight='700')
b += text(142, 29, 'part of AEGIS Suite', DIM, 8)
b += text(56, 43, 'Two-factor authentication for the Unraid webGUI', MID, 9.5)
b += button(398, 20, 'DISABLE MFA', DANGER, POWER, 116)
b += cards(62, 'Protecting')
b += section(114, 'Account enrolment', 'Accounts and their 2FA state', True)
b += box(14, 140, 500, 52, SURF, BORDER) + account(152)
for i, (title, tag) in enumerate([('Passkeys', 'The address passkeys are bound to'),
                                  ('Trusted LAN', 'Networks that skip the prompt'),
                                  ('Grace period', 'Time to enrol before lockout'),
                                  ('Lockout history', 'IPs blocked after failed codes'),
                                  ('Recovery', 'If you get locked out')]):
    b += section(198 + i * 30, title, tag, False)
b += side([(31, 'The master switch'), (83, 'What is going on right now'), (127, 'Open when the page loads'),
           (211, 'Folded at first. Click a heading.'), (331, 'The ways back in, spelled out')])
made.append(('02-the-settings-page.svg', svg(780, 362, b, 'The settings page: the switch, four cards and six sections')))

b = DEFS
b += box(14, 14, 500, 104, tint(BLUE, .10), tint(BLUE, .35), 4)
b += f'<rect x="14" y="15" width="3" height="102" rx="1.5" fill="{BLUE}"/>'
b += text(28, 33, 'Dry run - logins are not protected yet.', TXT, 10.5, weight='700')
b += lines(28, 50, ['MFA is enabled, but root still signs in with the password alone. This trial window',
                    'lets you confirm your authenticator works before you can be locked out. It ends',
                    'on 2026-12-13 14:05 (in about 23.5 hours), after which the 2FA challenge is required.'])
b += button(28, 86, 'ENFORCE NOW', BLUE, None, 104)
b += cards(128, 'Dry-run')
b += side([(29, 'The first 24 hours after Enable MFA'), (97, 'Ends the trial at once'),
           (149, 'Reads Protecting once it ends')])
made.append(('03-the-dry-run.svg', svg(780, 184, b, 'The dry run notice with Enforce now and the Status card reading Dry-run')))

b = DEFS
b += box(14, 14, 752, 256, CARD, BORDER, 6)
for x, n, label in [(36, '1', 'SCAN'), (286, '2', 'VERIFY'), (536, '3', 'BACKUP CODES')]:
    b += f'<circle cx="{x}" cy="36" r="9" fill="none" stroke="{FLAME}"/>' + text(x, 39.5, n, FLAME, 9.5, 'middle', '700')
    b += text(x + 16, 39.5, label, TXT, 9, weight='700', sp=.9)
b += f'<path d="M110 36h150M368 36h142" stroke="{MUTED}" opacity=".5"/>'
b += qr(32, 62)
b += text(134, 70, 'Scan with your', TXT, 10.5, weight='700') + text(134, 84, 'authenticator app', TXT, 10.5, weight='700')
b += text(134, 104, 'OR ENTER THIS', MUTED, 7.5, weight='700', sp=.7)
b += text(134, 114, 'SECRET MANUALLY', MUTED, 7.5, weight='700', sp=.7)
b += paper(134, 120, 122, 32) + text(141, 133, 'ABCD EFGH IJKL MNOP', INK, 8.5, mono=True)
b += text(141, 145, 'QRST UVWX YZ23 4567', INK, 8.5, mono=True)
b += pair(26, 236, 'CANCEL', 'I ADDED THE ACCOUNT')
b += text(276, 70, 'Enter the code from the app', TXT, 10.5, weight='700')
b += lines(276, 86, ['Confirms the account was added', 'correctly before we continue.'], DIM, 9, 12)
b += paper(276, 110, 200, 30, FLAME) + text(288, 130, '0 0 0 0 0 0', GHOST, 13, mono=True)
b += pair(276, 236, 'BACK', 'VERIFY')
b += text(526, 70, 'Save your backup codes', TXT, 10.5, weight='700')
b += paper(526, 80, 200, 72)
for i, code in enumerate(codes()):
    b += text(536 + (i % 2) * 98, 94 + (i // 2) * 13, code, INK, 8.5, mono=True)
b += f'<rect x="526" y="160" width="9" height="9" fill="none" stroke="{MUTED}"/>'
b += text(541, 168, 'I have saved these codes somewhere safe', DIM, 8.5)
b += paper(526, 176, 200, 20) + text(536, 190, 'xxxxx-xxxxx', GHOST, 10, mono=True)
b += pair(526, 236, 'START OVER', 'FINISH SETUP')
for x, y, t in [(196, 156, 'Or type the secret into the app'), (376, 144, 'Proves the app took the secret'),
                (626, 200, 'Type one back. That one is used up.')]:
    b += arrow(x, 208, x, y) + note(x, 222, t, 'middle')
made.append(('04-setting-up.svg', svg(780, 284, b, 'The three steps of the setup wizard: scan, verify, backup codes')))

b = DEFS
b += box(14, 14, 330, 302, CARD, BORDER, 8)
b += '<path d="M14 22a8 8 0 0 1 8-8h314a8 8 0 0 1 8 8v24L14 84z" fill="url(#g)"/>'
b += text(36, 35, 'AEGIS MFA', '#fff', 10, weight='700', sp=3.6)
b += text(36, 104, 'Tower', '#fff', 17, weight='700') + text(36, 118, 'Media server', MID, 8.5, weight='700')
b += text(36, 140, 'Enter the 6-digit code from your authenticator app', DIM, 9)
b += paper(36, 148, 206, 30, FLAME) + text(48, 168, '0 0 0 0 0 0', GHOST, 13, mono=True)
b += shield(266, 140, '#dcdcdc', 4, .8)
b += obtn(36, 186, 'VERIFY')
b += text(36, 224, 'USE A PASSKEY INSTEAD', DIM, 8.5, weight='700', sp=1.1)
b += text(36, 244, 'Invalid code, 4 attempts remaining.', '#e25b5b', 9.5)
b += text(36, 256, 'Server time: 13:31:30 EET', DIM, 8.5)
b += (f'<text x="36" y="274" fill="{DIM}" font-size="9">You can also enter '
      '<tspan text-decoration="underline">one of your backup codes</tspan> (xxxxx-xxxxx).</text>')
b += text(36, 300, 'SIGN OUT', FLAME, 9, weight='700', sp=1.1)
b += text(322, 300, 'Locked Out?', DIM, 9, 'end')
b += f'<path d="M270 303.5h52" stroke="{DIM}" stroke-dasharray="2 2"/>'
for y, t in [(163, 'The six digits, or a backup code'), (221, 'Only on the passkey address'),
             (247, "Tries left, and the server's clock"), (271, 'On a phone: opens a box that takes letters'),
             (297, 'Hover it for the ways back in')]:
    b += arrow(366, y, 350, y) + note(372, y + 3.5, t)
made.append(('05-signing-in.svg', svg(780, 330, b, 'The code prompt after one wrong code')))

b = DEFS
b += box(14, 14, 500, 124, SURF, BORDER)
b += lines(26, 29, ['Accounts come from Unraid. Only the ones that can sign in', 'to the webGUI can use 2FA'], DIM, 9, 12)
b += button(386, 20, 'SYNC ACCOUNTS', ON, None, 116)
b += line(14, 52, 500) + account(64) + line(26, 104, 476, .6)
b += pill(26, 113, 'Authenticator app', BLUE)
x = 32 + pw('Authenticator app')
w = pw('YubiKey 5C') + 24
b += box(x, 113, w, 15, tint(BLUE, .15), tint(BLUE, .32), 3) + text(x + 7, 123.8, 'YubiKey 5C', BLUE, 8.5, weight='600')
b += ico(x + w - 27, 114.5, PENCIL, BLUE, 1.1) + ico(x + w - 14, 114.5, CROSS, BLUE, 1.2)
x += w + 6
w = pw('+ ADD A PASSKEY', .7)
b += f'<rect x="{x}" y="113" width="{w}" height="15" rx="3" fill="none" stroke="{BORDER2}" stroke-dasharray="3 2"/>'
b += text(x + w / 2, 123.8, '+ ADD A PASSKEY', MID, 8.5, 'middle', '700')
for i, (label, c, t) in enumerate([('SYNC ACCOUNTS', ON, 'Compares the list with the accounts of Unraid'),
                                   ('SETUP LINK', MID, 'A one-time link that opens the setup wizard again'),
                                   ('NEW CODES', MID, 'Ten new backup codes. The old ones work until you confirm.'),
                                   ('RESET', ON, 'Back to Pending. Other browsers are signed out.')]):
    b += button(26, 154 + i * 28, label, c, None, 116) + note(154, 168.6 + i * 28, t)
b += side([(120.5, 'The pencil renames, the cross removes')])
x = 26
for label, c in [('None - Not set up for MFA yet', MID), ('Pending', ON), ('Locked', DANGER), ('Enrolled', GREEN),
                 ('No webGUI sign-in', MID)]:
    b += pill(x, 276, label, c)
    x += pw(label) + 8
b += arrow(x + 14, 283.5, x, 283.5) + note(x + 20, 287, 'The five badges')
made.append(('06-the-account-row.svg', svg(780, 306, b, 'The account row, its four buttons and the five badges')))

b = DEFS
b += section(14, 'Passkeys', 'The address passkeys are bound to', True)
b += box(14, 40, 500, 128, SURF, BORDER)
b += text(26, 64, 'Passkey address', MID, 10.5)
b += box(150, 50, 352, 20, 'rgba(0,0,0,.28)', BORDER2, 3) + text(158, 63.8, 'https://tower.example.com', TXT, 10)
b += f'<rect x="150" y="80" width="10" height="10" rx="2" fill="none" stroke="{DIM}"/>'
b += lines(167, 88.5, ['Behind an HTTPS-terminating reverse proxy (Nginx Proxy Manager,',
                       'Traefik, a Cloudflare Tunnel, etc.)'], MID, 9.5, 12)
b += spans(150, 124, [("You're on ", DIM, 'normal'), ('https://tower.example.com', ON, '600'),
                      (' right now, click to use it', DIM, 'normal')], 9)
b += button(150, 136, 'SAVE PASSKEY ADDRESS', GREEN, CHECK)
b += side([(60, 'https:// and the name, no path'), (88, 'Only with an HTTPS proxy in front'),
           (121, 'Shows when the page is on HTTPS')])
made.append(('07-passkey-address.svg', svg(780, 182, b, 'The Passkeys section with the address passkeys are bound to')))

b = DEFS
b += box(14, 14, 500, 40, tint(AMBER, .10), tint(AMBER, .35), 4)
b += lines(26, 31, ['Your address 192.168.1.50 is on the trusted list, so this browser is never asked',
                    'for a code. Remove it under Trusted LAN to be prompted like everyone else.'])
b += section(62, 'Trusted LAN', '1 network skips the prompt', True)
b += box(14, 88, 500, 150, SURF, BORDER)
b += text(26, 108, 'Trusted networks', MID, 10.5)
b += box(150, 98, 352, 44, 'rgba(0,0,0,.28)', BORDER2, 3) + text(158, 113, '192.168.1.0/24', TXT, 10, mono=True)
b += lines(150, 158, ['Requests from these networks skip the 2FA prompt, but still need the',
                      'password. One CIDR or IP per line, IPv4 and IPv6'], DIM, 9, 12)
b += text(150, 186, "Entries are matched against your browser's address, not the server's.", DIM, 9)
b += spans(150, 198, [('Yours right now is ', DIM, 'normal'), ('192.168.1.50', ON, '600'),
                      (', click it to add it', DIM, 'normal')], 9)
b += button(150, 208, 'SAVE TRUSTED LAN', GREEN, CHECK)
b += side([(34, 'On top while this browser is exempt'), (120, 'One network or address per line'),
           (195, 'Your address, as Unraid sees it')])
made.append(('08-trusted-lan.svg', svg(780, 252, b, 'The Trusted LAN section and the notice an exempt browser gets')))

b = DEFS
b += section(14, 'Lockout history', 'IPs blocked after failed codes', True)
b += box(14, 40, 500, 150, SURF, BORDER)
b += text(26, 61, 'Keep history', MID, 10.5)
b += f'<rect x="150" y="51" width="26" height="12" rx="6" fill="{ON}"/><circle cx="170" cy="57" r="4.4" fill="#fff"/>'
b += text(186, 61, 'Locked addresses survive a reboot', DIM, 9)
b += line(14, 74, 500)
for x, t in [(26, 'IP ADDRESS'), (170, 'FAILURES'), (240, 'LOCKED AT'), (356, 'REMAINING')]:
    b += text(x, 87.5, t, DIM, 7.5, weight='600', sp=.5)
b += line(14, 94, 500)
for i, (ip, left, label, c) in enumerate([('203.0.113.9', '', 'DELETE', MID), ('198.51.100.7', '15 min', 'UNLOCK', ON)]):
    y = 94 + i * 30
    b += text(26, y + 19, ip, TXT, 10, mono=True) + text(170, y + 19, '5', MID, 10)
    b += text(240, y + 19, '2026-12-12 15:36', MID, 10)
    b += pill(356, y + 7.5, left, ON, .7, '700') if left else text(356, y + 19, 'expired', DIM, 10)
    b += button(436, y + 4, label, c, None, 66) + line(14, y + 30, 500, .6)
b += text(26, 176, 'One row per address, oldest dropped past 100', MUTED, 9)
b += button(394, 161, 'CLEAR HISTORY', MID, None, 108)
b += side([(57, 'On: the list is kept across a reboot'), (109, 'A spent row can go'),
           (139, 'Free to try again now. The row stays.'), (172, 'Takes the expired rows only')])
made.append(('09-lockout-history.svg', svg(780, 204, b, 'The lockout history with one spent row and one address still locked')))

for name, body in made:
    with open(os.path.join(OUT, name), 'w', encoding='utf-8') as f:
        f.write(body)
    print(f'  {name:32s} {len(body):6d} bytes')
