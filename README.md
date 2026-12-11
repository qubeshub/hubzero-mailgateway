# hubzero-mailgateway (Python 3)

The HubZero mail gateway lets hub users reply to hub emails:

| Address | Script | What it does |
|---|---|---|
| `hgm-<token>@<hub>` | `processgroupforumpost.py` | Posts the reply to the group forum thread and emails subscribed members |
| `htc-<token>@<hub>` | `processticketcomment.py` | Adds the reply as a comment on the support ticket |
| `hubmail-bounces*@<hub>` | `process_emailbounces.py` | Records bounces in `jos_email_bounces` |
| `support@<hub>` (disabled) | `processsupportemail.py` | Creates a support ticket |

exim4 routes these addresses to pipe transports (`exim4/conf.d`), and the scripts run as exim's user (`Debian-exim`).

This branch (`python3`) is a Python 3 port of the scripts in the `hubzero-mailgateway` 2.2.1 Debian 8 package. The `master` branch keeps the original Python 2 code that production runs.

## Requirements

- Debian packages `exim4-daemon-light python3-mysqldb python3-pycryptodome`. `spamc` and `clamav` are optional: without spamd, `spamc` passes mail through unchanged, and a missing `clamscan` skips attachment virus scans.
- Install or mount the scripts at `/usr/lib/hubzero/bin/mailproc`.
- `/etc/hubzero.conf`:

  ```ini
  [DEFAULT]
  site = example

  [example]
  documentroot = /var/www/example
  webuser = www-data      ; optional, the user that owns uploaded ticket attachments
  ```

- `/etc/hubmail_gw.conf`, a PHP file defining `class HubmailConfig`: DB credentials, `mailfrom`, `fromname`, `sitename`, `hubShortURL`, `hubLongURL`, `email_token_current_version` and `email_token_encryption_info_v1 = 'KEY16,IV16'`. The CMS reads the same file (`Hubzero\Mail\Token`), so both sides share the token key. It must be readable by the web server and by `Debian-exim`.
- Copy `exim4/conf.d/router/*` and `exim4/conf.d/transport/*` into `/etc/exim4/conf.d/`, use the split configuration (`dc_use_split_config='true'`), and run `update-exim4.conf`.
- `logrotate/hubzero-mailgateway` goes in `/etc/logrotate.d/`.

For a DDEV development setup that does all of this, see the "Email gateway" section of the [hubzero-docker README](https://github.com/qubeshub/hubzero-docker).

## Logs

- `/var/log/exim4/hub-processed-mail.log`: everything the scripts do, including the raw incoming email.
- `/var/log/exim4/mainlog`: exim's delivery log. A script exception bounces the email back to the sender, and exim logs the transport failure here.

## Changes from the Python 2 package

- Python 3 syntax and libraries: `configparser`, `html.escape`, and `Cryptodome` with a fallback to `Crypto`. `distutils` is gone, so versions are compared without it.
- No dependency on `hubzero-python`. `mailproc.getCMSversion()` reads the version from the document root, and `getCurrentTime()` returns UTC.
- Mail is read and parsed as bytes, so messages that aren't UTF-8 don't crash the scripts, and outgoing headers that aren't ASCII are encoded.
- Token decryption no longer strips padding with `rstrip`, which corrupted tokens whose checksum ended in the padding byte.
- Queries use parameters, the DB connection uses autocommit, and the support-ticket script's `elif:` syntax error is fixed.
- The ticket scripts' `sudo -u www-data filecopy.py` user comes from `webuser` in `/etc/hubzero.conf`.
