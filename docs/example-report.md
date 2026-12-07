# log-watch report: samples/access.log

- Lines read: 1684
- Lines skipped: 2
- Unique IPs: 79
- Findings: 7

## Findings by check

| Check | Findings |
|---|---:|
| Brute force login | 1 |
| 404 burst (scanning) | 2 |
| Probe paths | 2 |
| Scanner user agent | 2 |

## Findings

| Check | IP | Count | First seen | Detail |
|---|---|---:|---|---|
| Brute force login | 192.0.2.66 | 24 | 2026-11-23 09:12:00 | 24 failed logins within 300 seconds |
| 404 burst (scanning) | 203.0.113.99 | 43 | 2026-11-23 10:30:00 | 43 missing pages within 60 seconds |
| 404 burst (scanning) | 192.0.2.77 | 21 | 2026-11-23 12:20:00 | 21 missing pages within 60 seconds |
| Probe paths | 198.51.100.200 | 12 | 2026-11-23 08:40:00 | Asked for /wp-login.php, /wp-admin/, /.env, /phpmyadmin/, /.git/config |
| Probe paths | 192.0.2.77 | 5 | 2026-11-23 12:20:00 | Asked for /cgi-bin/test.cgi, /admin.php, /server-status, /.env, /cgi-bin/printenv |
| Scanner user agent | 192.0.2.150 | 8 | 2026-11-23 11:45:00 | User agent names sqlmap |
| Scanner user agent | 192.0.2.77 | 25 | 2026-11-23 12:20:00 | User agent names nikto |
