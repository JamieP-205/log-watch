Sample logs for log-watch

All three files are generated fake data, not real visitor logs.
Every IP address is from the ranges reserved for documentation and examples
(192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24), and the site name is site.example.test.

access.log  combined log format, 23 Nov 2026 08:00 to 14:00, with planted attacks:
            192.0.2.66      brute force on /login (24 x 401 in under 3 minutes)
            203.0.113.99    fast directory scan (43 x 404 in about 40 seconds)
            198.51.100.200  slow probe crawl (/.env, /wp-admin/, /.git/config ... every ~20 minutes)
            192.0.2.150     sqlmap against /products?id=
            192.0.2.77      Nikto (sets off three checks)
            198.51.100.41   NOT an attack: two wrong passwords, then a good login
            plus two junk lines (a TLS handshake and an empty request) that should be skipped

common.log  common log format (no referrer or user agent), one brute force:
            192.0.2.44      12 x 403 on POST /admin/login

clean.log   normal traffic only. log-watch should find nothing.
