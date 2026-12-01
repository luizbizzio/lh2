# Nginx

Local HTTPS can give Nginx a certificate from your Local HTTPS CA, keep it
renewed, and reload Nginx gracefully. It never edits your server blocks.

## Setting it up

`local-https --install` and `local-https --configure` detect Nginx and ask
first (without a terminal: `LOCAL_HTTPS_AUTO_NGINX=1`). Local HTTPS then:

1. issues a certificate with its own key in `/etc/local-https/deploy/nginx/`
   (`key.pem` 0600 and `fullchain.pem`, owned by root, which the Nginx master
   process reads them as);
2. writes a snippet, `/etc/nginx/snippets/local-https.conf` (or
   `/etc/nginx/local-https.conf` where there is no `snippets` directory), with
   the two `ssl_certificate` directives. A file at that path that Local HTTPS
   did not write is never replaced.

Include the snippet in each server block that should use the certificate:

```nginx
server {
    listen 443 ssl;
    server_name nas.home.arpa;
    include /etc/nginx/snippets/local-https.conf;
    # ...
}
```

Then run `local-https --configure` again. It checks the configuration with
`nginx -t`, reloads Nginx, and checks that `127.0.0.1:443` serves the
certificate for your domain. If it does, renewals check it too. If your
server block listens elsewhere, set `LOCAL_HTTPS_NGINX_HEALTH=host:port`
before `--configure`.

## Renewals

Every renewal writes the new key and certificate, runs `nginx -t`, and
reloads Nginx (`systemctl reload nginx`, or `nginx -s reload` without
systemd). A reload is graceful: the master process starts new workers with
the new certificate while existing connections finish. If `nginx -t` fails,
for example because of an unrelated mistake in another file, Nginx is not
reloaded, the previous files are put back, and the renewal reports the
`nginx -t` error. Nginx keeps serving the previous certificate until the
configuration is fixed.

## Removing

`local-https --uninstall --purge-certs` refuses to run while the Nginx
configuration still includes the snippet, or while that cannot be checked
because `nginx -T` does not run, since Nginx would fail to start once the
certificate files are gone. Remove the include lines, reload Nginx,
and run it again. It then deletes the snippet as well.

## Migrated v1 installations

They are not configured automatically. Nginx can keep using v1's
`/etc/ssl/servercerts/server.crt` and `server.key` (readable by the `certs`
group, as the v1 README described), or move to the new hierarchy first
(`local-https --new-hierarchy`).

## Tested

The CI job "Nginx" uses Ubuntu's Nginx package. It checks that the
installation does not change the loaded configuration, adds a server block
that includes the snippet, and runs `--configure`. A renewal must change the
served certificate with the same master process. Renewal with a broken
configuration must fail, restore the files and keep the old certificate
served. It also runs `--doctor`, and checks that purge is refused while the
snippet is included and that a later purge leaves a valid configuration.
