# Configure HTTPS

Use this guide before you connect browsers or agents from another machine. You need an Assure server and control of its hostname and reverse proxy.

Agents refuse plain HTTP except for local testing, so anything beyond one machine needs TLS. Any reverse proxy works. With [Caddy](https://caddyserver.com), which gets a certificate for you:

```
assure.example.com {
	reverse_proxy localhost:8000
}
```

Then set in `.env`:

```
NIMSTEAD_PUBLIC_URL=https://assure.example.com
```

and run `docker compose up -d` again. You can now sign in at that address. A page on any other address can't make changes.

Before other people use the server, also do [the next section](#tell-assure-the-proxys-address): until then, anyone's wrong passwords can block everyone's sign-in.

The first account you create sets the server up and is its admin. Create it at `NIMSTEAD_PUBLIC_URL` or, on the server itself, at http://localhost:8000: a new server refuses it at any other name. Later sign-ups create another organisation through an emailed link. Configure [SMTP](../configuration.md#alerts) if you need these sign-ups. Colleagues in your organisation join through single sign-on.

## Tell Assure the proxy's address

Until you do this, every visitor seems to come from the proxy. They share one limit, so ten wrong passwords from anyone
stop everyone's sign-in for 15 minutes, and ten sign-ups or password resets use up the hour's. With it, each visitor's own
address counts.

1. Sign in through the proxy, then see where the app container saw that request come from:

   ```bash
   docker compose logs app | grep auth/login
   ```

   The address before the port is the proxy's, `172.18.0.1` here. For a proxy on the Docker host it is the gateway of
   Compose's network, not `127.0.0.1`:

   ```
   app-1  | INFO:     172.18.0.1:51522 - "POST /api/auth/login HTTP/1.1" 200 OK
   ```

2. Set it in `.env` and run `docker compose up -d`:

   ```
   FORWARDED_ALLOW_IPS=172.18.0.1
   ```

3. Sign in again. The log now shows your own address. If it doesn't, the proxy isn't sending `X-Forwarded-For`: Caddy does
   by default, nginx needs `proxy_set_header X-Forwarded-For $remote_addr;`.

The gateway address can change if you remove Compose's network (`docker compose down`), so check it again after that.

## Quantum-safe key exchange

Someone who records agent traffic today could decrypt it once quantum computers break today's key exchange. Hybrid
key exchange, X25519MLKEM768, closes that gap: the link stays secret unless both X25519 and ML-KEM are broken. The proxy
decides which key exchange is used, so set it there.

- **Caddy 2.10 or later** offers X25519MLKEM768 by default. Check the version with `caddy version`; there's nothing to
  configure.
- **nginx** built with OpenSSL 3.5 or later offers it by default (`nginx -V` names the OpenSSL it was built with).
  If your configuration sets `ssl_ecdh_curve`, put X25519MLKEM768 first:

  ```
  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  ```

- **Other proxies** offer it when built on OpenSSL 3.5 or later, Go 1.24 or later, or a recent BoringSSL or AWS-LC.

Check from any machine with OpenSSL 3.5 or later:

```
openssl s_client -connect assure.example.com:443 -groups X25519MLKEM768 </dev/null
```

It prints `Negotiated TLS1.3 group: X25519MLKEM768`. A proxy without hybrid key exchange fails the handshake instead.

Each machine's page in Assure says what its agent's link negotiated:
- **Quantum-safe link (X25519MLKEM768).**
- **Not quantum-safe.** The proxy or that machine's OpenSSL needs updating.
- **Can't tell.** Python reports the group from version 3.15. Windows agents bring their own 3.15. Linux agents on an
  older system Python can't tell, unless their OpenSSL is older than 3.5, which has no ML-KEM at all.

## Verify the connection

Open the configured HTTPS URL and sign in. Confirm that your browser trusts the certificate. Check that the enrolment command in Assure uses the same HTTPS origin.

If sign-in returns to the login screen, check that the browser's address starts with `https://`: the session cookie only travels over HTTPS. Do not disable secure cookies for a production deployment.

If creating the first account fails with "doesn't know the address in your browser", set `NIMSTEAD_PUBLIC_URL` to that address in the same way.

If signing in or saving fails with "Cross-origin request refused", `NIMSTEAD_PUBLIC_URL` isn't exactly the address in the browser: check the host name, the port and that it starts with `https://`, then run `docker compose up -d`. Write an international name in its `xn--` form. An IPv6 address, or a host name with an underscore, only works once Assure [trusts the proxy](#tell-assure-the-proxys-address) and it sends `X-Forwarded-Proto`; the app's log says so when it starts.
