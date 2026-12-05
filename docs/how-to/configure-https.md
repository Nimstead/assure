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
FORWARDED_ALLOW_IPS=<your proxy's address as the app container sees it>
```

and run `docker compose up -d` again.

The first account you create sets the server up and is its admin. Later sign-ups create another organisation through an emailed link. Configure [SMTP](../configuration.md#alerts) if you need these sign-ups. Colleagues in your organisation join through single sign-on.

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

If sign-in returns to the login screen, check the cookie's secure connection and the proxy's forwarded headers. Do not disable secure cookies for a production deployment.
