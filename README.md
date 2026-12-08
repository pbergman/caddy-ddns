# DDNS Handler for Caddy

This module implements a Dyn-style DDNS update handler (`/nic/update`), leveraging [`caddy-dns`](https://github.com/caddy-dns) providers and supporting optional zone-listing wrappers like `ddns.static_zones`.

## IP Resolving

The handler checks the `myip` query parameter first, falling back to the client's `address` if missing or invalid. When behind a proxy, use `trusted_remotes` to validate `X-Forwarded-For` headers or `no_local_ip` to guarantee a public IP is returned.

## Authorisation

Because Dyn-style clients require a `badauth` response with an HTTP `200` status on failure, standard `basic_auth` is bypassed in favor of an internal username-password map. Passwords can be omitted if you only need token/username validation.

## DNS Providers & Configuration

Configuring `providers` inside the `ddns` block is optional; the handler automatically reuses global `dns` settings and DNS providers from Caddy's `tls` automation policies. Providers lacking `libdns.ZoneLister` support can be wrapped via `ddns.static_zones`.

### Minimal Configuration (Reusing Global/TLS Providers)
```caddyfile
{
    dns mijnhost <APIKEY>
}

example.com {
    ddns /nic/update {
        users {
            foo bar
        }
    }
}
```

### Explicit Provider Configuration
```caddyfile
example.com {
    tls {
        dns mijnhost <APIKEY>
    }
    ddns /nic/update {
        users {
            foo bar
        }
        providers {
            mijnhost <APIKEY>
        }
    }
}
```

### Static Zones Configuration
```caddyfile
example.com {
    ddns /nic/update {
        providers {
            ddns.static_zones {
                provider mijnhost <APIKEY>
                zones    example.nl foo.com
            }
        }
    }
}
```

## Build with xcaddy
```bash
\$ xcaddy build --with github.com/pbergman/caddy-ddns
```

## Vyatta / EdgeOS Integration

Configure EdgeRouters via CLI to update `bar.example.com` and `foo.example.com` using interface `eth1`:

```bash
configure
set service dns dynamic interface eth1 service custom-caddy_ddns host-name bar.example.com
set service dns dynamic interface eth1 service custom-caddy_ddns host-name foo.example.com
set service dns dynamic interface eth1 service custom-caddy_ddns protocol dyndns2
set service dns dynamic interface eth1 service custom-caddy_ddns login foo
set service dns dynamic interface eth1 service custom-caddy_ddns password bar
set service dns dynamic interface eth1 service custom-caddy_ddns server example.com
commit; save; exit
```

* **Force update:** `update dns dynamic interface eth1`
* **Check status:** `show dns dynamic status`